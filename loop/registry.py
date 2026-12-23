# 本模块实现基于 SQLite 的版本化数据集注册表、评估输入交接与不可变检测器运行记录。
#
# 核心实体（均存储在 <root>/dataset/versions/registry.sqlite3）：
#   - datasets   : 已冻结的数据集版本。保存版本名、内容摘要、元数据 JSON 与完整
#                  数据集文档 BLOB；数据集文档包含 feature_version、环境、来源、
#                  按 request_id 排序的 records（含 split 与独立真值标签）。
#   - assignments: 来源组/轮次/请求/源摘要到切分（train/validation/evaluation）的
#                  全局独占归属表，防止同一来源跨切分造成数据泄漏。
#   - runs       : 某冻结数据集上某检测器的一次不可变评估结果（含逐请求预测、
#                  预测摘要与指标汇总）；同一数据集与检测器/版本/阈值组合只能记录一次。
#
# 其他能力：
#   - freeze_reviews        : 将多轮人工复核的独立标注冻结为新数据集版本；
#   - training_input        : 导出 train/validation 切分供模型训练；
#   - prediction_template   : 生成评估集预测模板；
#   - record_predictions    : 校验并记录一次检测器评估；
#   - register_baseline / bootstrap_baselines: 将离线规则基准档案导入为冻结数据集；
#   - compare / comparison_rows: 对比同一数据集下两次运行，归类逐样本变化（improved/regressed 等）。

from __future__ import annotations

import json
import math
import re
import sqlite3
from collections import Counter, defaultdict
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path

from groundtruth.attack_types import (
    DEFAULT_ATTACK_TYPE,
    get_attack_type,
    labels_for,
    normalize_attack_type,
    attack_type_ids,
)
from loop.archive import detection_report, read_archive

# 允许的数据集切分名称。
SPLITS = ("train", "validation", "evaluation")
# 预测失败原因枚举。
ERRORS = ("timeout", "unavailable", "invalid_response")
# 预留给内置离线规则基准的版本名，不允许被 freeze_reviews 占用。
BASELINES = ("http-baseline-rules-v0", "text-baseline-rules-v0")
# compare 时计算差值的指标键列表。
METRICS = ("recall", "precision", "fpr", "valid_prediction_coverage", "end_to_end_detection_rate", "p95_ms")


def _row_attack_type(row: dict) -> str:
    """读取记录的攻击类型，缺省归一化为 SQLi。"""
    try:
        return normalize_attack_type(row.get("attack_type"))
    except ValueError:
        return DEFAULT_ATTACK_TYPE


def _known_labels() -> set[str]:
    """所有已登记攻击类型可用的独立标签集合（含 benign）。"""
    return {label for kind in attack_type_ids() for label in labels_for(kind)}


def _doc_attack_type(doc: dict) -> str:
    """从数据集文档推断主攻击类型：优先顶层字段，其次正样本标签。"""
    raw = doc.get("attack_type")
    if isinstance(raw, str) and raw != "mixed":
        try:
            return normalize_attack_type(raw)
        except ValueError:
            pass
    for row in doc.get("records", []):
        if row.get("request_label") != "benign":
            kind = row.get("attack_type")
            if isinstance(kind, str):
                try:
                    return normalize_attack_type(kind)
                except ValueError:
                    continue
    return DEFAULT_ATTACK_TYPE


class VersionConflict(ValueError):
    """版本/归属/唯一性冲突异常（继承 ValueError，供上层按参数错误处理）。"""
    pass


def _encode(value) -> bytes:
    """将对象编码为确定性 JSON 字节（键排序、无多余空格、不转义中文、拒绝 NaN/Inf）。

    摘要与持久化都依赖该编码，保证相同语义内容得到相同字节流。
    """
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def _read(content: bytes, digest: str) -> dict:
    """校验字节内容 sha256 等于 digest 后解析为 JSON 对象。

    异常：
      ValueError: 摘要不匹配（提示快照摘要校验失败）或 JSON 非法。
    """
    if sha256(content).hexdigest() != digest:
        raise ValueError("快照摘要校验失败")
    return json.loads(content)


def _token(value, field: str) -> str:
    """校验 value 形如安全标识符：1~100 个字母/数字/点/横线/下划线，且以字母数字开头。

    用于 dataset_version、feature_version、environment、request_id、检测器名称等。
    返回原值；不合规时抛出带字段名的 ValueError。
    """
    if not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}", value):
        raise ValueError(f"{field} 需要 1 到 100 个字母、数字、点、横线或下划线")
    return value


def _number(value, maximum: float, field: str) -> float:
    """校验 value 为 [0, maximum] 内的数字（拒绝 bool 与非数字），返回 float。

    异常：
      ValueError: 类型或范围不合法，错误信息带字段名。
    """
    if type(value) not in (float, int) or not 0 <= value <= maximum:
        raise ValueError(f"{field} 超出有效范围")
    return float(value)


def _now() -> str:
    """返回当前 UTC 时间的 ISO-8601 字符串。"""
    return datetime.now(timezone.utc).isoformat()


@contextmanager
def _database(root: Path, *, write: bool = False):
    """打开注册表数据库的上下文管理器。

    参数：
      root : 项目根目录；数据库固定位于 root/dataset/versions/registry.sqlite3。
      write: True 表示写事务：自动建目录、建表并使用 BEGIN IMMEDIATE 立即取得写锁；
             False 表示只读；数据库不存在时直接抛出 LookupError（而非创建空库）。
    产出：
      sqlite3.Connection，row_factory 设为 sqlite3.Row 以支持按列名访问。
    事务与并发：
      使用 closing(connect(...)) 确保连接关闭，同时 `with db:` 在正常退出时提交、
      异常时回滚；写模式下 BEGIN IMMEDIATE 串行化并发写者，避免升级锁死锁。
      连接 timeout=15 秒，表结构使用 IF NOT EXISTS 幂等创建。
    """
    file = root / "dataset" / "versions" / "registry.sqlite3"
    if not write and not file.exists():
        raise LookupError("暂无已冻结的数据集")
    if write:
        file.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(file, timeout=15)) as db, db:
        db.row_factory = sqlite3.Row
        if write:
            # 初始化三张表：数据集版本、切分归属、检测器运行记录。
            db.executescript("""
                CREATE TABLE IF NOT EXISTS datasets(
                    version TEXT PRIMARY KEY, digest TEXT NOT NULL, metadata TEXT NOT NULL, document BLOB NOT NULL
                );
                CREATE TABLE IF NOT EXISTS assignments(
                    identity TEXT PRIMARY KEY, split TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS runs(
                    id INTEGER PRIMARY KEY, dataset TEXT NOT NULL, detector TEXT NOT NULL,
                    summary TEXT NOT NULL, digest TEXT NOT NULL, predictions BLOB NOT NULL,
                    UNIQUE(dataset, detector)
                );
            """)
            # 立即获取写锁，保证后续读-判重-写入过程在并发下原子。
            db.execute("BEGIN IMMEDIATE")
        yield db


def _dataset(db, version: str) -> tuple[dict, dict]:
    """按版本名读取数据集文档与元数据，并校验摘要与版本一致性。

    参数：
      db     : 数据库连接。
      version: 数据集版本名。
    返回：
      (doc, meta) —— doc 为完整文档（含 records），meta 为不含 records 的元数据。
    异常：
      LookupError: 版本不存在。
      ValueError : 文档摘要不匹配，或元数据 dataset_digest/document 的 dataset_version 不一致。
    """
    row = db.execute("SELECT * FROM datasets WHERE version=?", (version,)).fetchone()
    if not row:
        raise LookupError("未找到冻结版本")
    doc = _read(row["document"], row["digest"])
    meta = json.loads(row["metadata"])
    if meta["dataset_digest"] != row["digest"] or doc["dataset_version"] != version:
        raise ValueError("清单与数据集不一致")
    return doc, meta


def _freeze(db, version: str, feature: str, environment: str, records: list[dict], *,
            provenance: str, excluded: int = 0) -> dict:
    """将一批已校验记录冻结为新的数据集版本并写入数据库。

    参数：
      db         : 处于写事务中的数据库连接。
      version    : 新数据集版本名（需符合 _token 且未被占用）。
      feature    : 特征版本名（如 lab_profile）。
      environment: 评估环境标识（如 offline-v1）。
      records    : 记录列表，每条需含 request_id、split、request_label、group、
                   campaign_id 等字段，可选 source_digest。
      provenance : 数据来源类型（如 "reviewed" 或离线档案的 evaluation_status）。
      excluded   : 冻结时因不可标识/重复而被排除的记录数，写入元数据备查。
    返回：
      写入数据库的元数据字典（不含 records，含 dataset_digest、created_at、counts 等）。
    异常：
      VersionConflict: 版本名已存在；同一来源组/轮次/请求/源摘要在本批内跨切分，
                       或与数据库已有 assignments 的切分冲突。
      ValueError     : 标识符非法、records 为空、存在重复 request_id、切分或标签非法。
    状态流转（归属登记）：
      - 每个请求派生多个身份键：
          group:<group>、campaign:<campaign_id>、request:<request_id>，
          若存在 source_digest 再加 source:<digest>；
      - 同一批内同一身份只能归属一个 split，否则视为组泄漏；
      - 借助临时表 proposed 与已有 assignments 做 JOIN 检查，冲突即拒绝；
      - 通过后用 INSERT OR IGNORE 把新身份写入 assignments（已有身份保持一致）；
      - 记录按 request_id 排序后编码并计算 sha256 作为数据集摘要，连同元数据写入。
    """
    _token(version, "数据集版本")
    _token(feature, "特征版本")
    _token(environment, "评估环境")
    if db.execute("SELECT 1 FROM datasets WHERE version=?", (version,)).fetchone():
        raise VersionConflict("该版本已经冻结，请使用新版本号")
    if not records:
        raise ValueError("没有已独立标注且标识唯一的记录")
    ids = set()
    assignments = {}
    normalized_records = []
    for row in records:
        rid = _token(row["request_id"], "请求 ID")
        if rid in ids:
            raise ValueError("数据集存在重复请求 ID")
        ids.add(rid)
        split = row["split"]
        kind = _row_attack_type(row)
        if split not in SPLITS or row["request_label"] not in labels_for(kind):
            raise ValueError("切分或独立标签无效")
        row = {**row, "attack_type": kind}
        normalized_records.append(row)
        # 一个请求同时绑定来源组、轮次、请求本身（以及可选的源内容摘要）四个维度，
        # 任一维度曾出现在其他切分都不允许，防止同组样本泄漏到评估集。
        identities = ["group:" + row["group"], "campaign:" + row["campaign_id"], "request:" + rid]
        if row.get("source_digest"):
            identities.append("source:" + row["source_digest"])
        for identity in identities:
            if assignments.setdefault(identity, split) != split:
                raise VersionConflict("同一来源组或轮次不能跨集合")
    records = normalized_records
    positive_types = {
        row.get("attack_type") or DEFAULT_ATTACK_TYPE
        for row in records if row["request_label"] != "benign"
    }
    dataset_attack_type = (
        next(iter(positive_types)) if len(positive_types) == 1
        else "mixed" if positive_types else DEFAULT_ATTACK_TYPE
    )
    # 先把本批身份放入临时表，再与历史 assignments 比对是否存在切分不一致。
    db.execute("CREATE TEMP TABLE proposed(identity TEXT PRIMARY KEY, split TEXT NOT NULL)")
    db.executemany("INSERT INTO proposed VALUES (?,?)", assignments.items())
    if db.execute("""SELECT 1 FROM proposed JOIN assignments USING(identity)
                     WHERE proposed.split != assignments.split LIMIT 1""").fetchone():
        raise VersionConflict("该来源组、轮次或请求已用于其他切分，请保持原有归属")
    db.execute("INSERT OR IGNORE INTO assignments SELECT * FROM proposed")
    # 排序保证内容摘要与插入顺序无关。
    records = sorted(records, key=lambda row: row["request_id"])
    doc = {"schema_version": 1, "dataset_version": version, "feature_version": feature,
           "environment": environment, "attack_type": dataset_attack_type,
           "provenance": provenance, "records": records}
    content = _encode(doc)
    counts = Counter(r["split"] for r in records)
    # 只统计评估切分中的正样本/负样本数，用于元数据快速概览。
    positives = sum(r["request_label"] != "benign" and r["split"] == "evaluation" for r in records)
    meta = {k: v for k, v in doc.items() if k != "records"}
    meta.update(dataset_digest=sha256(content).hexdigest(), created_at=_now(),
                counts={k: counts[k] for k in SPLITS}, excluded=excluded,
                positives=positives, negatives=counts["evaluation"] - positives,
                groups=len({r["group"] for r in records}))
    db.execute("INSERT INTO datasets VALUES (?,?,?,?)",
               (version, meta["dataset_digest"], json.dumps(meta), content))
    return meta


def freeze_reviews(root: Path, version: str, feature: str, environment: str, partitions: list[dict]) -> dict:
    """将多轮人工复核结果冻结为带切分的正式数据集版本。

    参数：
      root       : 项目根目录（决定注册表位置）。
      version    : 新版本名；不得与 BASELINES 保留名冲突。
      feature    : 特征版本名。
      environment: 评估环境标识。
      partitions : 分区列表，每项为：
                   {
                     "campaign_id": 轮次 id（同一轮只能选一次）,
                     "split": "train" | "validation" | "evaluation",
                     "group": 来源组标识,
                     "lab_id": 实验室标识,
                     "rows": [复核行, ...]  // 每行需含 identifiable、request_label、
                                              request_id、label_source、label_version、_source_digest
                   }
    返回：
      _freeze 返回的数据集元数据。
    异常：
      VersionConflict: 版本名被保留/重复；同一 campaign 出现多次；
                       相同请求内容（_source_digest）出现冲突的独立标签；
                       来源组等切分归属冲突。
      ValueError     : 某轮无有效标注；缺少某切分；某切分未同时包含 sqli 与 benign；
                       标识符非法。
    过滤规则：
      - 只保留 identifiable 为真且 request_label 属于对应攻击类型合法标签的行，其余计入 excluded；
      - 对带 _source_digest 的请求内容做全局去重：
          已有相同摘要且标签一致 -> 视为重复，计入 excluded 并跳过；
          已有相同摘要但标签不同 -> 抛 VersionConflict（内容相同却真值矛盾）；
          首次出现 -> 记录 seen_sources[digest] = label；
      - 要求 train/validation/evaluation 三个切分都存在且每个切分都同时包含
        正负两类标签，保证训练/验证/评估可用。
    """
    if version in BASELINES:
        raise VersionConflict("该版本名预留给已有基准")
    records = []
    excluded = 0
    seen = set()
    seen_sources = {}
    for part in partitions:
        cid, split = part["campaign_id"], part["split"]
        if cid in seen:
            raise VersionConflict("同一轮次只能选择一次")
        seen.add(cid)
        group = _token(part["group"], "来源组")
        valid = [
            row for row in part["rows"]
            if row["identifiable"] and row["request_label"] in labels_for(_row_attack_type(row))
        ]
        if not valid:
            raise ValueError(f"{cid} 尚无标识唯一的独立标注，请先复核")
        excluded += len(part["rows"]) - len(valid)
        for row in valid:
            digest = row["_source_digest"]
            if digest:
                previous = seen_sources.get(digest)
                if previous is not None:
                    if previous != row["request_label"]:
                        raise VersionConflict("相同请求内容存在冲突的独立标签")
                    # 相同内容且标签一致：作为重复样本排除，不重复进入数据集。
                    excluded += 1
                    continue
                seen_sources[digest] = row["request_label"]
            records.append({
                "campaign_id": cid, "group": group, "split": split, "lab_id": part["lab_id"],
                "request_id": row["request_id"], "request_label": row["request_label"],
                "attack_type": _row_attack_type(row),
                "label_source": row["label_source"], "label_version": row["label_version"],
                "source_digest": row["_source_digest"],
            })
    # 每个切分都必须存在，且同时包含 SQLi 与正常请求，避免评估指标退化。
    for split in SPLITS:
        rows = [row for row in records if row["split"] == split]
        if not rows:
            raise ValueError(f"数据集必须包含 {split} 集")
        labels = {row["request_label"] for row in rows}
        if "benign" not in labels or not any(label != "benign" for label in labels):
            raise ValueError(f"{split} 集需要同时包含攻击类型与正常请求")
    with _database(root, write=True) as db:
        return _freeze(db, version, feature, environment, records, provenance="reviewed", excluded=excluded)


def list_datasets(root: Path) -> list[dict]:
    """列出所有已冻结数据集版本的元数据，按插入时间倒序（最新在前）。

    参数：
      root: 项目根目录。
    返回：
      元数据字典列表；若注册表文件尚不存在则返回空列表（只读模式不创建库）。
    """
    if not (root / "dataset" / "versions" / "registry.sqlite3").exists():
        return []
    with _database(root) as db:
        return [json.loads(row[0]) for row in db.execute("SELECT metadata FROM datasets ORDER BY rowid DESC")]


def training_input(root: Path, version: str, config: str) -> dict:
    """导出指定数据集版本的训练/验证输入交接包。

    参数：
      root   : 项目根目录。
      version: 数据集版本名。
      config : 训练配置编号（需符合 _token）。
    返回：
      {
        "dataset_version", "dataset_digest", "feature_version",
        "training_config_ref": 训练配置编号,
        "schema_version": 1,
        "label_definition": {"benign": "正常请求", "sqli": "SQLi 请求"},
        "train": train 切分记录列表,
        "validation": validation 切分记录列表
      }
    异常：
      LookupError: 版本不存在。
      ValueError : 训练或验证切分为空；config 非法。
    说明：
      评估切分不会导出，仅用于后续独立评测，避免训练侧接触测试集。
    """
    with _database(root) as db:
        doc, meta = _dataset(db, version)
    result = {k: meta[k] for k in ("dataset_version", "dataset_digest", "feature_version")}
    positive_types = sorted({
        row.get("attack_type") or DEFAULT_ATTACK_TYPE
        for row in doc.get("records", []) if row.get("request_label") != "benign"
    })
    if not positive_types:
        positive_types = [_doc_attack_type(doc)]
    label_definition = {"benign": "正常请求"}
    for kind in positive_types:
        label_definition[kind] = "SQLi 请求" if kind == DEFAULT_ATTACK_TYPE else f"{get_attack_type(kind).display_name} 请求"
    result.update(training_config_ref=_token(config, "训练配置编号"), schema_version=1,
                  label_definition=label_definition)
    for split in ("train", "validation"):
        rows = [r for r in doc["records"] if r["split"] == split]
        if not rows:
            raise ValueError("训练交接需要训练、验证两组独立来源")
        result[split] = rows
    return result


def _binding(meta: dict) -> dict:
    """提取评估绑定的四个一致性字段：数据集版本、摘要、特征版本、环境。"""
    return {key: meta[key] for key in ("dataset_version", "dataset_digest", "feature_version", "environment")}


def _test_rows(doc: dict) -> list[dict]:
    """返回数据集文档中的评估切分记录；为空时抛出 ValueError。"""
    rows = [row for row in doc["records"] if row["split"] == "evaluation"]
    if not rows:
        raise ValueError("该版本没有评估切分")
    return rows


def prediction_template(root: Path, version: str) -> dict:
    """为指定数据集版本生成评估预测模板（待检测器逐条填写 score 或 error）。

    参数：
      root   : 项目根目录。
      version: 数据集版本名。
    返回：
      含绑定字段、默认 detector 占位（name/version 为空、threshold=0.5）以及
      predictions 列表（每条评估记录对应 {request_id, score: None}）的字典。
    """
    with _database(root) as db:
        doc, meta = _dataset(db, version)
    return {**_binding(meta), "detector": {"name": "", "version": "", "threshold": 0.5},
            "predictions": [{"request_id": row["request_id"], "score": None} for row in _test_rows(doc)]}


def _predictions(rows: list[dict], submitted, threshold: float,
                 attack_type: str | None = None) -> dict:
    """校验提交的预测列表并按阈值派生标签，返回按 request_id 索引的结果字典。

    参数：
      rows     : 评估切分记录（提供合法 request_id 全集）。
      submitted: 提交的逐条预测列表；必须与 rows 等长。
      threshold: 检测器判定阈值（score >= threshold 判为 sqli）。
    返回：
      {request_id: {"label": str|None, "error": str|None, "score": float|None, "latency_ms": float|None}}
    异常：
      ValueError: 提交列表长度不匹配、条目不是对象或含未知字段、request_id 非法/重复/
                  不属于评估集、错误条目同时给出 score/label、无效 error、
                  score 缺失/越界、显式 label 与按阈值推导结果不一致、latency_ms 非法。
    验收规则：
      - 必须逐条提供评估结果，不允许遗漏；未返回判定的记录须显式填写 error，
        从而把“检测器失败”如实计入指标而非静默丢弃；
      - 错误记录仅允许 request_id + error + 可选 latency_ms，label/score 必须为空；
      - 正常记录必须提供 [0,1] 的 score（缺失会触发 _number 报错），label 由阈值推导；
        若提交方额外声明了 label，必须与阈值推导结果一致；
      - latency_ms 允许 None，或 0~86,400,000（24 小时毫秒数）之间的数字；
      - request_id 必须属于冻结评估集且不能重复。
    """
    if not isinstance(submitted, list) or len(submitted) != len(rows):
        raise ValueError("需逐条提供评估结果，未返回判定的记录请显式填写 error")
    allowed = {row["request_id"] for row in rows}
    results = {}
    for item in submitted:
        if not isinstance(item, dict) or set(item) - {"request_id", "label", "score", "latency_ms", "error"}:
            raise ValueError("判定记录含未知字段")
        rid = _token(item.get("request_id"), "请求 ID")
        if rid not in allowed or rid in results:
            raise ValueError("请求 ID 重复或不属于该冻结评估集")
        error = item.get("error")
        latency = item.get("latency_ms")
        if latency is not None:
            latency = _number(latency, 86_400_000, "latency_ms")
        if error is not None:
            # 失败记录不能携带 score/label，且 error 必须来自预定义原因枚举。
            if error not in ERRORS or item.get("score") is not None or item.get("label") is not None:
                raise ValueError("失败记录须仅提供有效的 error 和可选耗时")
            score = label = None
        else:
            score = _number(item.get("score"), 1, "score")
            # 标签严格由阈值派生，防止提交方自定义标签与分数口径不一致。
            positive = attack_type or _row_attack_type(rows[0]) if rows else DEFAULT_ATTACK_TYPE
            label = positive if score >= threshold else "benign"
            if item.get("label", label) != label:
                raise ValueError("判定与声明的分数阈值不一致")
        results[rid] = dict(label=label, error=error, score=score, latency_ms=latency)
    return results


def _record(db, doc: dict, meta: dict, data: dict) -> dict:
    """校验一次检测器评估提交并作为不可变记录写入 runs 表。

    参数：
      db  : 数据库连接（写事务内）。
      doc : 数据集完整文档。
      meta: 数据集元数据。
      data: 提交内容：
            {
              **绑定字段(dataset_version, dataset_digest, feature_version, environment),
              "detector": {
                name, version, threshold,
                artifact_ref?, training_config_ref?, training_dataset_version?
              },
              "predictions": [...]
            }
    返回：
      {"id": 新记录自增 id, **summary} 作为接口返回。
    异常：
      ValueError     : 绑定字段不一致、缺少或非法检测器元信息、可选引用标识非法、
                       训练数据集特征版本不兼容或无训练切分、预测列表非法。
      VersionConflict: 同一数据集下相同检测器(name, version, threshold)已记录过。
    计算与副作用：
      1. 校验绑定字段与数据集 meta 完全一致（保证评估条件可追溯）；
      2. 校验 detector 必填与可选字段（均为安全 token），threshold 在 [0,1]；
         若给出 training_dataset_version，则加载该训练数据集，要求其 feature_version
         与当前数据集一致且至少存在一条 train 切分记录；
      3. 校验 predictions 并逐条组装 item（request_label + prediction），同时按
         lab_id 分组以计算分实验室指标；
      4. metrics = detection_report(items)，再追加 p95_ms（对已提供的延迟排序，
         用 ceil(0.95*n)-1 取最近秩分位）与 measured（非空延迟条数）；
      5. errors 统计各 error 原因出现次数，写入 summary（含绑定、detector、时间、
         指标、错误计数、by_lab）；
      6. 预测结果用 _encode 确定性序列化并计算 sha256 存入 predictions/digest，
         detector 身份用 [name, version, threshold] 的 JSON 表示，依赖表级
         UNIQUE(dataset, detector) 唯一约束捕获 IntegrityError 转为 VersionConflict；
      7. 返回插入 id 与 summary。
    """
    if not isinstance(data, dict) or any(data.get(k) != v for k, v in _binding(meta).items()):
        raise ValueError("数据集版本、摘要、特征版本或环境不匹配")
    detector = data.get("detector")
    if not isinstance(detector, dict):
        raise ValueError("缺少检测器元信息")
    info = {"name": _token(detector.get("name"), "检测器名称"),
            "version": _token(detector.get("version"), "检测器版本"),
            "threshold": _number(detector.get("threshold"), 1, "threshold")}
    for key in ("artifact_ref", "training_config_ref", "training_dataset_version"):
        if key in detector:
            info[key] = _token(detector[key], key)
    if "training_dataset_version" in info:
        # 若声明了训练数据集，必须能在本注册表中找到且特征版本一致、包含训练切分。
        train, _ = _dataset(db, info["training_dataset_version"])
        if train["feature_version"] != doc["feature_version"] or not any(r["split"] == "train" for r in train["records"]):
            raise ValueError("训练集没有训练切分或特征版本不兼容")
    rows = _test_rows(doc)
    attack_type = _doc_attack_type(doc)
    predictions = _predictions(rows, data.get("predictions"), info["threshold"], attack_type)
    items = []
    groups = defaultdict(list)
    for row in rows:
        item = {
            "request_label": row["request_label"],
            "attack_type": row.get("attack_type") or attack_type,
            "prediction": predictions[row["request_id"]],
        }
        items.append(item)
        groups[row["lab_id"]].append(item)
    metrics = detection_report(items, attack_type)
    # 只有提供了 latency_ms 的样本参与 p95 与 measured 统计。
    times = sorted(p["latency_ms"] for p in predictions.values() if p["latency_ms"] is not None)
    metrics.update(p95_ms=times[math.ceil(0.95 * len(times)) - 1] if times else None, measured=len(times))
    errors = Counter(p["error"] for p in predictions.values() if p["error"])
    summary = {**_binding(meta), "attack_type": attack_type, "detector": info,
               "recorded_at": _now(), "metrics": metrics,
               "errors": dict(errors),
               "by_lab": {k: detection_report(v, attack_type) for k, v in groups.items()}}
    payload = _encode(predictions)
    # 检测器身份由名称/版本/阈值构成，配合 UNIQUE(dataset, detector) 防止重复评估覆盖。
    identity = json.dumps([info["name"], info["version"], info["threshold"]])
    try:
        inserted = db.execute("INSERT INTO runs(dataset,detector,summary,digest,predictions) VALUES(?,?,?,?,?)",
                              (meta["dataset_version"], identity, json.dumps(summary), sha256(payload).hexdigest(), payload))
    except sqlite3.IntegrityError as exc:
        raise VersionConflict("本数据集下已有相同检测器、版本及阈值的结果") from exc
    return {"id": inserted.lastrowid, **summary}


def record_predictions(root: Path, version: str, data: dict) -> dict:
    """在指定冻结数据集版本上记录一次检测器评估结果（写事务封装）。

    参数：
      root   : 项目根目录。
      version: 数据集版本名。
      data   : 提交的预测与检测器信息（见 _record）。
    返回：
      _record 的返回字典（含新记录 id 与指标摘要）。
    """
    with _database(root, write=True) as db:
        doc, meta = _dataset(db, version)
        return _record(db, doc, meta, data)


def register_baseline(root: Path, version: str) -> dict:
    """将内置离线规则基准档案导入注册表并记录其规则检测结果。

    参数：
      root   : 项目根目录。
      version: 基准版本名，必须是 BASELINES 之一。
    返回：
      冻结后的数据集元数据。
    异常：
      ValueError     : 版本名不在 BASELINES；档案不是 offline 模式或检测器不是 rules；
                       档案校验失败。
      VersionConflict: 版本已存在（由 _freeze 检查）。
      OSError        : 档案目录缺失。
    流程：
      1. 校验版本名；
      2. 从 root/dataset/samples/<version> 读取并校验档案；
      3. 要求 gateway_mode == "offline" 且 detector.name == "rules"；
      4. 将档案样本逐条转换为记录：全部归入 evaluation 切分，
         group 与 campaign_id 取 manifest 的 campaign_id，
         source_digest 取 manifest.json 摘要（manifest_digest）；
      5. _freeze 时 feature_version 取 manifest.lab_profile、环境 "offline-v1"、
         provenance 取数据集元信息中的 evaluation_status（缺省 "unverified"）；
      6. 用档案中各样本的 prediction 直接调用 _record 记录规则检测器结果。
    """
    if version not in BASELINES:
        raise ValueError("未知基准")
    manifest, samples, manifest_digest = read_archive(root / "dataset" / "samples" / version)
    if manifest["gateway_mode"] != "offline" or manifest["detector"]["name"] != "rules":
        raise ValueError("需要离线规则基准")
    samples_meta = manifest.get("request_dataset") or manifest["text_dataset"]
    records = [
        {"request_id": row["request_id"], "label_source": row["label_source"],
         "request_label": row["request_label"], "label_version": row["label_version"],
         "campaign_id": manifest["campaign_id"], "lab_id": manifest["lab_id"],
         "split": "evaluation", "group": manifest["campaign_id"], "source_digest": manifest_digest}
        for row in samples
    ]
    with _database(root, write=True) as db:
        meta = _freeze(db, version, manifest["lab_profile"], "offline-v1", records,
                       provenance=samples_meta.get("evaluation_status", "unverified"))
        doc, _ = _dataset(db, version)
        _record(db, doc, meta, {
            **_binding(meta), "detector": manifest["detector"],
            "predictions": [{"request_id": s["request_id"], **s["prediction"]} for s in samples],
        })
        return meta


def bootstrap_baselines(root: Path) -> list[dict]:
    """导入仓库内置的两份离线基准档案为不可变评估集，并返回所有数据集概览。

    参数：
      root: 项目根目录。
    返回：
      所有数据集元数据列表（按插入倒序），每项附加 "runs" 历史运行列表。
    副作用：
      对尚不存在的基准版本调用 register_baseline 写入注册表；
      若并发/重复导入触发 VersionConflict 则忽略（幂等）。
    异常：
      OSError/ValueError: 基准档案读取或校验失败（非冲突类错误不吞掉）。
    说明：
      只有在注册表尚无该版本时才尝试导入，避免重复执行时报错。
    """
    existing = {item["dataset_version"] for item in list_datasets(root)}
    result = []
    for version in BASELINES:
        if version not in existing:
            try:
                register_baseline(root, version)
            except VersionConflict:
                pass
    with _database(root) as db:
        for row in db.execute("SELECT metadata FROM datasets ORDER BY rowid DESC"):
            meta = json.loads(row[0])
            meta["runs"] = history(root, meta["dataset_version"])
            result.append(meta)
    return result


def dataset_detail(root: Path, version: str) -> dict:
    """返回指定数据集版本的元数据，并附加该版本的运行历史列表 runs。"""
    with _database(root) as db:
        _, meta = _dataset(db, version)
    meta["runs"] = history(root, version)
    return meta


def history(root: Path, version: str) -> list[dict]:
    """返回指定数据集版本下所有检测器运行摘要，按 id 升序（记录先后顺序）。"""
    with _database(root) as db:
        return [{"id": row["id"], **json.loads(row["summary"])}
                for row in db.execute("SELECT id,summary FROM runs WHERE dataset=? ORDER BY id", (version,))]


def compare(root: Path, version: str, left: int, right: int) -> dict:
    """对比同一冻结数据集下两次运行的指标差异与逐样本标签变化。

    参数：
      root   : 项目根目录。
      version: 数据集版本名。
      left   : 基准运行 id。
      right  : 对比运行 id（必须与 left 不同）。
    返回：
      {
        "dataset_digest": 数据集摘要,
        "left": left, "right": right,
        "delta": {metric: right - left（保留 6 位小数；任一为 None 则 None）},
        "changes": {
          "both_missing": 两次都无有效标签,
          "lost": 左侧有效、右侧缺失,
          "recovered": 左侧缺失、右侧有效,
          "improved": 两侧标签不同且右侧等于真值,
          "regressed": 两侧标签不同且右侧不等于真值,
          "unchanged": 两侧标签相同（含都有效且相同或都为 None）
        }
      }
    异常：
      ValueError: left == right；任一运行不存在或不属于该数据集；
                  运行 summary 中的绑定字段与当前数据集不一致（评估条件不一致）。
    说明：
      逐样本分类只针对评估切分。若右侧标签与真值一致则计为 improved，
      否则计为 regressed（包括“从错变错但换了类别”的情况）；两侧都为 None 归 both_missing。
    """
    if left == right:
        raise ValueError("请选择两个不同的结果")
    with _database(root) as db:
        doc, meta = _dataset(db, version)
        runs = []
        for key in (left, right):
            row = db.execute("SELECT * FROM runs WHERE dataset=? AND id=?", (version, key)).fetchone()
            if not row:
                raise ValueError("仅允许对比同一冻结版本下的结果")
            summary = json.loads(row["summary"])
            if any(summary.get(k) != v for k, v in _binding(meta).items()):
                raise ValueError("评估条件不一致")
            # _read 会校验 predictions 字节内容的摘要，确保历史记录未被篡改。
            runs.append((summary["metrics"], _read(row["predictions"], row["digest"])))
    (a, old), (b, new) = runs
    changes = Counter()
    for row in _test_rows(doc):
        key = row["request_id"]
        x, y = old[key]["label"], new[key]["label"]
        if x is None or y is None:
            changes["both_missing" if x == y else "lost" if y is None else "recovered"] += 1
        elif x != y:
            changes["improved" if y == row["request_label"] else "regressed"] += 1
        else:
            changes["unchanged"] += 1
    # 指标差值：任一侧为 None（分母为 0 未定义）时差值也记为 None。
    delta = {k: round(b[k] - a[k], 6) if a[k] is not None and b[k] is not None else None for k in METRICS}
    return {"dataset_digest": meta["dataset_digest"], "left": left, "right": right,
            "delta": delta, "changes": dict(changes)}


def comparison_rows(root: Path, version: str, left: int, right: int, *,
                    offset: int = 0, limit: int = 50, changes_only: bool = True) -> dict:
    """分页返回两次运行在评估集上的逐请求对比明细。

    参数：
      root        : 项目根目录。
      version     : 数据集版本名。
      left, right : 要对比的两次运行 id（必须不同，且均属于该数据集并满足绑定一致性）。
      offset      : 分页起始偏移，负数按 0 处理。
      limit       : 每页数量，限制在 1~200 之间（默认 50）。
      changes_only: 为 True（默认）时跳过标签未变化的请求。
    返回：
      {
        "dataset_version", "left", "right",
        "total"  : 过滤后、分页前的条目总数,
        "offset" : 实际使用的起始偏移,
        "limit"  : 实际使用的页大小,
        "items"  : 当前页条目列表，每项为
                   {request_id, truth, left, right, change}
      }
    异常：
      ValueError: 运行不存在、不属于同一冻结版本，或评估条件不一致。
    状态归类：
      left==right -> unchanged；
      left 为 None -> 若 right 也 None 则 both_missing，否则 recovered；
      right 为 None -> lost；
      否则右侧标签等于真值 -> improved，不等 -> regressed。
    说明：
      与 compare 不同，这里不要求 left != right 的额外显式报错？实际两处都
      依赖查询与一致性校验；本函数额外负责分页与可选的仅变化过滤。
      （注意：函数内并未显式检查 left == right，若传入相同 id 所有条目均为 unchanged，
      在 changes_only=True 时会返回空 items。）
    """
    with _database(root) as db:
        doc, meta = _dataset(db, version)
        runs = []
        for run_id in (left, right):
            item = db.execute("SELECT * FROM runs WHERE dataset=? AND id=?", (version, run_id)).fetchone()
            if not item:
                raise ValueError("仅允许对比同一冻结版本下的结果")
            summary = json.loads(item["summary"])
            if any(summary.get(k) != v for k, v in _binding(meta).items()):
                raise ValueError("评估条件不一致")
            runs.append(_read(item["predictions"], item["digest"]))
    output = []
    for row in _test_rows(doc):
        rid = row["request_id"]
        old, new = runs[0][rid], runs[1][rid]
        if old["label"] == new["label"]:
            status = "unchanged"
        elif old["label"] is None:
            status = "recovered" if new["label"] is not None else "both_missing"
        elif new["label"] is None:
            status = "lost"
        else:
            status = "improved" if new["label"] == row["request_label"] else "regressed"
        if changes_only and status == "unchanged":
            continue
        output.append({"request_id": rid, "truth": row["request_label"], "left": old["label"],
                       "right": new["label"], "change": status})
    # 规范化分页参数：offset 最小为 0，limit 限制在 [1, 200]。
    start = max(0, offset)
    limit = max(1, min(200, limit))
    return {"dataset_version": version, "left": left, "right": right, "total": len(output),
            "offset": start, "limit": limit, "items": output[start:start + limit]}
