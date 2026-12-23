# 本模块负责离线评估档案（archive）的校验、冻结发布、读取与指标计算。
# 一个档案目录由三部分组成：
#   - manifest.json : 元数据（schema 版本、campaign/lab、网关模式、检测器信息、
#                     samples.jsonl 的 sha256 等）；
#   - samples.jsonl : 每行一个已归一化的请求样本（含独立标签、检测预测、网关动作、
#                     服务端真值结果与证据引用）；
#   - report.json   : 仅由 archive_offline_evaluation 自动生成，保存完整评估报告。
#
# 核心概念（标签体系）：
#   - request_label : 独立真值标签，仅允许 benign / sqli / unknown。旧版由检测器
#                     推断出的标签不允许冒充独立真值；离线档案额外允许 dataset_annotation。
#   - gateway_action: 网关对请求的处理动作 forwarded / blocked / forward_error / unknown。
#   - server_outcome: 服务端观察到的注入结果 success / failure / unknown / not_observed。
#                     被网关拦截（blocked）的请求必须为 not_observed；
#                     明确 success/failure 必须经过网关转发（forwarded）且带 evidence_ref。
#   - prediction    : 检测器输出，label 与 error 互斥；无 label 视为预测缺失/失败。
#
# 发布流程保证原子性：先在目标同级的临时目录写入并计算摘要，可选地在暂存目录上
# 直接运行 evaluate_archive 生成 report.json，最后 recheck 目标不存在并 rename 提交。
from __future__ import annotations

import json
from collections import Counter, defaultdict
from collections.abc import Iterable
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from groundtruth.attack_types import (
    DEFAULT_ATTACK_TYPE, is_known_attack_type, labels_for, normalize_attack_type,
)

# 档案格式版本：读取时要求 manifest.schema_version 严格等于该值。
SCHEMA_VERSION = 1
# 评估器版本标识，会拼接 manifest 摘要组成 evaluation_id，便于追溯报告由哪版逻辑生成。
EVALUATOR_VERSION = "archive-v1"
# 默认（SQLi）独立真值标签集合；其他攻击类型由 labels_for(attack_type) 给出。
LABELS = labels_for(DEFAULT_ATTACK_TYPE)
# 允许的独立标签来源：人工策展用例、人工复核；旧版推断标签不在此列。
LABEL_SOURCES = ("curated_case", "human_review")
# 服务端注入结果枚举。
OUTCOMES = ("success", "failure", "unknown", "not_observed")


def _object(value, field: str) -> dict:
    """校验 value 必须是字典（JSON object），否则抛出带字段名的 ValueError。

    参数：
      value: 待校验值。
      field: 用于错误信息的字段路径。
    返回：
      原字典对象（不复制）。
    """
    if not isinstance(value, dict):
        raise ValueError(f"{field} must be an object")
    return value


def _required_text(value, field: str) -> str:
    """校验 value 必须是非空、非纯空白的字符串，否则抛出 ValueError。

    参数：
      value: 待校验值。
      field: 用于错误信息的字段路径。
    返回：
      原字符串。
    """
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a non-empty string")
    return value


def _choice(value, options: tuple[str, ...], field: str) -> str:
    """校验 value 属于允许枚举 options，否则抛出列出合法值的 ValueError。

    参数：
      value  : 待校验值。
      options: 允许的字符串元组。
      field  : 用于错误信息的字段路径。
    返回：
      原值。
    """
    if value not in options:
        raise ValueError(f"{field} must be one of {', '.join(options)}")
    return value


def _manifest(data: dict) -> dict:
    """校验并规范化档案 manifest（也可能是输入 metadata），返回白名单字段字典。

    参数：
      data: 原始字典，来自 metadata JSON、manifest.json 或 archive_offline_evaluation 入参。
    返回：
      仅包含已知字段的规范化 manifest；若 gateway_mode == "offline"，还会保留
      text_dataset 或 request_dataset 中的一个对象字段。
    异常：
      ValueError: 缺少必填文本字段、detector 不是对象、threshold 不在 [0,1]、
                  gateway_mode 非法，或 offline 模式下数据集描述数量不为 1。
    说明：
      - threshold 用 type(...) not in (int, float) 校验，避免 bool 被当作数字通过。
      - baseline_version 可为 None；非 None 时要求非空字符串。
      - offline 档案用于无实时网关的离线基线评估，必须且只能携带一个数据集描述
        （文本 CSV 或 HTTP 请求用例），两者同时出现或都缺失都视为非法。
    """
    detector = _object(data.get("detector"), "detector")
    threshold = detector.get("threshold")
    # 严格类型检查：bool 是 int 子类，必须排除；阈值限定在 [0, 1]。
    if type(threshold) not in (int, float) or not 0 <= threshold <= 1:
        raise ValueError("detector.threshold must be a number between 0 and 1")
    baseline = data.get("baseline_version")
    if baseline is not None:
        _required_text(baseline, "baseline_version")
    try:
        attack_type = normalize_attack_type(data.get("attack_type"), default=DEFAULT_ATTACK_TYPE)
    except ValueError as exc:
        raise ValueError(str(exc)) from exc
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "campaign_id": _required_text(data.get("campaign_id"), "campaign_id"),
        "source": _required_text(data.get("source"), "source"),
        "lab_id": _required_text(data.get("lab_id"), "lab_id"),
        "lab_profile": _required_text(data.get("lab_profile"), "lab_profile"),
        "attack_type": attack_type,
        "gateway_mode": _choice(data.get("gateway_mode"), ("observe", "block", "offline"), "gateway_mode"),
        "detector": {
            "name": _required_text(detector.get("name"), "detector.name"),
            "version": _required_text(detector.get("version"), "detector.version"),
            "threshold": threshold,
        },
        "baseline_version": baseline,
    }
    if manifest["gateway_mode"] == "offline":
        # 离线档案必须且只能声明一种离线数据集；不能同时带两种，避免报告语义不清。
        datasets = [field for field in ("text_dataset", "request_dataset") if field in data]
        if len(datasets) != 1:
            raise ValueError("offline archives require one text_dataset or request_dataset")
        field = datasets[0]
        manifest[field] = _object(data[field], field)
    return manifest


def _request(data: dict) -> dict:
    """校验并规范化样本的 request 上下文（可选 method/route/locations）。

    参数：
      data: request 字典，字段均可缺省。
    返回：
      规范化后的字典，仅保留存在的字段：
        - method   : 非空字符串（若提供）；
        - route    : 以单个 "/" 开头的路径模板，禁止 "//"、查询串 ? 与片段 #；
        - locations: 去重排序后的输入位置列表，元素必须属于
                     query / body-form / body-json / header。
    异常：
      ValueError: 字段类型或取值非法。
    说明：
      route 限制为纯路径模板，防止把 host 或 query/fragment 混入档案导致
      跨位置分组统计与安全审计口径不一致。
    """
    context = {}
    if data.get("method") is not None:
        context["method"] = _required_text(data["method"], "request.method")
    if data.get("route") is not None:
        route = _required_text(data["route"], "request.route")
        if not route.startswith("/") or route.startswith("//") or any(c in route for c in "?#"):
            raise ValueError("request.route must be a path template without a host, query or fragment")
        context["route"] = route
    if "locations" in data:
        locations = data["locations"]
        if not isinstance(locations, list) or any(
            location not in ("query", "body-form", "body-json", "header") for location in locations
        ):
            raise ValueError("request.locations must list supported input locations")
        # 排序去重，保证同一语义请求在不同输入顺序下生成相同的档案内容。
        context["locations"] = sorted(set(locations))
    return context


def _prediction(data: dict, detector: dict, attack_type: str = DEFAULT_ATTACK_TYPE) -> dict:
    """校验并规范化检测器预测记录。

    参数：
      data    : prediction 字典，可含 name/version/label/error/score/latency_ms。
      detector: manifest 中的 detector 字典，用于校验 name/version 一致性。
    返回：
      仅含 label/error 及可选 score/latency_ms 的字典；缺失字段显式为 None。
    异常：
      ValueError: name/version 与档案检测器冲突；label 不在 LABELS；
                  error 不在允许枚举；label 与 error 同时存在；
                  score 不在 [0,1]（或为 bool/非数字）；latency_ms 为负或无穷大。
    说明：
      - label 与 error 互斥：要么给出有效预测标签，要么记录失败原因。
      - score 上限为 1；latency_ms 只要求非负有限（上限 inf 但仍拒绝 inf 本身）。
      - 显式检查 value == float("inf") 是因为 inf <= inf 的区间判断会放行无穷值。
    """
    for field in ("name", "version"):
        if data.get(field) not in (None, detector[field]):
            raise ValueError(f"prediction.{field} conflicts with the archive detector")
    label = data.get("label")
    error = data.get("error")
    allowed_labels = labels_for(attack_type)
    if label is not None:
        _choice(label, allowed_labels, "prediction.label")
    if error is not None:
        _choice(error, ("timeout", "unavailable", "invalid_response"), "prediction.error")
        if label is not None:
            raise ValueError("prediction cannot contain both label and error")
    result = {"label": label, "error": error}
    for field, upper_bound in (("score", 1), ("latency_ms", float("inf"))):
        value = data.get(field)
        if value is None:
            continue
        # 拒绝 bool（int 子类）；要求处于 [0, upper_bound] 且不是正无穷。
        if type(value) not in (int, float) or not 0 <= value <= upper_bound or value == float("inf"):
            raise ValueError(f"prediction.{field} is outside its valid range")
        result[field] = value
    if "scores" in data:
        scores = data["scores"]
        if not isinstance(scores, dict):
            raise ValueError("prediction.scores must be an object")
        normalized = {}
        for kind, value in scores.items():
            if not is_known_attack_type(kind):
                raise ValueError("prediction.scores contains an unknown attack type")
            if type(value) not in (int, float) or not 0 <= value <= 1 or value == float("inf"):
                raise ValueError("prediction.scores is outside its valid range")
            normalized[kind] = value
        result["scores"] = normalized
    return result


def _sample(data: dict, manifest: dict) -> dict:
    """校验并规范化单条样本记录，统一标签、网关动作与服务端结果的约束关系。

    参数：
      data    : samples.jsonl 中的一行或内存中的样本字典。
      manifest: 已校验的 manifest，用于核对 campaign_id/lab_id 一致性。
    返回：
      归一化后的样本字典：
        campaign_id, lab_id, request_id, request, request_label, label_source,
        label_version, prediction, gateway_action, server_outcome, evidence_ref。
    异常：
      ValueError: 任何字段格式非法或语义组合不成立（见下）。
    标签处理逻辑：
      - request_label 缺省为 "unknown"，必须在 benign/sqli/unknown 中。
      - label_source 必须是 LABEL_SOURCES 之一；离线档案额外允许 dataset_annotation。
      - 若 label 为 unknown、来源不受信任或缺少 label_version，则三者统一清空为
        ("unknown", None, None)，从而把“没有独立真值的记录”排除在指标分母之外，
        防止旧版推断标签被当成 ground truth。
      - 否则 label_version 必须是非空字符串。
    网关/服务端一致性：
      - gateway_action 缺省 "unknown"；blocked 时默认 server_outcome=not_observed，
        其他情况默认 unknown。
      - outcome 为 success/failure 或存在 evidence_ref 时，evidence_ref 必须非空。
      - blocked 的请求不可能被靶场观测到，因此 outcome 必须为 not_observed。
      - 确认的 success/failure 必须由网关 forward 到达实验室，故要求 action=forwarded。
    """
    request_id = _required_text(data.get("request_id"), "request_id")
    # campaign_id 与 lab_id 必须与档案清单完全一致。
    for field in ("campaign_id", "lab_id"):
        if data.get(field) != manifest[field]:
            raise ValueError(f"{field} conflicts with the archive manifest")

    allowed_labels = labels_for(manifest["attack_type"])
    label = _choice(data.get("request_label", "unknown"), allowed_labels + ("unknown",), "request_label")
    source = data.get("label_source")
    label_version = data.get("label_version")
    # 旧版推断标签永远不能当作独立真值；离线数据集标注仅允许用于 offline 档案。
    label_sources = LABEL_SOURCES
    if manifest["gateway_mode"] == "offline":
        label_sources += ("dataset_annotation",)
    if label == "unknown" or source not in label_sources or not label_version:
        label, source, label_version = "unknown", None, None
    else:
        _required_text(label_version, "label_version")

    action = _choice(
        data.get("gateway_action", "unknown"),
        ("forwarded", "blocked", "forward_error", "unknown"),
        "gateway_action",
    )
    # 被拦截的请求默认“未观测”，否则结果未知。
    default_outcome = "not_observed" if action == "blocked" else "unknown"
    outcome = _choice(data.get("server_outcome", default_outcome), OUTCOMES, "server_outcome")
    evidence = data.get("evidence_ref")
    # 只要给出证据引用，或结果被确认为成功/失败，就必须带非空 evidence_ref。
    if evidence is not None or outcome in ("success", "failure"):
        _required_text(evidence, "evidence_ref")
    if action == "blocked" and outcome != "not_observed":
        raise ValueError("blocked requests must have server_outcome=not_observed")
    if outcome in ("success", "failure") and action != "forwarded":
        raise ValueError("a confirmed server outcome requires gateway_action=forwarded")

    return {
        "campaign_id": manifest["campaign_id"],
        "lab_id": manifest["lab_id"],
        "request_id": request_id,
        "request": _request(_object(data.get("request", {}), "request")),
        "request_label": label,
        "label_source": source,
        "label_version": label_version,
        "attack_type": manifest["attack_type"],
        "prediction": _prediction(
            _object(data.get("prediction", {}), "prediction"), manifest["detector"],
            manifest["attack_type"],
        ),
        "gateway_action": action,
        "server_outcome": outcome,
        "evidence_ref": evidence,
    }


def _read_samples(content: bytes, manifest: dict) -> list[dict]:
    """从 samples.jsonl 字节内容解析并校验全部样本。

    参数：
      content : samples.jsonl 原始字节（允许 UTF-8 BOM）。
      manifest: 已校验的 manifest。
    返回：
      归一化样本列表；文件为空（无有效行）时由 _validate_samples 抛出 ValueError。
    异常：
      ValueError: 解码失败、某行非合法 JSON，或样本校验失败（错误信息带行号）。
    说明：
      yield number（从 1 开始）与解析后的对象给 _validate_samples 统一校验，
      这样行内校验错误也能带上准确行号。
    """
    def rows():
        """按原始行号解析非空 JSONL 行，产出 (行号, 对象)；解析失败时带行号抛 ValueError。"""
        # utf-8-sig 自动剥离可能存在的 BOM；以换行切分并跳过空行，行号保持原始行号。
        for number, line in enumerate(content.decode("utf-8-sig").split("\n"), start=1):
            if line.strip():
                try:
                    yield number, json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ValueError(f"samples line {number}: {exc}") from exc

    return _validate_samples(rows(), manifest)


def _validate_samples(rows: Iterable[tuple[int, dict]], manifest: dict) -> list[dict]:
    """逐行校验样本并检查 request_id 唯一性与非空约束。

    参数：
      rows    : (行号, 原始对象) 的可迭代序列。
      manifest: 已校验的 manifest。
    返回：
      校验通过后的样本列表（顺序与输入一致）。
    异常：
      ValueError: 某行不是对象、字段校验失败、request_id 重复，或没有任何样本。
    说明：
      通过 try/except 把内部错误统一包装为 "samples line N: ..."，便于定位问题行；
      重复 request_id 会被直接拒绝，因为后续真值回填与指标按 request_id 关联。
    """
    samples: list[dict] = []
    request_ids: set[str] = set()
    for number, data in rows:
        try:
            sample = _sample(_object(data, "sample"), manifest)
            request_id = sample["request_id"]
            if request_id in request_ids:
                raise ValueError(f"duplicate request_id {request_id!r}")
        except ValueError as exc:
            raise ValueError(f"samples line {number}: {exc}") from exc
        request_ids.add(request_id)
        samples.append(sample)
    if not samples:
        raise ValueError("the archive must contain at least one sample")
    return samples


def create_archive(metadata_path: Path, samples_path: Path, destination: Path) -> dict:
    """校验本地 metadata 与 samples 文件，并将其发布为一个新的档案目录。

    参数：
      metadata_path: 元数据 JSON 文件路径（允许 UTF-8 BOM）。
      samples_path : 样本 JSONL 文件路径。
      destination  : 目标档案目录；必须尚不存在。
    返回：
      发布后的 manifest 字典（包含计算得到的 samples_sha256）。
    异常：
      FileExistsError: destination 已存在。
      ValueError     : JSON/字段校验失败。
      OSError        : 文件读写失败。
    副作用：
      在 destination 创建目录，写入 manifest.json 与 samples.jsonl，不生成 report.json。
    """
    metadata = _object(json.loads(metadata_path.read_text(encoding="utf-8-sig")), "metadata")
    manifest = _manifest(metadata)
    samples = _read_samples(samples_path.read_bytes(), manifest)
    return _publish_archive(manifest, samples, destination)


def archive_offline_evaluation(metadata: dict, rows: Iterable[dict], destination: Path) -> dict:
    """把内存中的离线基线评估结果直接发布为带 report.json 的档案目录。

    参数：
      metadata   : 元数据字典（需包含 offline 模式与 text_dataset/request_dataset）。
      rows       : 样本字典可迭代对象（行号从 1 开始由内部 enumerate 提供）。
      destination: 目标档案目录；必须尚不存在。
    返回：
      publish 阶段生成的评估报告（即 report.json 的内容）。
    异常：
      FileExistsError / ValueError / OSError。
    说明：
      与 create_archive 的区别是样本不经过磁盘 JSONL，且发布时立即在暂存目录上
      运行 evaluate_archive 生成 report.json，因此返回报告而非 manifest。
    """
    manifest = _manifest(metadata)
    samples = _validate_samples(enumerate(rows, start=1), manifest)
    return _publish_archive(manifest, samples, destination, save_report=True)


def _publish_archive(
    manifest: dict, samples: list[dict], destination: Path, *, save_report: bool = False
) -> dict:
    """将已校验的 manifest 与样本原子地写入目标目录。

    参数：
      manifest   : 已校验的 manifest（会被原地补充 samples_sha256）。
      samples    : 已校验的样本列表。
      destination: 最终档案目录路径。
      save_report: 为 True 时额外在档案内运行评估并写入 report.json。
    返回：
      save_report=True 返回评估报告字典；否则返回更新后的 manifest 字典。
    异常：
      FileExistsError: 目标目录在开始时或提交前已存在（并发竞争保护）。
      OSError / ValueError: 写入或评估失败。
    实现要点：
      1. 任何写入前先检查 destination 不存在；
      2. 序列化样本并计算 sha256 写入 manifest["samples_sha256"]；
      3. 在 destination 同级的临时目录中构建 archive 目录，保证 rename 跨卷原子；
      4. 若 save_report，则在 staged 目录上调用 evaluate_archive 并写 report.json；
      5. rename 前再次检查 destination（防并发写入），随后 staged.rename(destination) 提交。
      任何中途失败时临时目录会被 TemporaryDirectory 自动清理，不会留下半成品档案。
    """
    if destination.exists():
        raise FileExistsError(f"archive already exists: {destination}")
    # 统一以 ensure_ascii=False + 每行一个 JSON 对象序列化，摘要基于这段确定的字节内容。
    content = "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in samples).encode("utf-8")
    manifest["samples_sha256"] = sha256(content).hexdigest()

    destination.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=destination.parent) as workdir:
        staged = Path(workdir) / "archive"
        staged.mkdir()
        (staged / "samples.jsonl").write_bytes(content)
        (staged / "manifest.json").write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        if save_report:
            # 在暂存目录直接评估，此时 manifest 已包含 samples_sha256，可被 read_archive 校验通过。
            report = evaluate_archive(staged)
            (staged / "report.json").write_text(
                json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
            )
        if destination.exists():
            raise FileExistsError(f"archive already exists: {destination}")
        staged.rename(destination)
    return report if save_report else manifest


def _ratio(numerator: int, denominator: int) -> float | None:
    """安全计算比率：分母为 0 返回 None，否则四舍五入到 4 位小数。"""
    return round(numerator / denominator, 4) if denominator else None


def detection_report(samples: list[dict], attack_type: str = DEFAULT_ATTACK_TYPE) -> dict:
    """仅对“已有独立真值标签且预测有效”的样本计算检测指标，并报告覆盖情况。

    参数：
      samples: 归一化样本列表。
    返回：
      {
        total/tp/fp/tn/fn           : 有效预测样本上的混淆矩阵，
                                      真值 = request_label（sqli 为正类），
                                      预测 = prediction.label（sqli 为正类）；
        recall/precision/fpr/accuracy: 基于上述四格；分母为 0 时为 None；
        end_to_end_detection_rate   : TP / (TP + FN + 正类预测失败数)，
                                      把预测缺失/失败的 SQLi 也计入召回分母，
                                      衡量端到端不漏报的能力；
        valid_prediction_coverage   : total / known_labels，即独立标注样本中
                                      成功给出有效预测的比例；
        known_labels                : 带独立标签（sqli/benign）的全部样本数；
        excluded                    : pending_label（标签为 unknown 的样本数）与
                                      missing_or_failed_prediction（预测为空的已标注样本数）；
        missing_or_failed_positive/negative_predictions: 按真值正/负拆分的预测失败数。
      }
    说明：
      - 预测为 None（未运行、超时、不可用或响应非法）的样本不进入四格混淆矩阵，
        而是单独记录为 prediction failure，避免把“没预测”错误算成某个类别。
      - excluded.pending_label 用 len(samples) - known 计算，即标签为 unknown 的记录数。
    """
    # counts[(真值标签, 预测标签)]，预测标签可能为 None（失败/缺失）。
    positive = normalize_attack_type(attack_type)
    counts = Counter((sample["request_label"], sample["prediction"]["label"]) for sample in samples)
    tp, fn = counts[positive, positive], counts[positive, "benign"]
    fp, tn = counts["benign", positive], counts["benign", "benign"]
    total = tp + fp + tn + fn
    positive_failures = counts[positive, None]
    negative_failures = counts["benign", None]
    known = total + positive_failures + negative_failures
    return {
        "attack_type": positive,
        "total": total,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "recall": _ratio(tp, tp + fn),
        "precision": _ratio(tp, tp + fp),
        "fpr": _ratio(fp, fp + tn),
        "accuracy": _ratio(tp + tn, total),
        # 端到端检出率：预测失败的 SQLi 也视为漏报，纳入分母。
        "end_to_end_detection_rate": _ratio(tp, tp + fn + positive_failures),
        "valid_prediction_coverage": _ratio(total, known),
        "known_labels": known,
        "excluded": {
            "pending_label": len(samples) - known,
            "missing_or_failed_prediction": positive_failures + negative_failures,
        },
        "missing_or_failed_positive_predictions": positive_failures,
        "missing_or_failed_negative_predictions": negative_failures,
    }


def _server_report(samples: list[dict], attack_type: str = DEFAULT_ATTACK_TYPE) -> dict:
    """统计全量样本与该攻击类型真值样本的服务端结果分布。

    参数：
      samples: 归一化样本列表。
    返回：
      {
        outcomes           : 所有样本的 server_outcome 计数（含零值项）；
        sqli_outcomes      : request_label == "sqli" 样本的 server_outcome 计数；
        sqli_confirmed     : SQLi 样本中结果被确认（success + failure）的数量；
        sqli_success_rate  : success / confirmed（无确认样本时为 None）。
      }
    说明：
      unknown 与 not_observed 表示未确认/未观测（例如被拦截或无法判断），
      不计入成功率分母，避免把“没观察到”当作失败。
    """
    positive = normalize_attack_type(attack_type)
    overall = Counter(sample["server_outcome"] for sample in samples)
    attack = Counter(sample["server_outcome"] for sample in samples if sample["request_label"] == positive)
    confirmed = attack["success"] + attack["failure"]
    report = {
        "attack_type": positive,
        "outcomes": {outcome: overall[outcome] for outcome in OUTCOMES},
        "attack_outcomes": {outcome: attack[outcome] for outcome in OUTCOMES},
        "attack_confirmed": confirmed,
        "attack_success_rate": _ratio(attack["success"], confirmed),
    }
    if positive == DEFAULT_ATTACK_TYPE:
        report.update({
            "sqli_outcomes": report["attack_outcomes"],
            "sqli_confirmed": confirmed,
            "sqli_success_rate": report["attack_success_rate"],
        })
    return report


def _detection_by_location(samples: list[dict], attack_type: str = DEFAULT_ATTACK_TYPE) -> dict:
    """按请求输入位置（query/body-form/body-json/header）分组计算检测指标。

    参数：
      samples: 归一化样本列表。
    返回：
      {location: detection_report(rows)}，location 按字典序排序。
    说明：
      一个样本可能涉及多个输入位置（request.locations），因此会被同时计入多个分组；
      没有候选位置的样本归入 "no_candidates" 分组，避免丢失统计。
      仅当 manifest 含 request_dataset（HTTP 请求基线）时 report 才包含该字段。
    """
    groups = defaultdict(list)
    for sample in samples:
        for location in sample["request"].get("locations") or ["no_candidates"]:
            groups[location].append(sample)
    return {location: detection_report(rows, attack_type) for location, rows in sorted(groups.items())}


def read_archive(directory: Path) -> tuple[dict, list[dict], str]:
    """读取并校验已冻结的档案目录，返回 manifest、样本列表与 manifest 原始摘要。

    参数：
      directory: 档案目录路径，内含 manifest.json 与 samples.jsonl。
    返回：
      (manifest, samples, manifest_digest)
        - manifest      : 规范化后的 manifest（含验证过的 samples_sha256）；
        - samples       : 校验通过的归一化样本列表；
        - manifest_digest: manifest.json 原始字节的 sha256，用于生成 evaluation_id。
    异常：
      OSError : 文件缺失或不可读。
      ValueError: schema_version 类型/值不支持、manifest 字段非法、
                  samples.jsonl 摘要与 manifest 不符，或样本内容非法。
    说明：
      schema_version 要求为严格 int（排除 bool）且等于 SCHEMA_VERSION；
      先校验内容摘要再解析样本，确保评估基于未被篡改的冻结内容。
    """
    manifest_bytes = (directory / "manifest.json").read_bytes()
    data = _object(json.loads(manifest_bytes.decode("utf-8-sig")), "manifest")
    if type(data.get("schema_version")) is not int or data["schema_version"] != SCHEMA_VERSION:
        raise ValueError(f"unsupported archive schema_version: {data.get('schema_version')!r}")
    manifest = _manifest(data)
    content = (directory / "samples.jsonl").read_bytes()
    digest = sha256(content).hexdigest()
    if data.get("samples_sha256") != digest:
        raise ValueError("samples.jsonl does not match manifest samples_sha256")
    manifest["samples_sha256"] = digest
    samples = _read_samples(content, manifest)
    return manifest, samples, sha256(manifest_bytes).hexdigest()


def evaluate_archive(directory: Path) -> dict:
    """读取档案并生成完整评估报告。

    参数：
      directory: 已冻结的档案目录。
    返回：
      报告字典：
        evaluation_id     : EVALUATOR_VERSION + "-" + manifest 摘要；
        evaluator_version : 评估器版本；
        archive           : 规范化 manifest；
        samples           : 样本总数；
        detection         : detection_report 结果；
        prediction_errors : 无有效预测标签的样本按 error 原因（缺失记为 "missing"）计数；
        server            : _server_report 结果；
        detection_by_location: 仅当 manifest 含 request_dataset 时出现，
                            按输入位置分组的检测指标。
    异常：
      OSError / ValueError: 档案读取或校验失败。
    """
    manifest, samples, manifest_digest = read_archive(directory)
    attack_type = manifest["attack_type"]
    # 统计预测缺失/失败原因：label 为 None 时按 error 归类，无 error 字段记为 "missing"。
    errors = Counter(
        sample["prediction"]["error"] or "missing"
        for sample in samples
        if sample["prediction"]["label"] is None
    )
    report = {
        "evaluation_id": EVALUATOR_VERSION + "-" + manifest_digest,
        "evaluator_version": EVALUATOR_VERSION,
        "attack_type": attack_type,
        "archive": manifest,
        "samples": len(samples),
        "detection": detection_report(samples, attack_type),
        "prediction_errors": dict(sorted(errors.items())),
        "server": _server_report(samples, attack_type),
    }
    if "request_dataset" in manifest:
        report["detection_by_location"] = _detection_by_location(samples, attack_type)
    return report
