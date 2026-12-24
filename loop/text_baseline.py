# 本模块实现文本离线基线：读取带标签的 CSV 语料（source/text/label），
# SQLi 专用隔离工具：规则 v0 历史基线复现固定以 sqli 为目标，不参与多攻击类型公共闭环。
# 排除来自训练数据源的文本与去空白后的重复文本，用规则检测器 rules v0 打分，
# 并通过 archive_offline_evaluation 冻结为离线评估档案。
# 用途：在无实时网关的情况下，为纯文本 SQLi 检测提供可复现的基准指标。
#
# 数据处理要点：
#   - CSV 必须含唯一列名且包含 source、text、label 三列；label 只接受 0/1；
#   - source 字段（不区分大小写）包含 "train_dataset" 的文本视为训练来源，
#     这些文本及与其去空白后相同的文本都会被排除，避免训练/评估泄漏；
#   - 文本去首尾空白后作为去重键；重复文本若标签冲突直接报错，否则只保留首次出现；
#   - 每条样本以 GET /text-benchmark?text=<原文> 的形式归一化后交给规则检测器。
from __future__ import annotations

import csv
import io
from collections.abc import Iterator
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

from gateway.detector.rules_v0 import RulesDetector
from gateway.normalize import normalize_request
from loop.archive import archive_offline_evaluation

# CSV 标签到归档标签的映射：只接受 "0"/"1" 两种取值。
CSV_LABELS = {"0": "benign", "1": "sqli"}
# 离线文本请求统一使用的虚拟路由，仅用于归一化与报告展示。
ROUTE = "/text-benchmark"


@dataclass(frozen=True, slots=True)
class CorpusRow:
    """CSV 语料中的一条有效记录（不可变）。

    字段：
      number: CSV 数据行号（从 1 开始，不含表头），用于生成 request_id 与错误定位。
      source: 数据来源标识（如数据集名称），用于训练来源过滤。
      text  : 原始待检测文本。
      label : 规范化后的真值标签（benign 或 sqli）。
    """
    number: int
    source: str
    text: str
    label: str


def _read_corpus(content: bytes) -> list[CorpusRow]:
    """解析并校验 CSV 语料字节内容。

    参数：
      content: CSV 原始字节（允许 UTF-8 BOM；newline="" 交给 csv 模块处理换行）。
    返回：
      CorpusRow 列表，保留原始行序。
    异常：
      ValueError: 列名重复或缺少 source/text/label；某行字段数不匹配；
                  label 不是 0/1；source 或 text 为空白；CSV 语法错误。
    说明：
      - 使用 csv.DictReader(..., strict=True) 严格模式；
      - 表头使用去重检查，防止重复列名导致取值歧义；
      - DictReader 遇到多余字段会把 None 键写入行字典，缺字段则值为 None，
        因此用 `None in row or any(v is None ...)` 检测列数不一致。
    """
    reader = csv.DictReader(io.StringIO(content.decode("utf-8-sig"), newline=""), strict=True)
    try:
        fields = reader.fieldnames or []
        if len(set(fields)) != len(fields) or not {"source", "text", "label"}.issubset(fields):
            raise ValueError("CSV must have unique columns including source, text, and label")
        rows = []
        for number, row in enumerate(reader, start=1):
            if None in row or any(value is None for value in row.values()):
                raise ValueError(f"invalid field count in CSV record {number}")
            # 去除标签空白后映射为 benign/sqli；非法标签或空字段直接报错。
            label = CSV_LABELS.get(row["label"].strip())
            if label is None or not row["source"].strip() or not row["text"].strip():
                raise ValueError(f"CSV record {number} requires source, text and a label of 0 or 1")
            rows.append(CorpusRow(number, row["source"], row["text"], label))
    except csv.Error as exc:
        raise ValueError(f"invalid CSV near line {reader.line_num}: {exc}") from exc
    return rows


def _select(rows: list[CorpusRow]) -> tuple[list[CorpusRow], dict]:
    """过滤训练来源/重复文本并生成数据选择计数。

    参数：
      rows: 已解析的语料行列表。
    返回：
      (selected_rows, counts)
        - selected_rows: 保序的待评估行列表（每个去空白文本只保留首次出现）；
        - counts: 统计字典，包含 input（输入行数）、
                  excluded_training_source_or_duplicate（因训练来源或与训练文本重复被排除）、
                  duplicates（被去重跳过的重复行数）、evaluated（最终评估行数）。
    异常：
      ValueError: 同一去空白文本出现互相冲突的标签（列出两条记录行号）。
    说明：
      训练文本集合来自所有 source 中包含 "train_dataset"（不区分大小写）的行；
      任何文本只要去空白后等于训练文本集合中的某项就会被排除，即使它来自其他来源，
      以此避免训练集文本泄露进评估集。
    """
    training_texts = {row.text.strip() for row in rows if "train_dataset" in row.source.casefold()}
    selected: dict[str, CorpusRow] = {}
    counts = {"input": len(rows), "excluded_training_source_or_duplicate": 0, "duplicates": 0}
    for row in rows:
        key = row.text.strip()
        if key in training_texts:
            # 训练来源文本或与训练文本相同：排除以防 eval 泄漏。
            counts["excluded_training_source_or_duplicate"] += 1
            continue
        if key in selected:
            first = selected[key]
            if row.label != first.label:
                # 相同文本出现矛盾标签：不能静默任选其一，直接失败提示人工修正语料。
                raise ValueError(f"conflicting labels in CSV records {first.number} and {row.number}")
            counts["duplicates"] += 1
            continue
        selected[key] = row
    counts["evaluated"] = len(selected)
    return list(selected.values()), counts


def _score(
    rows: list[CorpusRow], detector: RulesDetector, campaign_id: str, digest: str
) -> Iterator[dict]:
    """把选中文本逐条构造为请求并打分，产出归档样本。

    参数：
      rows       : 经 _select 过滤后的语料行。
      detector   : 规则检测器实例。
      campaign_id: 由检测器版本与 CSV 摘要派生的 campaign 标识。
      digest     : 原始 CSV 文件 sha256，用于生成 label_version。
    返回：
      生成器，逐条产出归档样本字典：
        request_id = "csv-{行号:08d}"（保证稳定且可追溯回 CSV 行）；
        request    = {method: GET, route: ROUTE}；
        request_label 为行标签，label_source="dataset_annotation"，
        label_version="csv-sha256:<digest>"；
        prediction 为规则检测器 label/score；
        server_outcome 固定 "not_observed"（纯文本无真实服务端交互）。
    说明：
      文本作为 query 参数 "text" 的单个值传入 normalize_request，后续候选位置、
      解码等均由归一化层统一处理。
    """
    for row in rows:
        request_id = f"csv-{row.number:08d}"
        request = normalize_request(
            request_id=request_id,
            campaign_id=campaign_id,
            lab_id="offline-text",
            method="GET",
            host="",
            path=ROUTE,
            query={"text": [row.text]},
            headers={},
            body=b"",
            client_ip="",
            timestamp="",
        )
        result = detector.detect(request)
        yield {
            "request_id": request_id,
            "campaign_id": campaign_id,
            "lab_id": "offline-text",
            "request": {"method": request.method, "route": ROUTE},
            "request_label": row.label,
            "label_source": "dataset_annotation",
            "label_version": f"csv-sha256:{digest}",
            "prediction": {"label": result.label, "score": result.score},
            "server_outcome": "not_observed",
        }


def run_text_baseline(csv_path: Path, destination: Path) -> dict:
    """运行文本基线并生成离线评估档案。

    参数：
      csv_path   : 带标签 CSV 文件路径。
      destination: 输出档案目录（必须不存在，否则 FileExistsError）。
    返回：
      archive_offline_evaluation 生成的评估报告字典（同时写入档案 report.json）。
    异常：
      FileExistsError: 目标目录已存在。
      OSError/ValueError: 文件读取或 CSV 校验失败。
    副作用：
      创建档案目录（manifest.json、samples.jsonl、report.json）。
    说明：
      metadata 中记录文本数据集来源文件、sha256、评估状态
      （provisional_usage_history_unverified）、选择策略与各阶段计数，
      便于后续注册为冻结数据集版本时追溯处理规则。
    """
    if destination.exists():
        raise FileExistsError(f"archive already exists: {destination}")
    content = csv_path.read_bytes()
    digest = sha256(content).hexdigest()
    selected, counts = _select(_read_corpus(content))
    detector = RulesDetector(attack_types=("sqli",))
    campaign_id = f"text-rules-{detector.version}-{digest[:12]}"
    metadata = {
        "campaign_id": campaign_id,
        "source": "labeled-csv",
        "lab_id": "offline-text",
        "lab_profile": "single-query-value-v1",
        "attack_type": "sqli",
        "gateway_mode": "offline",
        "detector": {"name": detector.name, "version": detector.version, "threshold": detector.threshold},
        "baseline_version": None,
        "text_dataset": {
            "file": csv_path.name,
            "sha256": digest,
            "evaluation_status": "provisional_usage_history_unverified",
            "selection_policy": "exclude-train-sources-and-trimmed-duplicates-v1",
            "counts": counts,
        },
    }
    return archive_offline_evaluation(metadata, _score(selected, detector, campaign_id, digest), destination)
