"""SQL 注入规则包（rules v0）。

保留原有 SQLi 正则规则与评分口径：每条规则带权重，对候选文本分别匹配，
总分 = 最高命中权重 + 0.05 * (其余命中数)，上限 1.0，达到阈值判为 ``sqli``。
"""
from __future__ import annotations

import re

from gateway.detector.base import Candidate, DetectionResult, NormalizedRequest
from gateway.textnorm import compact

ATTACK_TYPE = "sqli"

# 每条规则格式：(标签, 权重, 已编译正则)。
RULES: list[tuple[str, float, re.Pattern]] = [
    # 联合查询注入。
    ("union_select", 0.95, re.compile(
        r"\bunion\b[\s(]*\bselect\b[\s(]+"
        r"(?:\d+|'|\"|null\b|char\s*\(|concat\s*\(|group_concat\s*\(|table_name|column_name|@@|\*)"
    )),
    # 时间盲注。
    ("time_based", 0.95, re.compile(r"\b(sleep|benchmark|pg_sleep)\s*\(|waitfor\s+delay")),
    # 报错注入。
    ("error_based", 0.90, re.compile(r"\b(extractvalue|updatexml)\s*\(|\bfloor\s*\(\s*rand\s*\(")),
    # 堆叠查询。
    ("stacked_query", 0.90, re.compile(r";\s*(drop|update|insert|delete|alter|create|truncate)\b")),
    # 恒真式（允许右侧引号未闭合）。
    ("tautology", 0.90, re.compile(
        r"\b(?:or|and)\b\s+(?:"
        r"\d+\s*=\s*\d+"
        r"|'[^']*'\s*=\s*'?[^'\s]*"
        r"|\"[^\"]*\"\s*=\s*\"?[^\"\s]*"
        r"|true\b"
        r")"
    )),
    # 元数据/文件访问。
    ("metadata_access", 0.85, re.compile(
        r"information_schema|\bload_file\s*\(|into\s+(out|dump)file"
    )),
    # 布尔盲注特征。
    ("boolean_blind", 0.75, re.compile(
        r"\b(and|or)\b\s*\(?\s*\d+\s*=\s*\d+"
        r"|\b(substr|substring|ascii|length|mid|left|right)\s*\("
    )),
    # 数字型上下文。
    ("numeric_context", 0.70, re.compile(
        r"^\s*-?\d+\s*(?:['\"]|;|--|#|/\*|\b(and|or|union|select)\b)"
    )),
    # 编码混淆。
    ("encoding", 0.60, re.compile(r"0x[0-9a-f]{4,}|\bchar\s*\(|\bconcat\s*\(")),
    # 引号不平衡：不走正则，单独计数判断（占位保持规则权重）。
    ("quote_imbalance", 0.60, re.compile(r"__NEVER__")),
    # 注释终止符。
    ("comment_terminator", 0.40, re.compile(r"--\s|#|/\*")),
]

THRESHOLD = 0.5


def _quote_imbalance(value: str) -> bool:
    """判断单引号或双引号是否出现奇数次。"""
    return (value.count("'") % 2 == 1) or (value.count('"') % 2 == 1)


def _match_candidate(candidate: Candidate) -> tuple[list[str], list[float], dict]:
    """对单个候选文本应用 SQLi 规则，返回 (hits, weights, evidence)。"""
    text = candidate.skeleton if candidate.skeleton else candidate.decoded.lower()
    compacted = compact(candidate.decoded)
    subjects = {text, compacted}
    hits: list[str] = []
    weights: list[float] = []
    evidence: dict = {}
    for tag, weight, pattern in RULES:
        if tag == "quote_imbalance":
            if _quote_imbalance(candidate.decoded):
                hits.append(tag)
                weights.append(weight)
                evidence[tag] = candidate.decoded
            continue
        for subject in subjects:
            if pattern.search(subject):
                hits.append(tag)
                weights.append(weight)
                evidence[tag] = candidate.decoded
                break
    return hits, weights, evidence


def detect_candidates(req: NormalizedRequest, *, detector_name: str, version: str,
                      threshold: float = THRESHOLD) -> DetectionResult:
    """对请求所有候选执行 SQLi 规则匹配并汇总。"""
    hits: list[str] = []
    weights: list[float] = []
    evidence: dict = {}
    for candidate in req.candidates:
        candidate_hits, candidate_weights, candidate_evidence = _match_candidate(candidate)
        if not candidate_hits:
            continue
        hits.extend(candidate_hits)
        weights.extend(candidate_weights)
        evidence[candidate.name] = {
            "location": candidate.location,
            "hits": candidate_hits,
            "snippet": candidate_evidence,
        }
    if weights:
        score = min(1.0, max(weights) + 0.05 * (len(weights) - 1))
    else:
        score = 0.0
    return DetectionResult(
        label=ATTACK_TYPE if score >= threshold else "benign",
        score=round(score, 4),
        hits=sorted(set(hits)),
        evidence=evidence,
        detector_name=detector_name,
        detector_version=version,
        attack_type=ATTACK_TYPE,
    )
