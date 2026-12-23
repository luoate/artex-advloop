"""SQL 注入规则包（rules v0）。

保留原有 SQLi 正则规则与评分口径：每条规则带权重，对候选文本分别匹配，
总分 = 最高命中权重 + 0.05 * (其余命中数)，上限 1.0，达到阈值判为 ``sqli``。
"""
from __future__ import annotations

import base64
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
    # MySQL 逻辑或（||）形式的恒真/报错/时间盲注。
    ("logical_or", 0.88, re.compile(
        r"\|\|\s*(?:\d+\s*=\s*\d+|"
        r"(?:sleep|benchmark|pg_sleep|extractvalue|updatexml)\s*\(|"
        r"\d+\s+union\s+select\b|true\b|false\b)",
        re.IGNORECASE,
    )),
    # 数字型上下文。
    ("numeric_context", 0.70, re.compile(
        r"^\s*-?\d+\s*[)\]]?\s*(?:['\"]|;|--|#|/\*|\b(and|or|union|select)\b)"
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


def _decode_base64_values(value: str) -> list[str]:
    """从候选文本中提取并解码可打印的 Base64 片段（支持 cookie 的 name=value 形式）。"""
    results: list[str] = []
    for token in re.findall(r"[A-Za-z0-9+/]{8,}={0,2}", value or ""):
        if len(token) > 4096:
            continue
        padded = token + "=" * (-len(token) % 4)
        try:
            decoded = base64.b64decode(padded, validate=True).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if not decoded:
            continue
        printable = sum(ch.isprintable() for ch in decoded) / len(decoded)
        if printable >= 0.9 and decoded not in results:
            results.append(decoded)
    return results


def _match_candidate(candidate: Candidate) -> tuple[list[str], list[float], dict]:
    """对单个候选文本应用 SQLi 规则，返回 (hits, weights, evidence)。"""
    text = candidate.skeleton if candidate.skeleton else candidate.decoded.lower()
    decoded = candidate.decoded or ""
    decoded_lower = decoded.lower()
    compacted = compact(decoded)
    subjects = {text, compacted}
    b64_values = _decode_base64_values(decoded)
    b64_subjects: dict[str, str] = {}
    for b64 in b64_values:
        subjects.add(b64)
        subjects.add(compact(b64))
        b64_subjects[b64] = b64
        b64_subjects[compact(b64)] = b64
    hits: list[str] = []
    weights: list[float] = []
    evidence: dict = {}
    b64_matched = ""
    for tag, weight, pattern in RULES:
        if tag == "quote_imbalance":
            if _quote_imbalance(decoded) or any(_quote_imbalance(b64) for b64 in b64_values):
                hits.append(tag)
                weights.append(weight)
                evidence[tag] = decoded
            continue
        rule_subjects = subjects
        if tag in {"numeric_context", "comment_terminator"}:
            # compact() 会移除 SQL 注释；注释闭合规则需要同时检查原始解码文本。
            rule_subjects = subjects | {decoded_lower}
        for subject in rule_subjects:
            if pattern.search(subject):
                hits.append(tag)
                weights.append(weight)
                evidence[tag] = decoded
                if subject in b64_subjects and tag != "comment_terminator":
                    b64_matched = b64_subjects[subject]
                break
    if b64_matched:
        hits.append("base64_encoded")
        weights.append(0.70)
        evidence["base64_encoded"] = b64_matched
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
