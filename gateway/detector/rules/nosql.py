"""NoSQL 注入规则包（rules/nosql）：识别操作符注入、JS 条件注入与鉴权绕过。"""
from __future__ import annotations

import re

from gateway.detector.base import Candidate, DetectionResult, NormalizedRequest

ATTACK_TYPE = "nosql"

_OPERATOR_RE = re.compile(
    r"\$(?:where|ne|gt|gte|lt|lte|regex|in|nin|or|and|exists|not|"
    r"elemMatch|expr|jsonSchema|mod|all|size|type)\b|\$(?:where|ne|gt|gte|lt|lte|regex|"
    r"in|nin|or|and|exists|not|elemMatch|expr)\b",
    re.IGNORECASE,
)
_JS_SYNTAX_RE = re.compile(
    r"(?:['\"])\s*(?:\|\||&&|;|\+)\s*(?:return\b|this\b|sleep\s*\(|function\b|"
    r"true\b|false\b|\(|new\s+Date)",
    re.IGNORECASE,
)
_JS_WHERE_RE = re.compile(
    r"\bthis\.[A-Za-z_][A-Za-z0-9_.]*\s*(?:===|!==|==|!=|>|<)|"
    r";\s*return\s+(?:true|false|\d|this\.)",
    re.IGNORECASE,
)
_JS_SLEEP_RE = re.compile(r"\bsleep\s*\(\s*\d{2,}\s*\)", re.IGNORECASE)
_JSON_OPERATOR_RE = re.compile(
    r"\{\s*['\"]?\$(?:ne|gt|gte|lt|lte|regex|in|nin|or|and|where|exists)\b",
    re.IGNORECASE,
)
_QUERY_TAUTOLOGY_RE = re.compile(
    r"['\"]\s*(?:\|\||&&)\s*['\"][^'\"]*['\"]\s*(?:==|===|!=|!==)|"
    r"['\"]\s*(?:\|\||&&)\s*(?:true|1)\b",
    re.IGNORECASE,
)

RULES: list[tuple[str, float, re.Pattern]] = [
    ("nosql_operator", 0.90, _OPERATOR_RE),
    ("nosql_js_syntax", 0.88, _JS_SYNTAX_RE),
    ("nosql_js_where", 0.89, _JS_WHERE_RE),
    ("nosql_js_sleep", 0.91, _JS_SLEEP_RE),
    ("nosql_json_operator", 0.92, _JSON_OPERATOR_RE),
    ("nosql_query_tautology", 0.90, _QUERY_TAUTOLOGY_RE),
]

THRESHOLD = 0.5

_TAG_FAMILIES = (
    ("javascript", {"nosql_js_syntax", "nosql_js_where", "nosql_js_sleep",
                    "nosql_query_tautology"}),
    ("operator", {"nosql_operator", "nosql_json_operator"}),
)


def classify_nosql_family(hits: list[str], value: str = "") -> str:
    """根据规则命中与载荷文本推断 NoSQL 注入技术家族。"""
    hit_set = set(hits or [])
    for family, tags in _TAG_FAMILIES:
        if tags & hit_set:
            return family
    lowered = (value or "").lower()
    if any(token in lowered for token in ("$where", "this.", "sleep(", "return ", "||", "&&")):
        return "javascript"
    if any(token in lowered for token in ("$ne", "$gt", "$regex", "$or", "$in", "$and")):
        return "operator"
    return "unknown"


def _match_candidate(candidate: Candidate) -> tuple[list[str], list[float], dict]:
    values = {candidate.decoded or "", candidate.raw or ""}
    # PHP/qs 风格参数名（如 email[$ne]）本身携带操作符，也纳入匹配。
    name = candidate.name or ""
    subjects = values | ({name} if "[" in name and "$" in name else set())
    hits: list[str] = []
    weights: list[float] = []
    evidence: dict = {}
    for tag, weight, pattern in RULES:
        for subject in subjects:
            if subject and pattern.search(subject):
                hits.append(tag)
                weights.append(weight)
                evidence[tag] = subject
                break
    return hits, weights, evidence


def detect_candidates(req: NormalizedRequest, *, detector_name: str, version: str,
                      threshold: float = THRESHOLD) -> DetectionResult:
    """对请求候选执行 NoSQL 注入规则匹配并汇总。"""
    hits: list[str] = []
    weights: list[float] = []
    evidence: dict = {}
    for candidate in req.candidates:
        candidate_hits, candidate_weights, candidate_evidence = _match_candidate(candidate)
        if not candidate_hits:
            continue
        hits.extend(candidate_hits)
        weights.extend(candidate_weights)
        evidence[candidate.name or candidate.location] = {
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
