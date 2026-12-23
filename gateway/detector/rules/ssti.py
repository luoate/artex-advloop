"""SSTI 规则包（rules/ssti）：识别常见模板表达式、算术求值与危险对象访问。"""
from __future__ import annotations

import re

from gateway.detector.base import Candidate, DetectionResult, NormalizedRequest

ATTACK_TYPE = "ssti"

_TEMPLATE_EXPR_RE = re.compile(
    r"\{\{[\s\S]{1,500}?\}\}|\$\{[\s\S]{1,500}?\}|"
    r"<%=[\s\S]{1,500}?%>|#\{[\s\S]{1,500}?\}|\*\{[\s\S]{1,500}?\}"
)
_ARITH_EXPR_RE = re.compile(
    r"(?:\{\{|\$\{|<%=|#\{|\*\{)\s*\d+\s*[\+\-\*/%]\s*\d+\s*"
    r"(?:\}\}|\}|%>|>)"
)
_DANGEROUS_OBJECT_RE = re.compile(
    r"\{\{[^}]{0,300}(?:__class__|__mro__|__subclasses__|__globals__|"
    r"__builtins__|config\.|self\.|request\.|cycler\.|joiner\.|lipsum\.|"
    r"system\s*\(|popen\s*\(|exec\s*\(|read_text|open\s*\(|getenv|"
    r"file_get_contents|passthru|shell_exec)[^}]{0,300}\}\}",
    re.IGNORECASE | re.DOTALL,
)
_SMARTY_MODIFIER_RE = re.compile(
    r"\{(?:\$|\*)[^}]{0,200}(?:phpinfo|system|exec|passthru|shell_exec|"
    r"file_get_contents|readfile|include|require)[^}]{0,200}\}",
    re.IGNORECASE | re.DOTALL,
)
_SMARTY_PHP_TAG_RE = re.compile(
    r"\{\s*/?\s*php\s*\}|\{\s*(?:system|exec|passthru|shell_exec)\b[^}]*\}",
    re.IGNORECASE,
)

RULES: list[tuple[str, float, re.Pattern]] = [
    ("ssti_arithmetic", 0.93, _ARITH_EXPR_RE),
    ("ssti_dangerous_object", 0.95, _DANGEROUS_OBJECT_RE),
    ("ssti_smarty_modifier", 0.92, _SMARTY_MODIFIER_RE),
    ("ssti_smarty_php_tag", 0.90, _SMARTY_PHP_TAG_RE),
    ("ssti_expression", 0.78, _TEMPLATE_EXPR_RE),
]

THRESHOLD = 0.5

_TAG_FAMILIES = (
    ("command", {"ssti_smarty_modifier", "ssti_smarty_php_tag"}),
    ("file_read", {"ssti_dangerous_object"}),
    ("arithmetic", {"ssti_arithmetic"}),
)


def classify_ssti_family(hits: list[str], value: str = "") -> str:
    """根据规则命中与载荷文本推断 SSTI 技术家族。"""
    hit_set = set(hits or [])
    lowered = (value or "").lower()
    if "ssti_smarty_modifier" in hit_set:
        return "command"
    if "ssti_dangerous_object" in hit_set:
        if any(token in lowered for token in (
            "system", "popen", "exec(", "passthru", "shell_exec", "readfile", "include", "require",
        )):
            return "command"
        return "file_read"
    if "ssti_arithmetic" in hit_set:
        return "arithmetic"
    for family, tags in _TAG_FAMILIES:
        if tags & hit_set:
            return family
    if any(token in lowered for token in ("{{", "${", "<%=", "#{", "*{")):
        if re.search(r"\d+\s*[\+\-\*/%]\s*\d+", lowered):
            return "arithmetic"
        if any(token in lowered for token in ("system", "exec", "popen", "shell_exec")):
            return "command"
        if any(token in lowered for token in ("__class__", "config", "file", "read")):
            return "file_read"
    return "unknown"


def _match_candidate(candidate: Candidate) -> tuple[list[str], list[float], dict]:
    subjects = {candidate.decoded or "", candidate.raw or ""}
    hits: list[str] = []
    weights: list[float] = []
    evidence: dict = {}
    for tag, weight, pattern in RULES:
        for subject in subjects:
            if subject and pattern.search(subject):
                hits.append(tag)
                weights.append(weight)
                evidence[tag] = candidate.decoded or candidate.raw
                break
    return hits, weights, evidence


def detect_candidates(req: NormalizedRequest, *, detector_name: str, version: str,
                      threshold: float = THRESHOLD) -> DetectionResult:
    """对请求候选执行 SSTI 规则匹配并汇总。"""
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
