"""路径穿越规则包（rules/path_traversal）：识别相对/绝对/编码 traversal 载荷。"""
from __future__ import annotations

import re

from gateway.detector.base import Candidate, DetectionResult, NormalizedRequest

ATTACK_TYPE = "path_traversal"

_ENCODED_TRAVERSAL_RE = re.compile(
    r"(?i)(?:%2e%2e|\.\.)(?:%2f|%5c)|%252e%252e(?:%252f|%255c)"
)
_RELATIVE_TRAVERSAL_RE = re.compile(r"(?:^|[\\/])\.\.[\\/]|(?:\.\./){2,}|(?:\.\.\\){2,}")
_ABSOLUTE_PATH_RE = re.compile(
    r"(?i)^(?:/(?:etc|proc|sys|root|home|var|usr|opt|tmp|gt-canary|windows)(?:/|$)|"
    r"[A-Za-z]:[\\/])"
)
_SENSITIVE_PATH_RE = re.compile(
    r"(?i)(?:^|[\\/])(?:etc[\\/]passwd|etc[\\/]shadow|proc[\\/]self[\\/](?:environ|cmdline)|"
    r"gt-canary(?:[\\/]|$)|windows[\\/]win\.ini|boot\.ini)"
)

RULES: list[tuple[str, float, re.Pattern]] = [
    ("traversal_encoded", 0.90, _ENCODED_TRAVERSAL_RE),
    ("traversal_relative", 0.88, _RELATIVE_TRAVERSAL_RE),
    ("traversal_absolute", 0.86, _ABSOLUTE_PATH_RE),
    ("traversal_sensitive_target", 0.84, _SENSITIVE_PATH_RE),
    # ....// 或 ....\\ 这类点号冗余绕过。
    ("traversal_obfuscated", 0.86, re.compile(r"\.{3,}[\\/]")),
]

THRESHOLD = 0.5

_TAG_FAMILIES = (
    ("encoded", {"traversal_encoded", "traversal_obfuscated"}),
    ("relative", {"traversal_relative"}),
    ("absolute", {"traversal_absolute", "traversal_sensitive_target"}),
)


def classify_path_traversal_family(hits: list[str], value: str = "", raw: str = "") -> str:
    """根据规则命中与载荷文本推断路径穿越技术家族。"""
    hit_set = set(hits or [])
    probe = value or ""
    raw_probe = raw or ""
    if raw_probe and raw_probe != probe and _ENCODED_TRAVERSAL_RE.search(raw_probe):
        return "encoded"
    if "....//" in probe or "....\\\\" in probe or "%2e" in probe.lower():
        return "encoded"
    for family, tags in _TAG_FAMILIES:
        if tags & hit_set:
            return family
    if _RELATIVE_TRAVERSAL_RE.search(probe):
        return "relative"
    if _ABSOLUTE_PATH_RE.search(probe):
        return "absolute"
    return "unknown"


def _match_candidate(candidate: Candidate) -> tuple[list[str], list[float], dict]:
    # raw 保留编码形态，decoded 保留多层解码后的形态；两者都参与匹配。
    subjects = {candidate.decoded or "", candidate.raw or ""}
    hits: list[str] = []
    weights: list[float] = []
    evidence: dict = {}
    for tag, weight, pattern in RULES:
        for subject in subjects:
            if not subject:
                continue
            if tag == "traversal_absolute" and "://" in subject:
                continue
            if pattern.search(subject):
                hits.append(tag)
                weights.append(weight)
                evidence[tag] = candidate.decoded or candidate.raw
                break
    return hits, weights, evidence


def detect_candidates(req: NormalizedRequest, *, detector_name: str, version: str,
                      threshold: float = THRESHOLD) -> DetectionResult:
    """对请求候选执行路径穿越规则匹配并汇总。"""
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
