"""XXE 规则包（rules/xxe）：识别 DOCTYPE/ENTITY 外部实体与危险协议读取构造。"""
from __future__ import annotations

import re

from gateway.detector.base import Candidate, DetectionResult, NormalizedRequest

ATTACK_TYPE = "xxe"

RULES: list[tuple[str, float, re.Pattern]] = [
    ("xxe_doctype", 0.82, re.compile(r"<!DOCTYPE\b", re.IGNORECASE)),
    ("xxe_entity_system", 0.96, re.compile(
        r"<!ENTITY\s+[^>]*\b(?:SYSTEM|PUBLIC)\s+[\"']", re.IGNORECASE | re.DOTALL,
    )),
    ("xxe_parameter_entity", 0.90, re.compile(
        r"<!ENTITY\s+%\s+[^>]*\b(?:SYSTEM|PUBLIC)\b", re.IGNORECASE | re.DOTALL,
    )),
    ("xxe_file_uri", 0.88, re.compile(
        r"\b(?:file|php|expect|jar)://", re.IGNORECASE,
    )),
    ("xxe_entity_reference", 0.40, re.compile(
        r"&[A-Za-z_][A-Za-z0-9_-]*;", re.IGNORECASE,
    )),
    ("xxe_external_dtd", 0.88, re.compile(
        r"<!DOCTYPE[^>]*\bSYSTEM\s+[\"']https?://", re.IGNORECASE | re.DOTALL,
    )),
]

THRESHOLD = 0.5

_TAG_FAMILIES = (
    ("oast", {"xxe_external_dtd"}),
    ("file_read", {"xxe_file_uri"}),
    ("error_based", {"xxe_parameter_entity"}),
)


def classify_xxe_family(hits: list[str], value: str = "") -> str:
    """根据规则命中与载荷文本推断 XXE 技术家族。"""
    hit_set = set(hits or [])
    lowered = (value or "").lower()
    if any(token in lowered for token in ("http://", "https://")):
        if "system" in lowered or "public" in lowered:
            return "oast"
    for family, tags in _TAG_FAMILIES:
        if tags & hit_set:
            return family
    if any(token in lowered for token in ("file://", "php://", "expect://", "/gt-canary")):
        return "file_read"
    if "system" in lowered or "public" in lowered:
        return "oast" if "http" in lowered else "file_read"
    if "<!doctype" in lowered or "<!entity" in lowered:
        return "error_based"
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
    """对请求候选执行 XXE 规则匹配并汇总。"""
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
