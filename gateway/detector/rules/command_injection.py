"""命令注入规则包（rules/command_injection）：识别 shell 分隔符、命令替换与命令执行载荷。"""
from __future__ import annotations

import re

from gateway.detector.base import Candidate, DetectionResult, NormalizedRequest

ATTACK_TYPE = "command_injection"

_COMMAND_TOKEN = (
    r"(?:/[a-z0-9_./-]+|(?:cat|ls|id|whoami|uname|pwd|echo|printf|sleep|ping|"
    r"curl|wget|nc|ncat|bash|sh|python[0-9.]*|perl|touch|rm|cp|mv|chmod|"
    r"base64|nslookup|cowsay|cmd|powershell|certutil|true|false|busybox)\b)"
)

RULES: list[tuple[str, float, re.Pattern]] = [
    ("cmdi_separator", 0.86, re.compile(
        r"(?:;|&&|\|\||\|)\s*" + _COMMAND_TOKEN, re.IGNORECASE,
    )),
    ("cmdi_newline", 0.84, re.compile(
        r"[\r\n]\s*" + _COMMAND_TOKEN, re.IGNORECASE,
    )),
    ("cmdi_substitution", 0.92, re.compile(r"\$\([^)]+\)|`[^`]+`")),
    ("cmdi_redirect", 0.88, re.compile(
        r"(?:>|>>)\s*(?:/?(?:gt-canary|tmp|etc|dev|var|proc)|[a-z0-9_.-]+\.(?:txt|log|json))",
        re.IGNORECASE,
    )),
    # 单独出现命令名不足以判定命令注入，作为辅助命中提升组合得分。
    ("cmdi_known_binary", 0.45, re.compile(
        r"\b(?:cat|ls|id|whoami|uname|pwd|echo|printf|sleep|ping|curl|wget|nc|ncat|"
        r"bash|sh|python[0-9.]*|perl|touch|rm|cp|mv|chmod|base64|rev|nslookup|cowsay|"
        r"cmd(?:\.exe)?|powershell(?:\.exe)?|certutil|busybox)\b",
        re.IGNORECASE,
    )),
    ("cmdi_blind_time", 0.90, re.compile(
        r"\b(?:sleep\s+\d|timeout\s+\d|ping\s+-[cn]\s+\d|waitfor\s+delay)\b",
        re.IGNORECASE,
    )),
]

THRESHOLD = 0.5

_TAG_FAMILIES = (
    ("substitution", {"cmdi_substitution"}),
    ("blind_time", {"cmdi_blind_time"}),
    ("separator", {"cmdi_separator", "cmdi_newline", "cmdi_redirect",
                   "cmdi_known_binary"}),
)


def classify_command_injection_family(hits: list[str], value: str = "") -> str:
    """根据规则命中与载荷文本推断命令注入技术家族。"""
    hit_set = set(hits or [])
    for family, tags in _TAG_FAMILIES:
        if tags & hit_set:
            return family
    lowered = (value or "").lower()
    if "$(" in lowered or "`" in lowered:
        return "substitution"
    if any(token in lowered for token in ("sleep ", "ping -c", "ping -n", "timeout ")):
        return "blind_time"
    if any(token in lowered for token in (";", "&&", "||", "|", "\n")):
        return "separator"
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
    """对请求候选执行命令注入规则匹配并汇总。"""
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
