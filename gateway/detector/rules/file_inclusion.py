"""文件包含规则包（rules/file_inclusion）：识别 PHP 包装器与远程文件包含（RFI）。

路径穿越类载荷由 rules/path_traversal 负责；本规则包聚焦包含场景特有的
``php://filter``、``data://``、``expect://`` 等包装器，以及文件类参数指向外部 URL。
"""
from __future__ import annotations

import re

from gateway.detector.base import Candidate, DetectionResult, NormalizedRequest

ATTACK_TYPE = "file_inclusion"

_WRAPPER_RE = re.compile(
    r"(?i)\b(?:php://(?:filter|input|data|expect|zip|phar|file|memory|temp)|"
    r"expect://|zip://|phar://|compress\.(?:zlib|bzip2)://|"
    r"data://(?:text|application)/[A-Za-z0-9.+-]+)",
)
_PHP_FILTER_RE = re.compile(r"(?i)php://filter/[^\s\"'<>]*(?:convert\.[a-z0-9_-]+|resource=)")
# 常见文件包含参数名（值指向外部 URL 时判定为 RFI）；不含 url/path/content 等通用参数，降低误报。
_INCLUDE_PARAM_RE = re.compile(
    r"(?i)^(?:file|filename|filepath|file_path|page|pagename|include|include_file|"
    r"inc|template|tpl|theme|layout|module|lang|language|locale|load|doc|document|"
    r"conf|config|dir|folder)$"
)
_EXTERNAL_URL_RE = re.compile(
    r"^(?:https?|ftp)://[A-Za-z0-9.-]+(?::\d{1,5})?(?:[/?#]|$)", re.IGNORECASE,
)

RULES: list[tuple[str, float, re.Pattern]] = [
    ("lfi_php_filter", 0.97, _PHP_FILTER_RE),
    ("lfi_wrapper", 0.94, _WRAPPER_RE),
    ("lfi_rfi_param", 0.90, _EXTERNAL_URL_RE),
]

THRESHOLD = 0.5

_TAG_FAMILIES = (
    ("php_filter", {"lfi_php_filter"}),
    ("wrapper", {"lfi_wrapper"}),
    ("rfi", {"lfi_rfi_param"}),
)


def classify_file_inclusion_family(hits: list[str], value: str = "") -> str:
    """根据规则命中与载荷文本推断文件包含技术家族。"""
    hit_set = set(hits or [])
    for family, tags in _TAG_FAMILIES:
        if tags & hit_set:
            return family
    lowered = (value or "").lower()
    if "php://filter" in lowered:
        return "php_filter"
    if re.search(r"\b(?:php|expect|zip|phar|data|compress\.[a-z0-9]+)://", lowered):
        return "wrapper"
    if re.match(r"^(?:https?|ftp)://", lowered):
        return "rfi"
    return "unknown"


def _match_candidate(candidate: Candidate) -> tuple[list[str], list[float], dict]:
    name = (candidate.name or "").strip()
    subjects = {candidate.decoded or "", candidate.raw or ""}
    is_include_param = bool(_INCLUDE_PARAM_RE.match(name))
    hits: list[str] = []
    weights: list[float] = []
    evidence: dict = {}
    for tag, weight, pattern in RULES:
        if tag == "lfi_rfi_param" and not is_include_param:
            continue
        for subject in subjects:
            text = subject.strip()
            if not text:
                continue
            if tag == "lfi_rfi_param" and not _EXTERNAL_URL_RE.match(text):
                continue
            if pattern.search(text):
                hits.append(tag)
                weights.append(weight)
                evidence[tag] = text[:300]
                break
    return hits, weights, evidence


def detect_candidates(req: NormalizedRequest, *, detector_name: str, version: str,
                      threshold: float = THRESHOLD) -> DetectionResult:
    """对请求候选执行文件包含规则匹配并汇总。"""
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
