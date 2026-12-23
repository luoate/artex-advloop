"""文件上传规则包（rules/file_upload）：识别 webshell、危险扩展名与 MIME 伪装。"""
from __future__ import annotations

import re

from gateway.detector.base import Candidate, DetectionResult, NormalizedRequest

ATTACK_TYPE = "file_upload"

_DANGEROUS_EXT_RE = r"\.(?:php\d?|phtml|phar|asp|aspx|jsp|jspx|cgi|pl|py|sh|shtml)(?=$|[\s\"'?#;:])"

RULES: list[tuple[str, float, re.Pattern]] = [
    ("upload_php_code", 0.96, re.compile(
        r"<\?php\b|<\?=|\beval\s*\(|\bsystem\s*\(|\bshell_exec\s*\(|"
        r"\bpassthru\s*\(|\bassert\s*\(",
        re.IGNORECASE,
    )),
    ("upload_script_code", 0.90, re.compile(
        r"<script\b[^>]*>|<\?[^x][\s\S]{0,80}\?>",
        re.IGNORECASE,
    )),
    ("upload_double_ext", 0.93, re.compile(
        r"\.(?:php\d?|phtml|asp|aspx|jsp|jspx)\.(?:jpe?g|png|gif|bmp|txt|pdf)(?=$|[\s\"'?#;:])",
        re.IGNORECASE,
    )),
    ("upload_dangerous_ext", 0.87, re.compile(_DANGEROUS_EXT_RE, re.IGNORECASE)),
    ("upload_mime_spoof", 0.90, re.compile(
        r"content-type:\s*image/[A-Za-z0-9.+-]+[\s\S]*"
        r"(?:<\?php\b|" + _DANGEROUS_EXT_RE + r")|"
        r"(?:<\?php\b|" + _DANGEROUS_EXT_RE + r")[\s\S]*"
        r"content-type:\s*image/[A-Za-z0-9.+-]+",
        re.IGNORECASE,
    )),
    ("upload_mime_part", 0.45, re.compile(
        r"content-type:\s*(?:image/|application/octet-stream|application/x-php)",
        re.IGNORECASE,
    )),
]

THRESHOLD = 0.5

_TAG_FAMILIES = (
    ("extension_bypass", {"upload_double_ext", "upload_dangerous_ext"}),
    ("content_type", {"upload_mime_spoof"}),
    ("webshell", {"upload_php_code", "upload_script_code"}),
)


def classify_file_upload_family(hits: list[str], value: str = "") -> str:
    """根据规则命中与载荷文本推断文件上传技术家族。"""
    hit_set = set(hits or [])
    if "upload_double_ext" in hit_set:
        return "extension_bypass"
    if "upload_php_code" in hit_set or "upload_script_code" in hit_set:
        return "webshell"
    if "upload_mime_spoof" in hit_set:
        return "content_type"
    if "upload_dangerous_ext" in hit_set:
        return "extension_bypass"
    lowered = (value or "").lower()
    if "<?php" in lowered or "<script" in lowered:
        return "webshell"
    if re.search(_DANGEROUS_EXT_RE, lowered):
        return "extension_bypass"
    return "unknown"


def _match_candidate(candidate: Candidate) -> tuple[list[str], list[float], dict]:
    # 仅检查 multipart 文件字段候选，避免普通参数里的 ".php" 文字误报。
    if candidate.location != "file-upload":
        return [], [], {}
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
    """对 multipart 文件上传候选执行规则匹配并汇总。"""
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
