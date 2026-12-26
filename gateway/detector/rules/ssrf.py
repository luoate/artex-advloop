"""SSRF 规则包（rules/ssrf）：识别内网 HTTP、回环地址、云元数据与危险协议目标。"""
from __future__ import annotations

import re

from gateway.detector.base import Candidate, DetectionResult, NormalizedRequest

ATTACK_TYPE = "ssrf"

RULES: list[tuple[str, float, re.Pattern]] = [
    ("ssrf_cloud_metadata", 0.95, re.compile(
        r"169\.254\.169\.254|metadata\.google\.internal|metadata\.azure|"
        r"100\.100\.100\.200|169\.254\.\d{1,3}\.\d{1,3}",
        re.IGNORECASE,
    )),
    ("ssrf_internal_http", 0.90, re.compile(
        r"https?://(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|"
        r"10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
        r"192\.168\.\d{1,3}\.\d{1,3}|"
        r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|"
        r"host\.docker\.internal|internal-site|oast)",
        re.IGNORECASE,
    )),
    ("ssrf_file_scheme", 0.92, re.compile(
        r"\b(?:file|gopher|dict|ldap|tftp)://", re.IGNORECASE,
    )),
    ("ssrf_ftp_scheme", 0.80, re.compile(r"\bftp://", re.IGNORECASE)),
    ("ssrf_loopback_port", 0.82, re.compile(
        r"\b(?:localhost|127\.0\.0\.1|0\.0\.0\.0):\d{2,5}\b", re.IGNORECASE,
    )),
    ("ssrf_metadata_host", 0.85, re.compile(
        r"\b(?:metadata\.google\.internal|metadata\.azure|instance-data)\b", re.IGNORECASE,
    )),
    # 十进制/十六进制/八进制/IPv6 形式的回环地址。
    ("ssrf_obfuscated_loopback", 0.88, re.compile(
        r"https?://(?:0x7f0{5}1|2130706433|0177\.0\.0\.1|0x7f\.0\.0\.1|"
        r"\[::(?:ffff:)?127\.0\.0\.1\])|"
        r"\b(?:0x7f0{5}1|2130706433|0177\.0\.0\.1)\b",
        re.IGNORECASE,
    )),
    # 协议相对 URL（//127.0.0.1/...）。
    ("ssrf_scheme_relative", 0.84, re.compile(
        r"(?<![:/\w])//(?:localhost|127\.0\.0\.1|0\.0\.0\.0|169\.254\.169\.254|"
        r"10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|"
        r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?:[:/]|$)",
        re.IGNORECASE,
    )),
]

THRESHOLD = 0.5

_TAG_FAMILIES = (
    ("cloud_metadata", {"ssrf_cloud_metadata", "ssrf_metadata_host"}),
    ("file_scheme", {"ssrf_file_scheme", "ssrf_ftp_scheme"}),
    ("internal_http", {"ssrf_internal_http", "ssrf_loopback_port",
                       "ssrf_obfuscated_loopback", "ssrf_scheme_relative"}),
)


def classify_ssrf_family(hits: list[str], value: str = "") -> str:
    """根据规则命中与载荷文本推断 SSRF 技术家族。"""
    hit_set = set(hits or [])
    for family, tags in _TAG_FAMILIES:
        if tags & hit_set:
            return family
    lowered = (value or "").lower()
    if any(token in lowered for token in ("169.254.169.254", "metadata.google", "metadata.azure")):
        return "cloud_metadata"
    if any(token in lowered for token in ("file://", "gopher://", "dict://", "ldap://", "ftp://")):
        return "file_scheme"
    if any(token in lowered for token in ("localhost", "127.0.0.1", "internal-site",
                                          "host.docker.internal", "oast", "10.", "192.168.", "172.")):
        return "internal_http"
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
    """对请求候选执行 SSRF 规则匹配并汇总。"""
    hits: list[str] = []
    weights: list[float] = []
    evidence: dict = {}
    for candidate in req.candidates:
        # 浏览器自动携带的 Referer 本身就是页面 URL，正常加载内网靶场静态资源时
        # 必然命中内网 HTTP 规则；它不是 SSRF 的可控入口，跳过避免阻断静态资源。
        if candidate.location == "header" and candidate.name.lower() == "referer":
            continue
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
