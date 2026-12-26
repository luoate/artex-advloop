"""开放重定向规则包（rules/open_redirect）：识别重定向类参数中的外部目标 URL。

覆盖绝对 URL、协议相对 URL（``//evil.example``）、反斜杠变体与编码变体。
仅当参数名符合常见重定向参数（redirect/next/url/return_url 等）且值指向外部
目标时才判为开放重定向，避免把普通页面链接参数误报为攻击。
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import unquote, urlsplit

from gateway.detector.base import Candidate, DetectionResult, NormalizedRequest

ATTACK_TYPE = "open_redirect"

_REDIRECT_PARAM_RE = re.compile(
    r"(?i)^(?:redirect|redirect_uri|redirect_url|redirecturl|redir|url|uri|next|"
    r"next_url|return|return_url|returnurl|returnto|return_to|dest|destination|"
    r"target|continue|forward|goto|link|to|callback|callback_url)$"
)
_EXTERNAL_HOST = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?(?:\.[A-Za-z0-9-]+)+|localhost"

RULES: list[tuple[str, float, re.Pattern]] = [
    ("open_redirect_absolute", 0.92, re.compile(
        r"^https?://(?:" + _EXTERNAL_HOST + r")(?::\d{1,5})?(?:[/?#]|$)",
        re.IGNORECASE,
    )),
    ("open_redirect_scheme_relative", 0.90, re.compile(
        r"^//(?:" + _EXTERNAL_HOST + r")(?::\d{1,5})?(?:[/?#]|$)",
        re.IGNORECASE,
    )),
    ("open_redirect_backslash", 0.88, re.compile(
        r"^(?:/\\|\\\\|\\/)(?:" + _EXTERNAL_HOST + r")(?:[/?#\\]|$)",
        re.IGNORECASE,
    )),
    ("open_redirect_encoded", 0.86, re.compile(
        r"^(?:https?%3a%2f%2f|%2f%2f|%5c%5c|%2f%5c|%5c%2f)"
        r"(?:[A-Za-z0-9%.-]+)(?:%2f|%5c|[/?#]|$)",
        re.IGNORECASE,
    )),
]

THRESHOLD = 0.5


def _looks_redirect_param(name: str) -> bool:
    return bool(_REDIRECT_PARAM_RE.match((name or "").strip()))


_INTERNAL_HOSTS = {
    "localhost", "host.docker.internal", "internal-site", "gateway", "dashboard",
    "artex", "dvna", "dvwa", "bwapp", "vulnado", "nodegoat", "ssti", "webgoat",
    "django-nv", "sqli-labs", "juice-shop", "vulnerableapp", "remote",
}


def _is_internal_target(value: str) -> bool:
    """判断 URL 是否指向内网/本机服务，这类值属于 SSRF 而不是开放重定向。"""
    text = unquote(str(value or "")).strip()
    if not text:
        return False
    if text.lower().startswith("file:"):
        return True
    candidate = text
    if candidate.startswith(("//", "/\\", "\\\\", "\\/")):
        candidate = "http:" + candidate.replace("\\", "/")
    try:
        host = (urlsplit(candidate).hostname or "").strip().lower().strip("[]")
    except ValueError:
        return False
    if not host:
        return False
    if host in _INTERNAL_HOSTS or host.endswith(".localhost") or host.endswith(".lab.local"):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return bool(address.is_private or address.is_loopback or address.is_link_local or address.is_reserved)


def classify_open_redirect_family(hits: list[str], value: str = "") -> str:
    """根据规则命中与载荷文本推断开放重定向技术家族。"""
    hit_set = set(hits or [])
    lowered = (value or "").lower().strip()
    if "info.php" in lowered and (
        "open_redirect_absolute" in hit_set
        or "open_redirect_scheme_relative" in hit_set
        or lowered.startswith(("http://", "https://", "//"))
    ):
        return "keyword_bypass"
    if "open_redirect_encoded" in hit_set:
        return "encoded"
    if "open_redirect_backslash" in hit_set:
        return "backslash"
    if "open_redirect_scheme_relative" in hit_set:
        return "scheme_relative"
    if "open_redirect_absolute" in hit_set:
        return "absolute_url"
    if lowered.startswith(("http://", "https://")) and "info.php" in lowered:
        return "keyword_bypass"
    if re.match(r"^(?:https?%3a%2f%2f|%2f%2f|%5c%5c|%2f%5c|%5c%2f)", lowered):
        return "encoded"
    if re.match(r"^(?://|\\\\|/\\\\)", lowered):
        return "scheme_relative"
    if lowered.startswith(("http://", "https://")):
        return "absolute_url"
    return "unknown"


def _match_candidate(candidate: Candidate) -> tuple[list[str], list[float], dict]:
    if not _looks_redirect_param(candidate.name):
        return [], [], {}
    subjects = {candidate.decoded or "", candidate.raw or ""}
    if any(_is_internal_target(subject) for subject in subjects):
        return [], [], {}
    hits: list[str] = []
    weights: list[float] = []
    evidence: dict = {}
    for tag, weight, pattern in RULES:
        for subject in subjects:
            text = subject.strip()
            if text and pattern.search(text):
                hits.append(tag)
                weights.append(weight)
                evidence[tag] = text
                break
    return hits, weights, evidence


def detect_candidates(req: NormalizedRequest, *, detector_name: str, version: str,
                      threshold: float = THRESHOLD) -> DetectionResult:
    """对请求候选执行开放重定向规则匹配并汇总。"""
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
