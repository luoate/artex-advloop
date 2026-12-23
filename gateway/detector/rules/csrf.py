"""CSRF 规则包（rules/csrf）：识别缺少防 CSRF token 的状态变更请求。

规则聚焦于密码修改、角色/权限变更、邮箱变更与转账等典型 CSRF 敏感字段，
并在请求携带有效防 CSRF token（表单字段或请求头）时判定为 benign。
"""
from __future__ import annotations

import re

from gateway.detector.base import Candidate, DetectionResult, NormalizedRequest

ATTACK_TYPE = "csrf"

_PASSWORD_FIELDS = re.compile(
    r"(?i)^(?:password_new|new_password|pass_new|password_conf|password_confirm|"
    r"confirm_password|password2|change_password|update_password)$"
)
_STATE_FIELDS = re.compile(
    r"(?i)^(?:new_email|email_new|role|is_admin|isadmin|user_role|transfer_to|"
    r"recipient|amount|balance|delete|remove|activate|deactivate|status)$"
)
_TOKEN_PARAMS = re.compile(
    r"(?i)^(?:user_token|csrf_token|csrftoken|csrfmiddlewaretoken|_token|_csrf|"
    r"xsrf_token|xsrf-token|x-xsrf-token|authenticity_token|"
    r"__requestverificationtoken)$"
)
_TOKEN_HEADERS = re.compile(
    r"(?i)^(?:x-csrf-token|x-xsrf-token|user-token|x-user-token|x-csrftoken)$"
)
# 敏感字段值至少非空；避免把空白/占位符当作状态变更。
_MIN_VALUE_LEN = 1

RULES: list[tuple[str, float, re.Pattern]] = [
    ("csrf_password_change", 0.92, _PASSWORD_FIELDS),
    ("csrf_state_change", 0.84, _STATE_FIELDS),
]

THRESHOLD = 0.5


def _request_has_token(req: NormalizedRequest) -> bool:
    """检查查询参数、表单/JSON 候选或请求头中是否携带非空防 CSRF token。"""
    for candidate in req.candidates:
        if _TOKEN_PARAMS.match((candidate.name or "").strip()):
            if (candidate.decoded or candidate.raw or "").strip():
                return True
    for name, values in (req.query or {}).items():
        if _TOKEN_PARAMS.match(str(name).strip()):
            if any(str(value).strip() for value in (values or [])):
                return True
    for name, value in (req.headers or {}).items():
        if _TOKEN_HEADERS.match(str(name).strip()) and str(value).strip():
            return True
    return False


def classify_csrf_family(hits: list[str], value: str = "") -> str:
    """根据规则命中与载荷文本推断 CSRF 技术家族。"""
    hit_set = set(hits or [])
    lowered = (value or "").lower()
    if "csrf_token_bypass" in hit_set or "csrf_token" in lowered:
        return "token_bypass"
    if hit_set & {"csrf_password_change", "csrf_state_change"}:
        return "state_change"
    if any(token in lowered for token in ("password_new", "password_conf", "confirm_password")):
        return "state_change"
    return "unknown"


def _match_candidate(candidate: Candidate) -> tuple[list[str], list[float], dict]:
    name = (candidate.name or "").strip()
    value = (candidate.decoded or candidate.raw or "").strip()
    if len(value) < _MIN_VALUE_LEN:
        return [], [], {}
    hits: list[str] = []
    weights: list[float] = []
    evidence: dict = {}
    for tag, weight, pattern in RULES:
        if pattern.match(name):
            hits.append(tag)
            weights.append(weight)
            evidence[tag] = f"{name}={value[:120]}"
    return hits, weights, evidence


def detect_candidates(req: NormalizedRequest, *, detector_name: str, version: str,
                      threshold: float = THRESHOLD) -> DetectionResult:
    """检测缺少 CSRF token 的敏感状态变更请求。"""
    if _request_has_token(req):
        return DetectionResult(
            label="benign",
            score=0.0,
            hits=[],
            evidence={"csrf_token": "present"},
            detector_name=detector_name,
            detector_version=version,
            attack_type=ATTACK_TYPE,
        )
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
