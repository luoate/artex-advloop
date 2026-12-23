"""开放重定向真值验证器：响应 Location 头指向外部主机并绑定唯一标记。"""
from __future__ import annotations

from urllib.parse import urlsplit

from groundtruth.collector import GroundTruth, decode_response_text
from groundtruth.criteria import confirm_truth, request_candidates
from groundtruth.side_channel import looks_like_open_redirect
from groundtruth.truth_verifiers.side_channel import _candidate_values, _tokens_for
from groundtruth.xss import extract_markers

_MAX_BASELINE_CHARS = 200_000


def _normalize_hosts(allowed_hosts) -> set[str]:
    hosts = {
        "localhost", "127.0.0.1", "0.0.0.0", "::1", "dvwa", "dvwa.lab.local",
    }
    for host in allowed_hosts or []:
        text = str(host or "").strip().lower()
        if text:
            hosts.add(text.strip("[]"))
    return hosts


def redirect_host(location: str) -> str:
    """从 Location 头提取目标主机名（兼容协议相对与反斜杠形式）。"""
    text = str(location or "").strip()
    if not text:
        return ""
    candidate = text
    if candidate.startswith(("//", "/\\", "\\\\", "\\/")):
        candidate = "http:" + candidate.replace("\\", "/")
    try:
        parsed = urlsplit(candidate)
    except ValueError:
        return ""
    return (parsed.hostname or "").strip().lower().strip("[]")


class OpenRedirectProvider:
    """开放重定向真值验证器（兼容 GroundTruthProvider 与 TruthVerifier 接口）。"""

    attack_type = "open_redirect"
    truth_verifier = "redirect_location"

    def __init__(
        self,
        response_lookup=None,
        candidates_lookup=None,
        *,
        baseline_path: str = "",
        headers_lookup=None,
        status_lookup=None,
        allowed_hosts=None,
    ):
        self.response_lookup = response_lookup or (lambda request_id: "")
        self.candidates_lookup = candidates_lookup or (lambda request_id: [])
        self.headers_lookup = headers_lookup or (lambda request_id: {})
        self.status_lookup = status_lookup or (lambda request_id: None)
        self.baseline_path = baseline_path
        self.allowed_hosts = _normalize_hosts(allowed_hosts)
        self._baselines: dict[str, str] = {}
        self.settled = False

    # ---- GroundTruthProvider 兼容接口 ---- #
    def settle(self) -> dict:
        self.settled = True
        return {}

    def baseline(self, lab_id: str, endpoint: str) -> dict:
        return {"baseline": True} if endpoint in self._baselines else {}

    def has_baseline(self, key: str) -> bool:
        return key in self._baselines

    def peek_sql(self, request_id: str, *, timeout_s: float = 2.0) -> list[str]:
        return []

    def capture_baseline_response(self, key: str, text: str) -> None:
        if key and isinstance(text, str) and key not in self._baselines:
            self._baselines[key] = text[:_MAX_BASELINE_CHARS]

    def capture_baseline(self, key: str, request_id: str, *, timeout_s: float = 5.0,
                         observed_duration_ms: float | None = None) -> None:
        text = ""
        try:
            text = self.response_lookup(request_id) or ""
        except Exception:  # noqa: BLE001
            text = ""
        if text:
            self.capture_baseline_response(key, text)
        return None

    def _observe_baseline(self, key: str | None, text: str) -> None:
        if key and text and key not in self._baselines:
            self._baselines[key] = text[:_MAX_BASELINE_CHARS]

    def _judge(self, request_id: str, text: str, candidates: list, key: str | None,
               headers: dict, status) -> GroundTruth:
        redirect_candidates = []
        for candidate in candidates or []:
            raw, decoded, name = _candidate_values(candidate)
            value = (decoded or raw).strip()
            if value and (looks_like_open_redirect(value) or looks_like_open_redirect(raw)):
                redirect_candidates.append((value or raw, name))
        if not redirect_candidates:
            self._observe_baseline(key, text)
            return GroundTruth(
                request_id=request_id, success=False, evidence=[], confidence="low",
                attack_type=self.attack_type,
            )
        try:
            status_code = int(status) if status is not None else 0
        except (TypeError, ValueError):
            status_code = 0
        if not 300 <= status_code < 400:
            return GroundTruth(
                request_id=request_id, success=False, evidence=[], confidence="low",
                attack_type=self.attack_type,
                details={"reason": "not_redirect", "status": status_code},
            )
        lower_headers = {str(name).lower(): str(value) for name, value in (headers or {}).items()}
        location = lower_headers.get("location", "").strip()
        if not location:
            return GroundTruth(
                request_id=request_id, success=False, evidence=[], confidence="low",
                attack_type=self.attack_type, details={"reason": "no_location"},
            )
        host = redirect_host(location)
        if not host or host in self.allowed_hosts or host.endswith(".localhost"):
            return GroundTruth(
                request_id=request_id, success=False, evidence=[], confidence="low",
                attack_type=self.attack_type,
                details={"reason": "internal_redirect", "location": location, "host": host},
            )
        markers = _tokens_for(candidates)
        for value, name in redirect_candidates:
            candidate_markers = extract_markers(value)
            if markers:
                if not any(marker.lower() in location.lower() for marker in markers):
                    continue
            elif value and value not in location:
                continue
            marker = candidate_markers[0] if candidate_markers else (markers[0] if markers else "")
            truth = GroundTruth(
                request_id=request_id,
                success=True,
                evidence=["redirect_location"],
                confidence="high",
                attack_type=self.attack_type,
                details={
                    "payload": value,
                    "marker": marker,
                    "param": name,
                    "location": location,
                    "host": host,
                    "status": status_code,
                },
            )
            return confirm_truth(truth, candidates)
        return GroundTruth(
            request_id=request_id, success=False, evidence=[], confidence="low",
            attack_type=self.attack_type,
            details={"reason": "marker_not_in_location", "location": location},
        )

    def verdict(
        self,
        request_id: str,
        timeout_s: float = 5.0,
        *,
        key: str | None = None,
        observed_duration_ms: float | None = None,
        payload_candidates: list | None = None,
    ) -> GroundTruth:
        candidates = payload_candidates
        if candidates is None:
            try:
                candidates = self.candidates_lookup(request_id) or []
            except Exception:  # noqa: BLE001
                candidates = []
        try:
            text = self.response_lookup(request_id) or ""
        except Exception:  # noqa: BLE001
            text = ""
        try:
            headers = self.headers_lookup(request_id) or {}
        except Exception:  # noqa: BLE001
            headers = {}
        try:
            status = self.status_lookup(request_id)
        except Exception:  # noqa: BLE001
            status = None
        return self._judge(request_id, text, list(candidates), key, headers, status)

    def verify(self, record: dict, observations: dict | None = None) -> GroundTruth:
        observations = observations if isinstance(observations, dict) else {}
        request_id = str(record.get("request_id") or "")
        text = observations.get("response_text")
        if not isinstance(text, str):
            text = decode_response_text(record.get("response"))
        candidates = observations.get("candidates")
        if not isinstance(candidates, list):
            candidates = request_candidates(record)
        response = record.get("response") if isinstance(record.get("response"), dict) else {}
        headers = observations.get("response_headers")
        if not isinstance(headers, dict):
            headers = response.get("headers") if isinstance(response.get("headers"), dict) else {}
        status = observations.get("status")
        if status is None:
            status = response.get("status")
        return self._judge(request_id, text, candidates, observations.get("key"), headers, status)


OpenRedirectLocationProvider = OpenRedirectProvider
