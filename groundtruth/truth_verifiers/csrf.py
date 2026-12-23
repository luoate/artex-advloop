"""CSRF 真值验证器：真实浏览器登录检查确认服务端受控状态发生变化。

验证口径：
- 请求必须包含不带防 CSRF token 的敏感状态变更字段（如 password_new）；
- 成功与否由无头浏览器（Playwright/Chrome）提交登录/凭据检查表单确认新密码
  已生效，或由回放阶段即时浏览器验证产生的 state_proof 确认；
- 状态必须与该请求载荷中的唯一标记 ``gt_<nonce>`` 绑定，普通响应文案不算成功。
"""
from __future__ import annotations

import threading

from groundtruth import browser
from groundtruth.collector import GroundTruth
from groundtruth.criteria import confirm_truth
from groundtruth.side_channel import looks_like_csrf_candidate
from groundtruth.truth_verifiers.side_channel import _candidate_values
from groundtruth.xss import extract_markers

_PASSWORD_NAMES = {
    "password_new", "new_password", "pass_new", "password_conf",
    "password_confirm", "confirm_password", "password2",
}


def _password_value(candidates: list) -> tuple[str, str, str]:
    """从候选列表中挑选密码变更值，返回 (password, marker, param)。"""
    fallback = ("", "", "")
    for candidate in candidates or []:
        raw, decoded, name = _candidate_values(candidate)
        value = (decoded or raw).strip()
        if not looks_like_csrf_candidate(candidate):
            continue
        markers = extract_markers(value)
        marker = markers[0] if markers else ""
        if name.strip().lower() in _PASSWORD_NAMES:
            password = marker or value
            return password, marker, name
        if not fallback[0]:
            fallback = (marker or value, marker, name)
    return fallback


class CsrfStateChangeProvider:
    """CSRF 状态变化真值验证器（浏览器登录检查）。"""

    attack_type = "csrf"
    truth_verifier = "state_change"

    def __init__(
        self,
        response_lookup=None,
        candidates_lookup=None,
        *,
        baseline_path: str = "",
        state_verification: dict | None = None,
        state_proof_lookup=None,
        browser_runner=None,
        restore_runner=None,
    ):
        self.response_lookup = response_lookup or (lambda request_id: "")
        self.candidates_lookup = candidates_lookup or (lambda request_id: [])
        self.baseline_path = baseline_path
        self.state_verification = dict(state_verification or {})
        self.state_proof_lookup = state_proof_lookup
        self.browser_runner = browser_runner
        self.restore_runner = restore_runner
        self._baselines: dict[str, str] = {}
        self._cache: dict[str, GroundTruth] = {}
        self._lock = threading.Lock()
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
            self._baselines[key] = text[:200_000]

    def capture_baseline(self, key: str, request_id: str, *, timeout_s: float = 5.0,
                         observed_duration_ms: float | None = None) -> None:
        try:
            text = self.response_lookup(request_id) or ""
        except Exception:  # noqa: BLE001
            text = ""
        if text:
            self.capture_baseline_response(key, text)
        return None

    def _failure(self, request_id: str, reason: str, **details) -> GroundTruth:
        return GroundTruth(
            request_id=request_id,
            success=False,
            evidence=[],
            confidence="low",
            attack_type=self.attack_type,
            details={"reason": reason, **details},
        )

    def _login_verify(self, password: str) -> dict:
        config = self.state_verification
        if self.browser_runner is not None:
            return dict(self.browser_runner(password, config) or {})
        cookies, _header = browser.resolve_state_cookies(config)
        return browser.verify_login_password(
            str(config.get("verify_url") or ""),
            str(config.get("username") or "admin"),
            password,
            str(config.get("success_text") or ""),
            cookies=cookies,
            cookie_url=str(config.get("cookie_url") or config.get("verify_url") or ""),
            username_field=str(config.get("username_field") or "username"),
            password_field=str(config.get("password_field") or "password"),
        )

    def _restore_state(self) -> None:
        if self.restore_runner is not None:
            try:
                self.restore_runner(self.state_verification)
            except Exception:  # noqa: BLE001
                pass
            return
        browser.restore_state(self.state_verification)

    def _evaluate(self, request_id: str, text: str, candidates: list, key: str | None,
                  *, oast_collector=None, canary_store=None) -> GroundTruth:
        with self._lock:
            cached = self._cache.get(request_id)
        if cached is not None:
            return cached
        if not any(looks_like_csrf_candidate(candidate) for candidate in candidates or []):
            if key and text and key not in self._baselines:
                self._baselines[key] = text[:200_000]
            return GroundTruth(
                request_id=request_id, success=False, evidence=[], confidence="low",
                attack_type=self.attack_type,
            )
        password, marker, name = _password_value(candidates)
        if not password:
            return self._failure(request_id, "no_state_marker")
        proof = None
        if callable(self.state_proof_lookup):
            try:
                proof = self.state_proof_lookup(request_id)
            except Exception:  # noqa: BLE001
                proof = None
        if isinstance(proof, dict):
            proof_marker = str(proof.get("marker") or "")
            verified = bool(proof.get("verified") or proof.get("ok"))
            if verified and (not marker or not proof_marker or marker == proof_marker):
                truth = GroundTruth(
                    request_id=request_id,
                    success=True,
                    evidence=["state_change"],
                    confidence="high",
                    attack_type=self.attack_type,
                    details={
                        "payload": password,
                        "marker": marker or proof_marker,
                        "param": name,
                        "verification": proof.get("method") or "browser_login",
                        "probe": proof.get("probe") or {},
                    },
                )
                truth = confirm_truth(truth, candidates)
                with self._lock:
                    self._cache[request_id] = truth
                return truth
            truth = self._failure(
                request_id, "state_not_changed",
                verification=proof.get("method") or "browser_login",
                probe=proof.get("probe") or {},
            )
            with self._lock:
                self._cache[request_id] = truth
            return truth

        result = self._login_verify(password)
        if result.get("ok"):
            self._restore_state()
            truth = GroundTruth(
                request_id=request_id,
                success=True,
                evidence=["state_change"],
                confidence="high",
                attack_type=self.attack_type,
                details={
                    "payload": password,
                    "marker": marker,
                    "param": name,
                    "verification": "browser_login",
                    "probe": {
                        "matched_text": result.get("matched_text") or "",
                        "final_url": result.get("final_url") or "",
                    },
                },
            )
            truth = confirm_truth(truth, candidates)
        else:
            reason = "browser_unavailable" if result.get("error") else "state_not_changed"
            truth = self._failure(
                request_id, reason,
                verification="browser_login",
                error=str(result.get("error") or ""),
            )
            truth = confirm_truth(truth, candidates) if truth.success else truth
        with self._lock:
            self._cache[request_id] = truth
        return truth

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
        return self._evaluate(request_id, text, list(candidates), key)

    def verify(self, record: dict, observations: dict | None = None) -> GroundTruth:
        observations = observations if isinstance(observations, dict) else {}
        request_id = str(record.get("request_id") or "")
        candidates = observations.get("candidates")
        if not isinstance(candidates, list):
            from groundtruth.criteria import request_candidates
            candidates = request_candidates(record)
        return self._evaluate(
            request_id, observations.get("response_text") or "", candidates,
            observations.get("key"),
        )


StateChangeProvider = CsrfStateChangeProvider
