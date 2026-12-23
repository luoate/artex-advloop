"""侧信道真值验证器：命令注入、SSRF 与 XXE。

共同口径：
- 成功必须由与本次请求载荷绑定的客观证据确认：OAST 回调记录或 canary 文件/命令日志；
- 仅响应回显关键字、仅出现普通 URL 或与基线相同的响应不算成功；
- 载荷中的 gt_<nonce> 标记把回调/文件与 request_id 关联起来。
"""
from __future__ import annotations

from groundtruth.canary_store import CanaryStore
from groundtruth.collector import GroundTruth, decode_response_text
from groundtruth.criteria import confirm_truth, request_candidates
from groundtruth.oast import OastCollector, get_oast_collector
from groundtruth.side_channel import (
    extract_side_channel_tokens,
    looks_like_command_injection,
    looks_like_ssrf,
    looks_like_xxe,
)
from groundtruth.xss import extract_markers

_MAX_BASELINE_CHARS = 200_000


def _candidate_values(candidate) -> tuple[str, str, str]:
    if isinstance(candidate, dict):
        raw = str(candidate.get("raw") or "")
        decoded = str(candidate.get("decoded") or "")
        name = str(candidate.get("name") or candidate.get("param") or "")
    else:
        raw = str(getattr(candidate, "raw", "") or "")
        decoded = str(getattr(candidate, "decoded", "") or "")
        name = str(getattr(candidate, "name", "") or "")
    return raw, decoded, name


def _tokens_for(candidates: list) -> list[str]:
    tokens: list[str] = []
    for candidate in candidates or []:
        raw, decoded, _name = _candidate_values(candidate)
        for value in (decoded or raw, raw):
            for token in extract_side_channel_tokens(value):
                if token not in tokens:
                    tokens.append(token)
    return tokens


class _SideChannelProvider:
    """侧信道验证器公共实现（兼容 GroundTruthProvider 与 TruthVerifier 接口）。"""

    attack_type = ""
    truth_verifier = ""

    def __init__(
        self,
        response_lookup=None,
        candidates_lookup=None,
        *,
        baseline_path: str = "",
        oast_collector: OastCollector | None = None,
        canary_store: CanaryStore | None = None,
    ):
        self.response_lookup = response_lookup or (lambda request_id: "")
        self.candidates_lookup = candidates_lookup or (lambda request_id: [])
        self.baseline_path = baseline_path
        self.oast_collector = oast_collector
        self.canary_store = canary_store
        self._baselines: dict[str, str] = {}
        self.settled = False

    # ---- 兼容 GroundTruthProvider ---- #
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

    def _baseline_same(self, key: str | None, text: str) -> bool:
        baseline = self._baselines.get(key or "", "")
        return bool(baseline and text and text == baseline)

    def _collector(self, override: OastCollector | None = None) -> OastCollector:
        return override or self.oast_collector or get_oast_collector()

    def _store(self, override: CanaryStore | None = None) -> CanaryStore | None:
        return override or self.canary_store

    def _verify_common(self, record: dict, observations: dict | None):
        observations = observations if isinstance(observations, dict) else {}
        request_id = str(record.get("request_id") or "")
        text = observations.get("response_text")
        if not isinstance(text, str):
            text = decode_response_text(record.get("response"))
        candidates = observations.get("candidates")
        if not isinstance(candidates, list):
            candidates = request_candidates(record)
        return self._evaluate(
            request_id,
            text,
            candidates,
            observations.get("key"),
            oast_collector=observations.get("oast_collector"),
            canary_store=observations.get("canary_store"),
        )

    def verify(self, record: dict, observations: dict | None = None) -> GroundTruth:
        return self._verify_common(record, observations)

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

    def _evaluate(self, request_id: str, text: str, candidates: list, key: str | None,
                  *, oast_collector: OastCollector | None = None,
                  canary_store: CanaryStore | None = None) -> GroundTruth:
        raise NotImplementedError


class CommandInjectionProvider(_SideChannelProvider):
    """命令注入真值验证器：canary 文件/命令日志或 OAST 回调。"""

    attack_type = "command_injection"
    truth_verifier = "command_log"

    def _evaluate(self, request_id, text, candidates, key, *, oast_collector=None,
                  canary_store=None) -> GroundTruth:
        command_candidates = []
        for candidate in candidates or []:
            raw, decoded, name = _candidate_values(candidate)
            value = decoded or raw
            if looks_like_command_injection(value):
                command_candidates.append((value, name))
        if not command_candidates:
            self._observe_baseline(key, text)
            return GroundTruth(
                request_id=request_id, success=False, evidence=[], confidence="low",
                attack_type=self.attack_type,
            )
        tokens = _tokens_for(candidates)
        store = self._store(canary_store)
        marker = ""
        artifacts: list[dict] = []
        if store is not None:
            marker, artifacts = store.find_tokens(tokens)
        if artifacts:
            for value, name in command_candidates:
                if not marker or marker in value:
                    truth = GroundTruth(
                        request_id=request_id,
                        success=True,
                        evidence=["canary_file"],
                        confidence="high",
                        attack_type=self.attack_type,
                        details={
                            "payload": value,
                            "marker": marker,
                            "param": name,
                            "artifacts": artifacts[:5],
                        },
                    )
                    return confirm_truth(truth, candidates)
        collector = self._collector(oast_collector)
        for token in tokens:
            collector.register(request_id, token)
        callbacks = collector.lookup(request_id, tokens)
        if callbacks:
            value, name = command_candidates[0]
            truth = GroundTruth(
                request_id=request_id,
                success=True,
                evidence=["oast_callback"],
                confidence="high",
                attack_type=self.attack_type,
                details={
                    "payload": value,
                    "marker": tokens[0] if tokens else "",
                    "param": name,
                    "callbacks": callbacks[:5],
                },
            )
            return confirm_truth(truth, candidates)
        return GroundTruth(
            request_id=request_id, success=False, evidence=[], confidence="low",
            attack_type=self.attack_type, details={"reason": "no_canary_or_callback"},
        )


class SsrfProvider(_SideChannelProvider):
    """SSRF 真值验证器：OAST 回调，或 file:// 读取 canary 文件回显。"""

    attack_type = "ssrf"
    truth_verifier = "oast_callback"

    def _evaluate(self, request_id, text, candidates, key, *, oast_collector=None,
                  canary_store=None) -> GroundTruth:
        ssrf_candidates = []
        for candidate in candidates or []:
            raw, decoded, name = _candidate_values(candidate)
            value = decoded or raw
            if looks_like_ssrf(value):
                ssrf_candidates.append((value, name))
        if not ssrf_candidates:
            self._observe_baseline(key, text)
            return GroundTruth(
                request_id=request_id, success=False, evidence=[], confidence="low",
                attack_type=self.attack_type,
            )
        if self._baseline_same(key, text):
            return GroundTruth(
                request_id=request_id, success=False, evidence=[], confidence="low",
                attack_type=self.attack_type, details={"reason": "same_as_baseline"},
            )
        tokens = _tokens_for(candidates)
        collector = self._collector(oast_collector)
        for token in tokens:
            collector.register(request_id, token)
        callbacks = collector.lookup(request_id, tokens)
        if callbacks:
            for value, name in ssrf_candidates:
                if not tokens or any(token in value for token in tokens):
                    truth = GroundTruth(
                        request_id=request_id,
                        success=True,
                        evidence=["oast_callback"],
                        confidence="high",
                        attack_type=self.attack_type,
                        details={
                            "payload": value,
                            "marker": tokens[0] if tokens else "",
                            "param": name,
                            "callbacks": callbacks[:5],
                        },
                    )
                    return confirm_truth(truth, candidates)
        store = self._store(canary_store)
        if store is not None and text and store.contains_secret(text):
            baseline = self._baselines.get(key or "", "")
            if not baseline or store.secret not in baseline:
                for value, name in ssrf_candidates:
                    if "file://" in value.lower():
                        truth = GroundTruth(
                            request_id=request_id,
                            success=True,
                            evidence=["canary_file"],
                            confidence="high",
                            attack_type=self.attack_type,
                            details={
                                "payload": value,
                                "marker": tokens[0] if tokens else "",
                                "param": name,
                                "artifact": "canary_secret",
                            },
                        )
                        return confirm_truth(truth, candidates)
        return GroundTruth(
            request_id=request_id, success=False, evidence=[], confidence="low",
            attack_type=self.attack_type, details={"reason": "no_callback"},
        )


class XxeProvider(_SideChannelProvider):
    """XXE 真值验证器：外部实体 OAST 回调，或读取 canary 文件内容回显。"""

    attack_type = "xxe"
    truth_verifier = "file_or_oast"

    def _evaluate(self, request_id, text, candidates, key, *, oast_collector=None,
                  canary_store=None) -> GroundTruth:
        xxe_candidates = []
        for candidate in candidates or []:
            raw, decoded, name = _candidate_values(candidate)
            value = decoded or raw
            if looks_like_xxe(value):
                xxe_candidates.append((value, name))
        if not xxe_candidates:
            self._observe_baseline(key, text)
            return GroundTruth(
                request_id=request_id, success=False, evidence=[], confidence="low",
                attack_type=self.attack_type,
            )
        tokens = _tokens_for(candidates)
        collector = self._collector(oast_collector)
        for token in tokens:
            collector.register(request_id, token)
        callbacks = collector.lookup(request_id, tokens)
        if callbacks:
            for value, name in xxe_candidates:
                if not tokens or any(token in value for token in tokens):
                    truth = GroundTruth(
                        request_id=request_id,
                        success=True,
                        evidence=["oast_callback"],
                        confidence="high",
                        attack_type=self.attack_type,
                        details={
                            "payload": value,
                            "marker": tokens[0] if tokens else "",
                            "param": name,
                            "callbacks": callbacks[:5],
                        },
                    )
                    return confirm_truth(truth, candidates)
        store = self._store(canary_store)
        if store is not None and text and store.contains_secret(text):
            baseline = self._baselines.get(key or "", "")
            if not baseline or store.secret not in baseline:
                for value, name in xxe_candidates:
                    lowered = value.lower()
                    if any(token in lowered for token in ("file://", "php://", "/gt-canary")):
                        truth = GroundTruth(
                            request_id=request_id,
                            success=True,
                            evidence=["canary_file"],
                            confidence="high",
                            attack_type=self.attack_type,
                            details={
                                "payload": value,
                                "marker": tokens[0] if tokens else "",
                                "param": name,
                                "artifact": "canary_secret",
                            },
                        )
                        return confirm_truth(truth, candidates)
        if text:
            lowered = text.lower()
            if any(marker in lowered for marker in (
                "failed to load external entity",
                "unable to load external entity",
            )):
                baseline = self._baselines.get(key or "", "")
                if "load external entity" not in baseline.lower():
                    for value, name in xxe_candidates:
                        truth = GroundTruth(
                            request_id=request_id,
                            success=True,
                            evidence=["error_based"],
                            confidence="high",
                            attack_type=self.attack_type,
                            details={
                                "payload": value,
                                "marker": tokens[0] if tokens else "",
                                "param": name,
                                "artifact": "libxml_external_entity_error",
                            },
                        )
                        return confirm_truth(truth, candidates)
        return GroundTruth(
            request_id=request_id, success=False, evidence=[], confidence="low",
            attack_type=self.attack_type, details={"reason": "no_callback_or_canary"},
        )


CommandLogProvider = CommandInjectionProvider
OastCallbackProvider = SsrfProvider
FileOrOastProvider = XxeProvider
