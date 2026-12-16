from __future__ import annotations

import math
import time

from gateway.detector.base import DetectionResult, NormalizedRequest


class ModelAdapterError(RuntimeError):
    def __init__(self, message: str, *, stage: str = "inference"):
        super().__init__(message)
        self.stage = stage


def probe_candidate() -> dict:
    return {"location": "query", "name": "id", "raw": "1", "decoded": "1", "skeleton": "1"}


class ModelAdapter:
    """Transport-level adapter for one model service protocol.

    Subclasses talk to a concrete inference service and return a normalized
    inference dict. Thresholding, version checks and failure handling live in
    ``ModelDetector`` so every protocol behaves the same toward the gateway.
    """

    name = ""

    @classmethod
    def validate_options(cls, profile: dict) -> None:
        return None

    @classmethod
    def probe(cls, profile: dict, *, timeout_s: float, threshold: float) -> dict:
        raise NotImplementedError

    def __init__(self, profile: dict, *, timeout_s: float, threshold: float):
        self.profile = profile
        self.base_url = profile["base_url"]
        self.timeout_s = timeout_s
        self.threshold = threshold

    def warmup(self) -> None:
        return None

    def close(self) -> None:
        return None

    def infer(self, req: NormalizedRequest) -> dict:
        """Return ``{"score": float, "hits": [...], "evidence": {...}, "model_version": str}``."""
        raise NotImplementedError


class ModelDetector:
    """Uniform gateway-facing detector around any registered model adapter."""

    name = "model"

    def __init__(self, profile: dict, adapter_cls: type[ModelAdapter], *,
                 threshold: float = 0.5, timeout_s: float | None = None):
        self.profile = profile
        self.model_id = profile["id"]
        self.expected_version = profile.get("expected_model_version", "") or ""
        self.version = self.expected_version or "unknown"
        self.threshold = float(threshold)
        self.on_error = profile.get("on_error", "allow")
        effective_timeout = float(timeout_s if timeout_s is not None else profile.get("timeout_s", 3.0))
        self.adapter = adapter_cls(profile, timeout_s=effective_timeout, threshold=self.threshold)

    def warmup(self) -> None:
        self.adapter.warmup()

    def close(self) -> None:
        self.adapter.close()

    def detect(self, req: NormalizedRequest) -> DetectionResult:
        started = time.perf_counter()
        try:
            raw = self.adapter.infer(req)
            score = float(raw.get("score"))
            if not math.isfinite(score) or not 0.0 <= score <= 1.0:
                raise ModelAdapterError("推理服务返回的 score 超出 0 到 1 范围", stage="contract")
            version = str(raw.get("model_version") or "")
            if self.expected_version and version and version != self.expected_version:
                raise ModelAdapterError(
                    f"模型版本不匹配；配置要求 {self.expected_version}，服务报告 {version}", stage="version"
                )
            label = "sqli" if score >= self.threshold else "benign"
            return DetectionResult(
                label=label,
                score=round(score, 4),
                hits=list(raw.get("hits") or []),
                evidence=raw.get("evidence") if isinstance(raw.get("evidence"), dict) else {},
                detector_name=self.name,
                detector_id=self.model_id,
                detector_version=version or self.version,
                latency_ms=round((time.perf_counter() - started) * 1000, 3),
            )
        except Exception as exc:  # noqa: BLE001 - a broken model service must not take the gateway down
            label = "sqli" if self.on_error == "block" else "benign"
            return DetectionResult(
                label=label,
                score=1.0 if label == "sqli" else 0.0,
                hits=["model_error"],
                evidence={"model_error": {
                    "stage": getattr(exc, "stage", "inference"),
                    "message": str(exc),
                }},
                detector_name=self.name,
                detector_id=self.model_id,
                detector_version=self.version,
                latency_ms=round((time.perf_counter() - started) * 1000, 3),
            )
