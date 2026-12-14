from __future__ import annotations

import time
from dataclasses import asdict

import httpx

from gateway.detector.base import DetectionResult, NormalizedRequest


class RemoteModelDetector:
    """HTTP client for a future SQLi classifier. Same contract as RulesDetector.

    Expected endpoint: POST {base_url}/v1/detect with the normalized request,
    returning label/score/hits/model_version.
    """

    name = "model"

    def __init__(
        self,
        base_url: str,
        *,
        timeout_s: float = 3.0,
        threshold: float = 0.5,
        version: str = "unknown",
    ):
        self.base_url = base_url.rstrip("/")
        self.timeout_s = timeout_s
        self.threshold = threshold
        self.version = version
        self._client: httpx.Client | None = None

    def warmup(self) -> None:
        self._client = httpx.Client(timeout=self.timeout_s, trust_env=False)

    def detect(self, req: NormalizedRequest) -> DetectionResult:
        if self._client is None:
            self.warmup()
        assert self._client is not None

        started = time.perf_counter()
        payload = {
            "request": {
                "request_id": req.request_id,
                "method": req.method,
                "path": req.path,
                "candidates": [asdict(candidate) for candidate in req.candidates],
            },
            "options": {"threshold": self.threshold, "return_features": True},
        }
        response = self._client.post(f"{self.base_url}/v1/detect", json=payload)
        response.raise_for_status()
        body = response.json()

        latency_ms = (time.perf_counter() - started) * 1000
        return DetectionResult(
            label=body.get("label", "benign"),
            score=float(body.get("score", 0.0)),
            hits=body.get("hits", []),
            evidence=body.get("evidence", {}),
            detector_name=self.name,
            detector_version=body.get("model_version", self.version),
            latency_ms=round(latency_ms, 3),
        )
