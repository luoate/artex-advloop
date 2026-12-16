from __future__ import annotations

from gateway.detector.adapters.base import ModelAdapter, ModelAdapterError, ModelDetector, probe_candidate
from gateway.detector.adapters.http_json import HttpJsonAdapter
from gateway.detector.adapters.http_v1 import HttpV1Adapter

ADAPTERS: dict[str, type[ModelAdapter]] = {
    HttpV1Adapter.name: HttpV1Adapter,
    HttpJsonAdapter.name: HttpJsonAdapter,
}


def adapter_names() -> set[str]:
    return set(ADAPTERS)


def adapter_class(adapter_id: str) -> type[ModelAdapter]:
    adapter = ADAPTERS.get(adapter_id)
    if adapter is None:
        raise ValueError(f"unsupported model adapter: {adapter_id}")
    return adapter


def create_detector(profile: dict, *, threshold: float = 0.5, timeout_s: float | None = None) -> ModelDetector:
    return ModelDetector(
        profile,
        adapter_class(profile.get("adapter", "")),
        threshold=threshold,
        timeout_s=timeout_s,
    )


def probe_profile(profile: dict, *, threshold: float = 0.5, timeout_s: float | None = None) -> dict:
    adapter = adapter_class(profile.get("adapter", ""))
    return adapter.probe(
        profile,
        timeout_s=float(timeout_s if timeout_s is not None else profile.get("timeout_s", 3.0)),
        threshold=threshold,
    )


__all__ = [
    "ADAPTERS",
    "ModelAdapter",
    "ModelAdapterError",
    "ModelDetector",
    "adapter_names",
    "adapter_class",
    "create_detector",
    "probe_candidate",
    "probe_profile",
]
