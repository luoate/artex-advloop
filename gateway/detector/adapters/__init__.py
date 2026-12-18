# 模型检测器工厂模块：所有检测服务统一使用 http-v1（advloop-detect-v1）协议。
# 提供 create_detector / probe_profile 工厂函数，屏蔽 HTTP 传输细节。
from __future__ import annotations

import socket
from urllib.parse import urlsplit

from gateway.detector.adapters.base import (
    ModelAdapter,
    ModelAdapterError,
    ModelDetector,
    probe_candidate,
    shared_probe_client,
)
from gateway.detector.adapters.http_v1 import HttpV1Adapter

ADAPTERS: dict[str, type[ModelAdapter]] = {HttpV1Adapter.name: HttpV1Adapter}


def create_detector(profile: dict, *, threshold: float = 0.5, timeout_s: float | None = None) -> ModelDetector:
    """根据模型配置字典创建 ModelDetector 实例。"""
    return ModelDetector(profile, HttpV1Adapter, threshold=threshold, timeout_s=timeout_s)


def _local_service_unreachable(base_url: str) -> bool:
    """对本机地址做短超时 TCP 预检，避免连接被拒时阻塞数秒。"""
    parsed = urlsplit(base_url)
    if (parsed.hostname or "") not in ("127.0.0.1", "localhost", "::1"):
        return False
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        with socket.create_connection((parsed.hostname, port), timeout=0.1):
            return False
    except (OSError, ValueError):
        return True


def probe_profile(profile: dict, *, threshold: float = 0.5, timeout_s: float | None = None) -> dict:
    """对检测服务执行一次健康检查与推理探测。"""
    base = str(profile.get("base_url") or "").rstrip("/")
    if _local_service_unreachable(base):
        return {"ready": False, "stage": "connection", "url": base,
                "message": "无法连接模型服务。请检查地址、端口和服务是否启动。"}
    return HttpV1Adapter.probe(
        profile,
        timeout_s=float(timeout_s if timeout_s is not None else profile.get("timeout_s", 3.0)),
        threshold=threshold,
    )


__all__ = [
    "ADAPTERS",
    "ModelAdapter",
    "ModelAdapterError",
    "ModelDetector",
    "create_detector",
    "probe_candidate",
    "probe_profile",
    "shared_probe_client",
]
