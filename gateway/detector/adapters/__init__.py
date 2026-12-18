# 模型适配器注册表与工厂模块。
# 职责：
#   - 注册所有受支持的推理服务协议适配器（http-v1 原生协议、http-json 通用协议）；
#   - 根据模型配置中的 adapter 字段查找适配器类；
#   - 提供 create_detector / probe_profile 工厂函数，屏蔽具体协议差异。
# 新增适配器时只需实现 ModelAdapter 子类并在此处注册到 ADAPTERS。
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
from gateway.detector.adapters.http_json import HttpJsonAdapter
from gateway.detector.adapters.http_v1 import HttpV1Adapter

# 适配器 ID -> 适配器类的映射；ID 即 config/models.json 中 profile.adapter 的取值。
ADAPTERS: dict[str, type[ModelAdapter]] = {
    HttpV1Adapter.name: HttpV1Adapter,
    HttpJsonAdapter.name: HttpJsonAdapter,
}


def adapter_names() -> set[str]:
    """返回所有已注册适配器 ID 的集合，供配置校验时枚举可用值。"""
    return set(ADAPTERS)


def adapter_class(adapter_id: str) -> type[ModelAdapter]:
    """根据适配器 ID 查找对应的适配器类。

    参数：
        adapter_id: 模型配置中的 adapter 字段值。

    返回：
        ModelAdapter 子类。

    异常：
        ValueError: 适配器未注册或不支持。
    """
    adapter = ADAPTERS.get(adapter_id)
    if adapter is None:
        raise ValueError(f"unsupported model adapter: {adapter_id}")
    return adapter


def create_detector(profile: dict, *, threshold: float = 0.5, timeout_s: float | None = None) -> ModelDetector:
    """根据模型配置字典创建 ModelDetector 实例。

    参数：
        profile: 已校验的模型配置字典（需包含 adapter、base_url、id 等字段）。
        threshold: 判定 sqli 的分数阈值，默认 0.5。
        timeout_s: 超时覆盖值（秒）；None 表示使用 profile 中的 timeout_s。

    返回：
        绑定对应适配器类的 ModelDetector。

    异常：
        ValueError: profile 中的 adapter 未注册。
    """
    return ModelDetector(
        profile,
        adapter_class(profile.get("adapter", "")),
        threshold=threshold,
        timeout_s=timeout_s,
    )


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
    """按模型配置的适配器类型执行一次健康检查与推理探测。

    参数：
        profile: 模型配置字典。
        threshold: 探测推理使用的阈值。
        timeout_s: 超时覆盖值；None 时使用 profile.timeout_s（再缺省为 3.0 秒）。

    返回：
        适配器 probe 方法返回的结果字典（包含 ready/stage/url/message 等）。

    异常：
        ValueError: adapter 未注册。
    """
    base = str(profile.get("base_url") or "").rstrip("/")
    if _local_service_unreachable(base):
        return {"ready": False, "stage": "connection", "url": base,
                "message": "无法连接模型服务。请检查地址、端口和服务是否启动。"}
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
    "shared_probe_client",
]
