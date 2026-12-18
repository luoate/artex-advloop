# 检测器子包入口：统一导出规则检测器、模型检测器、适配器与工厂函数。
# 上层（gateway.proxy）只依赖 Detector 协议，具体使用规则还是模型由配置决定。
# 导出内容：
#   - Detector: 检测器协议接口；
#   - RulesDetector: 内置正则规则检测器（gateway.detector.rules_v0）；
#   - ModelDetector / ModelAdapter / ModelAdapterError: 模型服务检测器与适配器基类；
#   - ADAPTERS: 模型检测器协议映射表（http-v1）；
#   - create_detector: 根据模型配置字典创建 ModelDetector 的工厂函数；
#   - probe_profile: 探测模型服务是否健康并就绪。
from gateway.detector.rules_v0 import RulesDetector
from gateway.detector.adapters import (
    ADAPTERS,
    ModelAdapter,
    ModelAdapterError,
    ModelDetector,
    create_detector,
    probe_profile,
)
from gateway.detector.base import Detector

__all__ = [
    "ADAPTERS",
    "Detector",
    "ModelAdapter",
    "ModelAdapterError",
    "ModelDetector",
    "RulesDetector",
    "create_detector",
    "probe_profile",
]
