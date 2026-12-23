"""按攻击类型注册的规则检测包。

每个攻击类型对应一个 ``rules/<type>.py`` 规则包，统一输出 ``hits`` / ``family``
提示与 ``score``。``RulesDetector`` 对启用的规则包分别评分，返回得分最高者；
正类标签（``sqli`` / ``xss`` 等）与 ``attack_type`` 保持一致，网关再根据
本轮启用的攻击类型决定是否拦截。
"""
from __future__ import annotations

import time

from gateway.detector.base import DetectionResult, NormalizedRequest
from gateway.detector.rules import sqli, xss

# 攻击类型 ID -> 规则包模块。
PACKS = {
    "sqli": sqli,
    "xss": xss,
}

SUPPORTED_ATTACK_TYPES: tuple[str, ...] = tuple(PACKS)

# 攻击类型 ID -> AttackTypeSpec.detector_pack 中的声明值。
DETECTOR_PACKS = {kind: f"rules/{kind}" for kind in PACKS}

THRESHOLD = 0.5


class RulesDetector:
    """基于正则规则的检测器，按攻击类型加载多个规则包。

    属性：
        name: 检测器名称，固定为 ``rules``。
        version: 规则版本，默认 ``v0``。
        threshold: 判为正类的分数阈值。
        attack_types: 启用的规则包攻击类型；缺省启用全部已注册规则包。
    """

    name = "rules"

    def __init__(self, version: str = "v0", threshold: float = THRESHOLD,
                 attack_types: tuple[str, ...] | list[str] | None = None):
        self.version = version
        self.threshold = threshold
        kinds = tuple(attack_types) if attack_types else SUPPORTED_ATTACK_TYPES
        self.attack_types = tuple(kind for kind in kinds if kind in PACKS) or SUPPORTED_ATTACK_TYPES

    def warmup(self) -> None:
        """规则检测器无需预热，空操作。"""
        return None

    def detect(self, req: NormalizedRequest) -> DetectionResult:
        """对启用的攻击类型规则包分别评分并返回最优结果。

        任一规则包判为正类时优先返回其中得分最高者；全部未达阈值时返回
        得分最高的结果（labal 为 benign）。得分与证据格式与单包一致。
        """
        started = time.perf_counter()
        results = [
            PACKS[kind].detect_candidates(
                req, detector_name=self.name, version=self.version, threshold=self.threshold,
            )
            for kind in self.attack_types
        ]
        best = results[0]
        for result in results[1:]:
            best_rank = (1 if best.label != "benign" else 0, best.score)
            rank = (1 if result.label != "benign" else 0, result.score)
            if rank > best_rank:
                best = result
        latency_ms = (time.perf_counter() - started) * 1000
        return DetectionResult(
            label=best.label,
            score=best.score,
            hits=best.hits,
            evidence=best.evidence,
            detector_name=self.name,
            detector_version=self.version,
            latency_ms=round(latency_ms, 3),
            attack_type=best.attack_type,
        )

    def close(self) -> None:
        """规则检测器无外部连接，空操作。"""
        return None
