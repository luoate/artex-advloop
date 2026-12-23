# 模型适配器基类与模型检测器封装。
# 分层设计：
#   - ModelAdapter：负责单一推理服务协议（HTTP 路径、请求/响应 JSON 格式）的传输层，
#     将不同模型服务的返回统一为 {"score", "hits", "evidence", "model_version"}；
#   - ModelDetector：网关面向的统一检测器，负责阈值判定、模型版本校验以及
#     模型服务异常时的降级策略（on_error = allow/block），使所有适配器对网关行为一致。
from __future__ import annotations

import contextlib
import math
import threading
import time

import httpx

from gateway.detector.base import DetectionResult, NormalizedRequest
from gateway.detector.profiles import profile_attack_types

_PROBE_CLIENT: httpx.Client | None = None
_PROBE_CLIENT_LOCK = threading.Lock()


@contextlib.contextmanager
def shared_probe_client():
    """复用进程级探测客户端，避免每次探测都重新加载 CA 证书。"""
    global _PROBE_CLIENT
    if _PROBE_CLIENT is None:
        with _PROBE_CLIENT_LOCK:
            if _PROBE_CLIENT is None:
                _PROBE_CLIENT = httpx.Client(trust_env=False)
    yield _PROBE_CLIENT


class ModelAdapterError(RuntimeError):
    """模型适配器调用或响应校验错误，携带出错阶段 ``stage``。

    stage 取值约定：
        - ``connection``: 网络连接/超时失败；
        - ``inference``: 推理接口返回非 200 或非 JSON 等；
        - ``contract``: 响应结构不符合协议约定（如 score 越界）；
        - ``version``: 模型版本与配置期望不一致。
    """

    def __init__(self, message: str, *, stage: str = "inference"):
        # 保留错误阶段，便于记录区分连接和推理等问题。
        super().__init__(message)
        self.stage = stage


def probe_candidate() -> dict:
    """构造探测用的最小候选字典（普通查询参数 id=1）。

    在健康检查/探测时用作一次轻量推理的输入，以验证适配器能正常完成
    请求-响应-分数解析全流程。

    返回：
        包含 location/name/raw/decoded/skeleton 字段的候选字典。
    """
    # 使用普通查询参数作为接口探测输入。
    return {"location": "query", "name": "id", "raw": "1", "decoded": "1", "skeleton": "1"}


class ModelAdapter:
    """单一模型服务协议的传输层适配器。

    子类负责与具体推理服务通信并返回规范化的推理字典。
    阈值判定、版本校验和失败处理位于 ``ModelDetector`` 中，
    因此每种协议对网关的行为保持一致。

    属性：
        name: 协议标识，固定为 ``http-v1``。
    """

    name = ""

    @classmethod
    def probe(cls, profile: dict, *, timeout_s: float, threshold: float) -> dict:
        """探测模型服务是否健康且可完成推理。

        子类必须实现，返回统一格式的探测结果字典：
        ``{"ready": bool, "stage": str, "url": str, "message": str, ...}``。

        参数：
            profile: 模型配置字典。
            timeout_s: 请求超时（秒）。
            threshold: 探测推理的判定阈值。

        异常：
            NotImplementedError: 子类未实现。
        """
        raise NotImplementedError

    def __init__(self, profile: dict, *, timeout_s: float, threshold: float):
        """初始化适配器。

        参数：
            profile: 模型配置字典（需包含 base_url）。
            timeout_s: 已解析生效的请求超时（秒）。
            threshold: 判定阈值。
        """
        # 保存清单及本次调用使用的超时和阈值。
        self.profile = profile
        self.base_url = profile["base_url"]
        self.timeout_s = timeout_s
        self.threshold = threshold

    def warmup(self) -> None:
        """预热钩子：需要预先建立连接池的适配器可覆盖此方法。"""
        # 需要预先建立连接的适配器可以覆盖此方法。
        return None

    def close(self) -> None:
        """释放钩子：需要释放 HTTP 连接池等资源的适配器可覆盖此方法。"""
        # 需要释放连接的适配器可以覆盖此方法。
        return None

    def infer(self, req: NormalizedRequest) -> dict:
        """对归一化请求执行一次远程推理，返回规范化结果字典。

        参数：
            req: 归一化请求对象，适配器读取其 candidates/request_id/method/path 等字段。

        返回：
            ``{"score": float, "hits": [...], "evidence": {...}, "model_version": str}``。

        异常：
            ModelAdapterError: 连接失败、响应格式不兼容等。
            NotImplementedError: 子类未实现。
        """
        raise NotImplementedError


class ModelDetector:
    """统一的网关侧模型检测器，包装任意已注册的模型适配器。

    属性：
        name: 固定为 ``model``，写入 DetectionResult.detector_name。
        model_id / version / threshold / on_error 等来自模型配置与网关配置。
    """

    name = "model"

    def __init__(self, profile: dict, adapter_cls: type[ModelAdapter], *,
                 threshold: float = 0.5, timeout_s: float | None = None):
        """初始化模型检测器并实例化底层适配器。

        参数：
            profile: 模型配置字典；读取 id、expected_model_version、on_error、timeout_s。
            adapter_cls: 适配器类（由 adapters.create_detector 查找传入）。
            threshold: 判定 sqli 的阈值。
            timeout_s: 超时覆盖值；None 时使用配置中的 timeout_s（缺省 3.0 秒）。
        """
        # 显式传入的超时优先于清单中的默认值。
        self.profile = profile
        self.model_id = profile["id"]
        # 期望模型版本为空时不做版本强校验；version 兜底为 "unknown"。
        self.expected_version = profile.get("expected_model_version", "") or ""
        self.version = self.expected_version or "unknown"
        self.threshold = float(threshold)
        # on_error 决定模型异常时的默认标签：block -> 攻击类型，否则 benign。
        self.on_error = profile.get("on_error", "allow")
        self.attack_types = profile_attack_types(profile)
        effective_timeout = float(timeout_s if timeout_s is not None else profile.get("timeout_s", 3.0))
        self.adapter = adapter_cls(profile, timeout_s=effective_timeout, threshold=self.threshold)

    def warmup(self) -> None:
        """预热底层适配器（例如建立复用的 HTTP 连接）。"""
        self.adapter.warmup()

    def close(self) -> None:
        """释放底层适配器资源。"""
        self.adapter.close()

    def detect(self, req: NormalizedRequest, *,
               attack_types: tuple[str, ...] | list[str] | None = None) -> DetectionResult:
        """调用适配器推理并按阈值/版本校验生成多类型检测结果。

        模型 profile 声明的 attack_types 由远程服务一次推理返回；本轮启用但
        未被该模型覆盖的类型（例如 SQLi 模型未覆盖的 XSS）自动回退到规则检测器，
        形成按类型替换规则兜底的能力。模型异常时按 ``on_error`` 降级，只影响
        模型覆盖的类型，不阻断其他类型的规则兜底。
        """
        started = time.perf_counter()
        requested = tuple(attack_types) if attack_types else self.attack_types
        model_kinds = tuple(kind for kind in requested if kind in self.attack_types)
        fallback_kinds = tuple(kind for kind in requested if kind not in self.attack_types)
        scores: dict[str, float] = {}
        model_hits: list = []
        model_evidence: dict = {}
        model_version = self.version
        model_error: dict | None = None
        model_blocked = False

        if model_kinds:
            try:
                raw = self.adapter.infer(req)
                raw_scores = raw.get("scores")
                if not isinstance(raw_scores, dict):
                    raise ModelAdapterError("推理服务没有返回 scores 对象", stage="contract")
                for kind in model_kinds:
                    value = raw_scores.get(kind)
                    try:
                        score = float(value) if not isinstance(value, bool) else math.nan
                    except (TypeError, ValueError, OverflowError):
                        score = math.nan
                    if not math.isfinite(score) or not 0.0 <= score <= 1.0:
                        raise ModelAdapterError(
                            "推理服务返回的 score 超出 0 到 1 范围", stage="contract"
                        )
                    scores[kind] = score
                version = str(raw.get("model_version") or "")
                if self.expected_version and version and version != self.expected_version:
                    raise ModelAdapterError(
                        f"模型版本不匹配；配置要求 {self.expected_version}，服务报告 {version}",
                        stage="version",
                    )
                model_version = version or self.version
                model_hits = list(raw.get("hits") or [])
                model_evidence = raw.get("evidence") if isinstance(raw.get("evidence"), dict) else {}
            except Exception as exc:  # noqa: BLE001 - 模型服务异常时按配置返回结果，避免网关中断
                model_error = {
                    "stage": getattr(exc, "stage", "inference"),
                    "message": str(exc),
                }
                model_blocked = self.on_error == "block"
                fallback_score = 1.0 if model_blocked else 0.0
                scores.update({kind: fallback_score for kind in model_kinds})
                if model_blocked:
                    model_hits = ["model_error"]
                    model_evidence = {"model_error": model_error}

        rule_result = None
        if fallback_kinds:
            # 延迟导入避免 gateway.detector 包初始化时的循环依赖。
            from gateway.detector.rules import RulesDetector

            rule_result = RulesDetector(
                threshold=self.threshold, attack_types=fallback_kinds,
            ).detect(req, attack_types=fallback_kinds)
            for kind in fallback_kinds:
                if kind in rule_result.scores:
                    scores[kind] = rule_result.scores[kind]

        ordered = [kind for kind in requested if kind in scores]
        if not ordered:
            ordered = list(self.attack_types)
        positive = [kind for kind in ordered if scores.get(kind, 0.0) >= self.threshold]
        primary = max(positive or ordered, key=lambda kind: scores.get(kind, 0.0))
        primary_score = scores.get(primary, 0.0)
        if primary in fallback_kinds and rule_result is not None:
            hits = rule_result.hits
            evidence = dict(rule_result.evidence)
            if model_error is not None:
                evidence["model_error"] = model_error
        else:
            hits = model_hits
            evidence = model_evidence
        if model_error is not None and primary in model_kinds and not model_evidence:
            evidence = {"model_error": model_error}
        return DetectionResult(
            label=primary if primary_score >= self.threshold else "benign",
            score=round(primary_score, 4),
            hits=hits,
            evidence=evidence,
            detector_name=self.name,
            detector_id=self.model_id,
            detector_version=model_version,
            latency_ms=round((time.perf_counter() - started) * 1000, 3),
            attack_type=primary,
            scores={kind: round(scores[kind], 4) for kind in ordered},
        )
