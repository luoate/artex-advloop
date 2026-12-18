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
        name: 适配器 ID（在 ADAPTERS 中注册的键，如 ``http-v1``、``http-json``）。
    """

    name = ""

    @classmethod
    def validate_options(cls, profile: dict) -> None:
        """校验该适配器专属的 ``profile["options"]``。

        基类默认不做任何校验；子类可覆盖此方法，
        在配置加载阶段发现非法选项并抛出 ValueError。

        参数：
            profile: 已通过公共字段校验的模型配置字典。

        异常：
            ValueError: 适配器选项不合法。
        """
        # 子类可覆盖此方法，检查协议专属选项。
        return None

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
        # on_error 决定模型异常时的默认标签：block -> sqli，否则 benign。
        self.on_error = profile.get("on_error", "allow")
        effective_timeout = float(timeout_s if timeout_s is not None else profile.get("timeout_s", 3.0))
        self.adapter = adapter_cls(profile, timeout_s=effective_timeout, threshold=self.threshold)

    def warmup(self) -> None:
        """预热底层适配器（例如建立复用的 HTTP 连接）。"""
        self.adapter.warmup()

    def close(self) -> None:
        """释放底层适配器资源。"""
        self.adapter.close()

    def detect(self, req: NormalizedRequest) -> DetectionResult:
        """调用适配器推理并按阈值/版本校验生成检测结果。

        流程：
            1. 调用 adapter.infer(req) 获取原始推理字典；
            2. 校验 score 为 0~1 的有限数值，否则抛出 contract 阶段错误；
            3. 若配置了 expected_model_version 且服务返回了版本，两者必须一致，
               否则抛出 version 阶段错误；
            4. 按阈值判定 label 并构造 DetectionResult；
            5. 任意异常（模型不可用、超时、契约/版本错误等）均按 ``on_error``
               降级返回：block -> 标为 sqli（score=1.0），allow -> 标为 benign（score=0.0），
               hits 写入 ``model_error``，evidence 保存出错阶段与消息。

        参数：
            req: 归一化请求对象。

        返回：
            DetectionResult；并在 latency_ms 中记录本次检测耗时（毫秒，保留 3 位小数）。
        """
        # 使用单调计时器测量本次调用耗时。
        started = time.perf_counter()
        try:
            raw = self.adapter.infer(req)
            # 分数必须是范围内的有限数值。
            score = float(raw.get("score"))
            if not math.isfinite(score) or not 0.0 <= score <= 1.0:
                raise ModelAdapterError("推理服务返回的 score 超出 0 到 1 范围", stage="contract")
            version = str(raw.get("model_version") or "")
            # 仅当配置要求了版本且服务报告了版本时才比较，避免旧服务无版本字段时误判。
            if self.expected_version and version and version != self.expected_version:
                raise ModelAdapterError(
                    f"模型版本不匹配；配置要求 {self.expected_version}，服务报告 {version}", stage="version"
                )
            label = "sqli" if score >= self.threshold else "benign"
            return DetectionResult(
                label=label,
                score=round(score, 4),
                hits=list(raw.get("hits") or []),
                # 仅当 evidence 为字典时采用，否则置空字典。
                evidence=raw.get("evidence") if isinstance(raw.get("evidence"), dict) else {},
                detector_name=self.name,
                detector_id=self.model_id,
                detector_version=version or self.version,
                latency_ms=round((time.perf_counter() - started) * 1000, 3),
            )
        except Exception as exc:  # noqa: BLE001 - 模型服务异常时按配置返回结果，避免网关中断
            # 按 on_error 策略降级：block 模式故障时保守拦截，allow 模式故障时放行。
            label = "sqli" if self.on_error == "block" else "benign"
            return DetectionResult(
                label=label,
                score=1.0 if label == "sqli" else 0.0,
                hits=["model_error"],
                evidence={"model_error": {
                    # 非 ModelAdapterError 异常没有 stage 属性，统一归为 inference。
                    "stage": getattr(exc, "stage", "inference"),
                    "message": str(exc),
                }},
                detector_name=self.name,
                detector_id=self.model_id,
                detector_version=self.version,
                latency_ms=round((time.perf_counter() - started) * 1000, 3),
            )
