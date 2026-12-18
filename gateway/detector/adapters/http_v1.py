# 原生 advloop HTTP 协议适配器（adapter ID: http-v1）。
# 协议约定：
#   GET  /health      -> 返回 JSON 对象，``ready`` 为真表示服务就绪，
#                        并可附带 model_version/encoder/feature_dimensions/device；
#   POST /v1/detect   -> 请求体 {"request": {request_id, method, path, candidates}, "options": {...}}；
#                        响应体需包含 label(benign/sqli)、score(0~1)，可选 hits/evidence/model_version。
# 该协议与 model_service/http_api.py 提供的本地模型服务接口对应。
from __future__ import annotations

import math
import time

import httpx

from gateway.detector.adapters.base import ModelAdapter, ModelAdapterError, probe_candidate, shared_probe_client

# 健康检查响应中需要展示的模型元信息字段（仅保留响应中实际存在的字段）。
HEALTH_FIELDS = ("model_version", "encoder", "feature_dimensions", "device")


def _health_summary(payload: dict) -> dict:
    """从健康检查响应中挑选公共的模型元信息字段。

    参数：
        payload: 健康检查接口返回的 JSON 对象。

    返回：
        仅包含存在字段的摘要字典。
    """
    return {key: payload.get(key) for key in HEALTH_FIELDS if key in payload}


def _parse_inference(body, *, stage: str) -> tuple[float, str, list, dict]:
    """校验并解析 /v1/detect 的推理响应。

    校验要求：
        - body 必须是 JSON 对象；
        - label 必须存在且为 ``benign`` 或 ``sqli``；
        - score 必须为有限数值且位于 0~1（bool 被视为非法，NaN 视为非法）；
    可选字段缺失或类型不符时使用安全默认值：
        hits 非列表 -> []；evidence 非字典 -> {}；model_version 非字符串 -> ""。

    参数：
        body: response.json() 的结果。
        stage: 校验失败时写入 ModelAdapterError 的阶段标识。

    返回：
        四元组 ``(score_value, version, hits, evidence)``。

    异常：
        ModelAdapterError: 响应不符合协议约定（stage 为传入值）。
    """
    if not isinstance(body, dict):
        raise ModelAdapterError("推理服务没有返回 JSON 对象", stage=stage)
    score = body.get("score")
    try:
        # 显式排除 bool（Python 中 bool 是 int 子类）。
        score_value = float(score) if not isinstance(score, bool) else math.nan
    except (TypeError, ValueError, OverflowError):
        score_value = math.nan
    if body.get("label") not in ("benign", "sqli") or not math.isfinite(score_value) \
            or not 0.0 <= score_value <= 1.0:
        raise ModelAdapterError(
            "推理响应格式不兼容；需要 label 为 benign/sqli，score 为 0 到 1 的数字。", stage=stage
        )
    hits = body.get("hits") if isinstance(body.get("hits"), list) else []
    evidence = body.get("evidence") if isinstance(body.get("evidence"), dict) else {}
    version = body.get("model_version") if isinstance(body.get("model_version"), str) else ""
    return score_value, version, hits, evidence


class HttpV1Adapter(ModelAdapter):
    """原生 advloop 协议适配器：GET /health 与 POST /v1/detect。"""

    name = "http-v1"

    def warmup(self) -> None:
        """懒创建复用的同步 httpx 客户端；trust_env=False 避免系统代理干扰本地请求。"""
        if not hasattr(self, "_client"):
            self._client = httpx.Client(timeout=self.timeout_s, trust_env=False)

    def close(self) -> None:
        """关闭并删除复用的 httpx 客户端以释放连接。"""
        client = getattr(self, "_client", None)
        if client is not None:
            client.close()
            del self._client

    def infer(self, req) -> dict:
        """向 POST /v1/detect 发送归一化请求的候选文本并解析推理结果。

        请求体包含：
            request: request_id、method、path 以及每个候选的五个字段；
            options: threshold 与 return_features=True（让服务返回特征/命中信息）。

        参数：
            req: NormalizedRequest 对象。

        返回：
            ``{"score", "model_version", "hits", "evidence"}`` 字典。

        异常：
            ModelAdapterError: 超时/连接失败（connection）、非 200 或非 JSON（inference）、
                响应结构不合法（contract）。
        """
        if not hasattr(self, "_client"):
            self.warmup()
        payload = {
            "request": {
                "request_id": req.request_id,
                "method": req.method,
                "path": req.path,
                "candidates": [
                    {
                        "location": candidate.location,
                        "name": candidate.name,
                        "raw": candidate.raw,
                        "decoded": candidate.decoded,
                        "skeleton": candidate.skeleton,
                    }
                    for candidate in req.candidates
                ],
            },
            "options": {"threshold": self.threshold, "return_features": True},
        }
        try:
            response = self._client.post(f"{self.base_url}/v1/detect", json=payload)
        except httpx.TimeoutException as exc:
            raise ModelAdapterError("调用模型服务超时", stage="connection") from exc
        except httpx.HTTPError as exc:
            raise ModelAdapterError(f"调用模型服务失败：{exc}", stage="connection") from exc
        if response.status_code != 200:
            raise ModelAdapterError(f"POST /v1/detect 返回 HTTP {response.status_code}", stage="inference")
        try:
            body = response.json()
        except ValueError as exc:
            raise ModelAdapterError("模型服务返回的内容不是有效 JSON", stage="inference") from exc
        score, version, hits, evidence = _parse_inference(body, stage="contract")
        return {"score": score, "model_version": version, "hits": hits, "evidence": evidence}

    @classmethod
    def probe(cls, profile: dict, *, timeout_s: float, threshold: float) -> dict:
        """探测 http-v1 模型服务是否健康且可正常推理。

        流程：
            1. 超时取 ``max(timeout_s, 8.0)``，为服务冷启动留出余量；
            2. GET /health，要求 HTTP 200、JSON 对象且 ``ready`` 为真；
            3. POST /v1/detect 发送最小探测候选（request_id="detector-config-check"），
               校验状态码、响应结构并记录推理耗时；
            4. 版本优先取推理响应中的 model_version，缺失时回退到健康检查的 model_version；
               若配置了 expected_model_version 则必须一致；
            5. 所有网络/协议/JSON 异常转换为结构化失败结果返回，不向外抛出。

        参数：
            profile: 模型配置字典。
            timeout_s: 超时（秒），实际至少使用 8 秒。
            threshold: 探测推理的阈值，用于计算摘要中的 label。

        返回：
            成功：包含 ready/stage/url/message/health/inference 的字典；
            失败：包含 ready=False 与具体 stage/message 的字典。
        """
        base = profile["base_url"].rstrip("/")
        expected_version = profile.get("expected_model_version", "")
        timeout = max(float(timeout_s), 8.0)
        health_payload: dict = {}
        try:
            with shared_probe_client() as client:
                health = client.get(base + "/health", timeout=timeout)
                if health.status_code != 200:
                    return {"ready": False, "stage": "health", "url": base,
                            "message": f"GET /health 返回 HTTP {health.status_code}。"}
                health_payload = health.json()
                if not isinstance(health_payload, dict):
                    return {"ready": False, "stage": "health", "url": base,
                            "message": "GET /health 返回的不是 JSON 对象。"}
                if not health_payload.get("ready"):
                    return {"ready": False, "stage": "health", "url": base,
                            "message": "模型服务健康检查未就绪。"}

                request_payload = {
                    "request": {
                        "request_id": "detector-config-check",
                        "method": "GET",
                        "path": "/",
                        "candidates": [probe_candidate()],
                    },
                    "options": {"threshold": threshold, "return_features": True},
                }
                started = time.perf_counter()
                inference = client.post(base + "/v1/detect", json=request_payload, timeout=timeout)
                latency_ms = round((time.perf_counter() - started) * 1000, 1)
                if inference.status_code != 200:
                    return {"ready": False, "stage": "inference", "url": base,
                            "message": f"POST /v1/detect 返回 HTTP {inference.status_code}。",
                            "health": _health_summary(health_payload)}
                body = inference.json()
                score, version, _, _ = _parse_inference(body, stage="contract")
                # 推理响应未提供版本时回退到健康检查响应中的 model_version。
                model_version = version or str(health_payload.get("model_version") or "")
                if expected_version and model_version != expected_version:
                    return {"ready": False, "stage": "version", "url": base,
                            "message": f"模型版本不匹配；配置要求 {expected_version}，服务报告 {model_version or '未知版本'}。"}
        except ModelAdapterError as exc:
            return {"ready": False, "stage": exc.stage, "url": base, "message": str(exc)}
        except httpx.TimeoutException:
            return {"ready": False, "stage": "connection", "url": base,
                    "message": "连接超时。请检查服务地址、端口和服务负载。"}
        except httpx.ConnectError:
            return {"ready": False, "stage": "connection", "url": base,
                    "message": "无法连接模型服务。请检查地址、端口和服务是否启动。"}
        except httpx.HTTPError:
            return {"ready": False, "stage": "connection", "url": base,
                    "message": "调用模型服务失败，请检查服务日志和网络配置。"}
        except ValueError:
            return {"ready": False, "stage": "response", "url": base,
                    "message": "模型服务返回的内容不是有效 JSON。"}
        return {
            "ready": True, "stage": "ready", "url": base,
            "message": "健康检查和推理接口均通过。",
            "health": _health_summary(health_payload),
            "inference": {
                "label": "sqli" if score >= threshold else "benign",
                "score": score,
                "model_version": model_version,
                "latency_ms": latency_ms,
            },
        }
