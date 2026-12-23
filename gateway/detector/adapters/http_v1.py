# 统一 HTTP 检测协议适配器（adapter ID: http-v1）。
# 协议约定（advloop-detect-v1）：
#   GET  /health    -> {"protocol_version": 1, "ready": true, "service_name": "...",
#                       "model_version": "...", "metadata": {...}}
#   POST /v1/detect -> 请求体 {"protocol_version": 1, "request_id", "method", "path",
#                       "attack_types": [...], "candidates": [...],
#                       "options": {"return_features": true}}；
#                       响应体 {"protocol_version": 1, "request_id", "model_version",
#                       "scores": {"sqli": 0~1, ...}, "hits": [...],
#                       "evidence": {...}, "latency_ms": ...}
#   单类型模型可继续返回 {"score": 0~1}（仅当 profile 只声明一个攻击类型时）。
# 阈值判定、版本校验、超时与失败降级由网关统一处理，服务只返回原始分数与版本。
from __future__ import annotations

import math
import time

import httpx

from gateway.detector.adapters.base import ModelAdapter, ModelAdapterError, probe_candidate, shared_probe_client
from gateway.detector.profiles import profile_attack_types

# 当前协议版本号，请求与响应都必须携带该字段。
PROTOCOL_VERSION = 1


def _health_summary(payload: dict) -> dict:
    """从健康检查响应中提取公共元信息（模型版本、服务名与扩展 metadata）。"""
    summary = {}
    if isinstance(payload.get("model_version"), str):
        summary["model_version"] = payload["model_version"]
    if isinstance(payload.get("service_name"), str):
        summary["service_name"] = payload["service_name"]
    metadata = payload.get("metadata")
    if isinstance(metadata, dict):
        summary["metadata"] = metadata
    return summary


def _request_payload(request_id: str, method: str, path: str, candidates: list[dict],
                     *, attack_types: tuple[str, ...] | list[str] | None = None,
                     return_features: bool = True) -> dict:
    """构造统一的 /v1/detect 请求体。"""
    return {
        "protocol_version": PROTOCOL_VERSION,
        "request_id": request_id,
        "method": method,
        "path": path,
        "attack_types": list(attack_types or []),
        "candidates": [
            {
                "location": candidate.get("location", ""),
                "name": candidate.get("name", ""),
                "raw": candidate.get("raw", ""),
                "decoded": candidate.get("decoded", ""),
                "skeleton": candidate.get("skeleton", ""),
            }
            for candidate in candidates
        ],
        "options": {"return_features": return_features},
    }


def _parse_inference(body, *, stage: str, attack_types: tuple[str, ...] | list[str]) -> tuple[dict, str, list, dict]:
    """校验并解析 /v1/detect 的推理响应。

    校验要求：
        - body 必须是 JSON 对象且 protocol_version 为 1；
        - 多类型响应使用 ``scores`` 映射，必须恰好覆盖 profile 声明的 attack_types；
        - 单类型 profile 也接受 ``score`` 并映射到唯一攻击类型；
        - 每个分数必须是 0~1 的有限数值（bool、NaN 非法）；
        - model_version 必须是非空字符串；
        - hits 非列表时取 []，evidence 非字典时取 {}。
    """
    if not isinstance(body, dict):
        raise ModelAdapterError("推理服务没有返回 JSON 对象", stage=stage)
    protocol = body.get("protocol_version")
    if isinstance(protocol, bool) or protocol != PROTOCOL_VERSION:
        raise ModelAdapterError(
            f"协议版本不兼容；需要 protocol_version 为 {PROTOCOL_VERSION}。", stage="protocol"
        )
    declared = tuple(attack_types)
    raw_scores = body.get("scores")
    if raw_scores is not None:
        if not isinstance(raw_scores, dict):
            raise ModelAdapterError("推理响应格式不兼容；scores 必须是对象。", stage=stage)
        if set(raw_scores) != set(declared):
            raise ModelAdapterError(
                "推理响应 scores 的攻击类型与模型配置 attack_types 不一致。", stage=stage
            )
        scores = {}
        for kind, raw in raw_scores.items():
            try:
                value = float(raw) if not isinstance(raw, bool) else math.nan
            except (TypeError, ValueError, OverflowError):
                value = math.nan
            if not math.isfinite(value) or not 0.0 <= value <= 1.0:
                raise ModelAdapterError(
                    "推理响应格式不兼容；需要 score 为 0 到 1 的数字。", stage=stage
                )
            scores[kind] = value
    elif "score" in body and len(declared) == 1:
        raw = body.get("score")
        try:
            value = float(raw) if not isinstance(raw, bool) else math.nan
        except (TypeError, ValueError, OverflowError):
            value = math.nan
        if not math.isfinite(value) or not 0.0 <= value <= 1.0:
            raise ModelAdapterError("推理响应格式不兼容；需要 score 为 0 到 1 的数字。", stage=stage)
        scores = {declared[0]: value}
    else:
        raise ModelAdapterError(
            "推理响应格式不兼容；需要 scores 对象（或单类型模型的 score）。", stage=stage
        )
    version = body.get("model_version")
    if not isinstance(version, str) or not version.strip():
        raise ModelAdapterError("推理响应缺少 model_version。", stage=stage)
    hits = body.get("hits") if isinstance(body.get("hits"), list) else []
    evidence = body.get("evidence") if isinstance(body.get("evidence"), dict) else {}
    return scores, version.strip(), hits, evidence


def _health_problem(payload, status_code: int) -> dict | None:
    """检查 /health 响应；通过时返回 None，否则返回失败结果字典。"""
    if status_code != 200:
        return {"stage": "health", "message": f"GET /health 返回 HTTP {status_code}。"}
    if not isinstance(payload, dict):
        return {"stage": "health", "message": "GET /health 返回的不是 JSON 对象。"}
    protocol = payload.get("protocol_version")
    if isinstance(protocol, bool) or protocol != PROTOCOL_VERSION:
        return {
            "stage": "protocol",
            "message": f"协议版本不兼容；需要 protocol_version 为 {PROTOCOL_VERSION}。",
        }
    if not payload.get("ready"):
        return {"stage": "health", "message": "检测服务健康检查未就绪。"}
    return None


class HttpV1Adapter(ModelAdapter):
    """统一检测协议适配器：GET /health 与 POST /v1/detect。"""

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
        """向 POST /v1/detect 发送标准化请求并解析推理结果。

        返回 ``{"score", "model_version", "hits", "evidence"}`` 字典。
        """
        if not hasattr(self, "_client"):
            self.warmup()
        candidates = [
            {
                "location": candidate.location,
                "name": candidate.name,
                "raw": candidate.raw,
                "decoded": candidate.decoded,
                "skeleton": candidate.skeleton,
            }
            for candidate in req.candidates
        ]
        payload = _request_payload(
            req.request_id, req.method, req.path, candidates,
            attack_types=profile_attack_types(self.profile),
        )
        try:
            response = self._client.post(f"{self.base_url}/v1/detect", json=payload)
        except httpx.TimeoutException as exc:
            raise ModelAdapterError("调用检测服务超时", stage="connection") from exc
        except httpx.HTTPError as exc:
            raise ModelAdapterError(f"调用检测服务失败：{exc}", stage="connection") from exc
        if response.status_code != 200:
            raise ModelAdapterError(f"POST /v1/detect 返回 HTTP {response.status_code}", stage="inference")
        try:
            body = response.json()
        except ValueError as exc:
            raise ModelAdapterError("检测服务返回的内容不是有效 JSON", stage="inference") from exc
        scores, version, hits, evidence = _parse_inference(
            body, stage="contract", attack_types=profile_attack_types(self.profile),
        )
        return {"scores": scores, "model_version": version, "hits": hits, "evidence": evidence}

    @classmethod
    def probe(cls, profile: dict, *, timeout_s: float, threshold: float) -> dict:
        """探测检测服务是否健康、协议兼容且可正常推理。"""
        base = profile["base_url"].rstrip("/")
        expected_version = profile.get("expected_model_version", "")
        attack_types = profile_attack_types(profile)
        timeout = max(float(timeout_s), 8.0)
        health_payload: dict = {}
        try:
            with shared_probe_client() as client:
                health = client.get(base + "/health", timeout=timeout)
                try:
                    health_payload = health.json()
                except ValueError:
                    health_payload = None
                problem = _health_problem(health_payload, health.status_code)
                if problem:
                    return {"ready": False, "url": base, **problem}
                health_payload = health_payload if isinstance(health_payload, dict) else {}

                request_payload = _request_payload(
                    "detector-config-check", "GET", "/", [probe_candidate()],
                    attack_types=attack_types,
                )
                started = time.perf_counter()
                inference = client.post(base + "/v1/detect", json=request_payload, timeout=timeout)
                latency_ms = round((time.perf_counter() - started) * 1000, 1)
                if inference.status_code != 200:
                    return {"ready": False, "stage": "inference", "url": base,
                            "message": f"POST /v1/detect 返回 HTTP {inference.status_code}。",
                            "health": _health_summary(health_payload)}
                try:
                    body = inference.json()
                except ValueError:
                    return {"ready": False, "stage": "inference", "url": base,
                            "message": "检测服务返回的内容不是有效 JSON。",
                            "health": _health_summary(health_payload)}
                scores, version, _, _ = _parse_inference(
                    body, stage="contract", attack_types=attack_types,
                )
                if expected_version and version != expected_version:
                    return {"ready": False, "stage": "version", "url": base,
                            "message": f"模型版本不匹配；配置要求 {expected_version}，服务报告 {version}。"}
        except ModelAdapterError as exc:
            return {"ready": False, "stage": exc.stage, "url": base, "message": str(exc)}
        except httpx.TimeoutException:
            return {"ready": False, "stage": "connection", "url": base,
                    "message": "连接超时。请检查服务地址、端口和服务负载。"}
        except httpx.ConnectError:
            return {"ready": False, "stage": "connection", "url": base,
                    "message": "无法连接检测服务。请检查地址、端口和服务是否启动。"}
        except httpx.HTTPError:
            return {"ready": False, "stage": "connection", "url": base,
                    "message": "调用检测服务失败，请检查服务日志和网络配置。"}
        positive = [kind for kind in attack_types if scores[kind] >= threshold]
        primary = max(positive or list(attack_types), key=lambda kind: scores[kind])
        return {
            "ready": True, "stage": "ready", "url": base,
            "message": "健康检查和推理接口均通过。",
            "health": _health_summary(health_payload),
            "inference": {
                "label": primary if scores[primary] >= threshold else "benign",
                "attack_type": primary,
                "score": scores[primary],
                "scores": scores,
                "model_version": version,
                "latency_ms": latency_ms,
            },
        }
