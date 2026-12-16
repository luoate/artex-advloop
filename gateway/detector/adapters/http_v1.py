from __future__ import annotations

import math
import time

import httpx

from gateway.detector.adapters.base import ModelAdapter, ModelAdapterError, probe_candidate

HEALTH_FIELDS = ("model_version", "encoder", "feature_dimensions", "device")


def _health_summary(payload: dict) -> dict:
    return {key: payload.get(key) for key in HEALTH_FIELDS if key in payload}


def _parse_inference(body, *, stage: str) -> tuple[float, str, list, dict]:
    if not isinstance(body, dict):
        raise ModelAdapterError("推理服务没有返回 JSON 对象", stage=stage)
    score = body.get("score")
    try:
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
    """The native advloop protocol: GET /health and POST /v1/detect."""

    name = "http-v1"

    def warmup(self) -> None:
        if not hasattr(self, "_client"):
            self._client = httpx.Client(timeout=self.timeout_s, trust_env=False)

    def close(self) -> None:
        client = getattr(self, "_client", None)
        if client is not None:
            client.close()
            del self._client

    def infer(self, req) -> dict:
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
        base = profile["base_url"].rstrip("/")
        expected_version = profile.get("expected_model_version", "")
        timeout = max(float(timeout_s), 8.0)
        health_payload: dict = {}
        try:
            with httpx.Client(timeout=timeout, trust_env=False) as client:
                health = client.get(base + "/health")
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
                inference = client.post(base + "/v1/detect", json=request_payload)
                latency_ms = round((time.perf_counter() - started) * 1000, 1)
                if inference.status_code != 200:
                    return {"ready": False, "stage": "inference", "url": base,
                            "message": f"POST /v1/detect 返回 HTTP {inference.status_code}。",
                            "health": _health_summary(health_payload)}
                body = inference.json()
                score, version, _, _ = _parse_inference(body, stage="contract")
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
