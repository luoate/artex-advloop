from __future__ import annotations

import math
import time

import httpx

from gateway.detector.adapters.base import ModelAdapter, ModelAdapterError, probe_candidate

DEFAULT_OPTIONS = {
    "health_path": "/health",
    "health_ready_path": "ready",
    "detect_path": "/v1/detect",
    "request_shape": "candidates",
    "request_key": "",
    "score_path": "score",
    "version_path": "model_version",
    "headers": {},
}
ALLOWED_OPTIONS = set(DEFAULT_OPTIONS)
REQUEST_SHAPES = ("advloop", "candidates", "texts")


def _lookup(value, path: str):
    if not path:
        return value
    for part in path.split("."):
        if isinstance(value, dict):
            value = value.get(part)
        elif isinstance(value, list) and part.isdigit() and int(part) < len(value):
            value = value[int(part)]
        else:
            return None
    return value


def _options(profile: dict) -> dict:
    options = dict(DEFAULT_OPTIONS)
    raw = profile.get("options") or {}
    options.update(raw)
    if not options.get("request_key"):
        options["request_key"] = "texts" if options["request_shape"] == "texts" else "candidates"
    return options


def _candidate_dict(candidate: dict) -> dict:
    return {
        "location": candidate.get("location", ""),
        "name": candidate.get("name", ""),
        "raw": candidate.get("raw", ""),
        "decoded": candidate.get("decoded", ""),
        "skeleton": candidate.get("skeleton", ""),
    }


def _request_body(options: dict, candidates: list[dict], threshold: float) -> dict:
    shape = options["request_shape"]
    if shape == "advloop":
        return {
            "request": {
                "request_id": "detector-probe",
                "method": "GET",
                "path": "/",
                "candidates": [_candidate_dict(candidate) for candidate in candidates],
            },
            "options": {"threshold": threshold, "return_features": True},
        }
    if shape == "texts":
        values = [candidate.get("decoded") or candidate.get("raw", "") for candidate in candidates]
    else:
        values = [_candidate_dict(candidate) for candidate in candidates]
    return {options["request_key"]: values}


class HttpJsonAdapter(ModelAdapter):
    """Configurable JSON-over-HTTP adapter for services with a custom schema.

    ``options`` in the profile describe paths and field mapping, so a new
    JSON model service can be onboarded from the config file alone.
    """

    name = "http-json"

    @classmethod
    def validate_options(cls, profile: dict) -> None:
        raw = profile.get("options")
        if raw is None:
            raw = {}
        if not isinstance(raw, dict):
            raise ValueError("options 必须是 JSON 对象")
        unknown = sorted(set(raw) - ALLOWED_OPTIONS)
        if unknown:
            raise ValueError(f"options 包含不受支持的字段：{', '.join(unknown)}")
        if not isinstance(raw.get("detect_path", DEFAULT_OPTIONS["detect_path"]), str) \
                or not raw.get("detect_path", DEFAULT_OPTIONS["detect_path"]).startswith("/"):
            raise ValueError("options.detect_path 必须是以 / 开头的路径")
        if raw.get("request_shape", "candidates") not in REQUEST_SHAPES:
            raise ValueError(f"options.request_shape 必须是 {', '.join(REQUEST_SHAPES)} 之一")
        for key in ("request_key", "health_path", "health_ready_path", "score_path", "version_path"):
            if key in raw and not isinstance(raw[key], str):
                raise ValueError(f"options.{key} 必须是字符串")
        if not isinstance(raw.get("score_path", DEFAULT_OPTIONS["score_path"]), str) \
                or not raw.get("score_path", DEFAULT_OPTIONS["score_path"]).strip():
            raise ValueError("options.score_path 不能为空")
        headers = raw.get("headers", {})
        if not isinstance(headers, dict) or any(
            not isinstance(name, str) or not isinstance(value, str) for name, value in headers.items()
        ):
            raise ValueError("options.headers 必须是字符串到字符串的对象")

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
        options = _options(self.profile)
        candidates = [
            {"location": c.location, "name": c.name, "raw": c.raw, "decoded": c.decoded, "skeleton": c.skeleton}
            for c in req.candidates
        ]
        body = _request_body(options, candidates, self.threshold)
        try:
            response = self._client.post(
                f"{self.base_url}{options['detect_path']}",
                json=body,
                headers=options.get("headers") or None,
            )
        except httpx.TimeoutException as exc:
            raise ModelAdapterError("调用模型服务超时", stage="connection") from exc
        except httpx.HTTPError as exc:
            raise ModelAdapterError(f"调用模型服务失败：{exc}", stage="connection") from exc
        if response.status_code != 200:
            raise ModelAdapterError(f"POST {options['detect_path']} 返回 HTTP {response.status_code}", stage="inference")
        try:
            payload = response.json()
        except ValueError as exc:
            raise ModelAdapterError("模型服务返回的内容不是有效 JSON", stage="inference") from exc
        if not isinstance(payload, dict):
            raise ModelAdapterError("推理服务没有返回 JSON 对象", stage="contract")
        return {
            "score": self._score(payload, options),
            "model_version": self._version(payload, options),
            "hits": [],
            "evidence": {},
        }

    @staticmethod
    def _score(payload, options: dict) -> float:
        value = _lookup(payload, options["score_path"])
        try:
            score = float(value) if not isinstance(value, bool) and value is not None else math.nan
        except (TypeError, ValueError, OverflowError):
            score = math.nan
        if not math.isfinite(score) or not 0.0 <= score <= 1.0:
            raise ModelAdapterError(
                f"推理响应格式不兼容；{options['score_path']} 需要是 0 到 1 的数字。", stage="contract"
            )
        return score

    @staticmethod
    def _version(payload, options: dict) -> str:
        path = options.get("version_path") or ""
        value = _lookup(payload, path) if path else None
        return value if isinstance(value, str) else ""

    @classmethod
    def probe(cls, profile: dict, *, timeout_s: float, threshold: float) -> dict:
        base = profile["base_url"].rstrip("/")
        options = _options(profile)
        expected_version = profile.get("expected_model_version", "")
        timeout = max(float(timeout_s), 8.0)
        health_payload: dict = {}
        try:
            with httpx.Client(timeout=timeout, trust_env=False) as client:
                if options["health_path"]:
                    health = client.get(base + options["health_path"], headers=options.get("headers") or None)
                    if health.status_code != 200:
                        return {"ready": False, "stage": "health", "url": base,
                                "message": f"GET {options['health_path']} 返回 HTTP {health.status_code}。"}
                    health_payload = health.json()
                    if not isinstance(health_payload, dict):
                        return {"ready": False, "stage": "health", "url": base,
                                "message": f"GET {options['health_path']} 返回的不是 JSON 对象。"}
                    if options["health_ready_path"] and not _lookup(health_payload, options["health_ready_path"]):
                        return {"ready": False, "stage": "health", "url": base,
                                "message": "模型服务健康检查未就绪。"}

                body = _request_body(options, [probe_candidate()], threshold)
                started = time.perf_counter()
                inference = client.post(base + options["detect_path"], json=body,
                                        headers=options.get("headers") or None)
                latency_ms = round((time.perf_counter() - started) * 1000, 1)
                if inference.status_code != 200:
                    return {"ready": False, "stage": "inference", "url": base,
                            "message": f"POST {options['detect_path']} 返回 HTTP {inference.status_code}。"}
                payload = inference.json()
                if not isinstance(payload, dict):
                    return {"ready": False, "stage": "inference", "url": base,
                            "message": "推理接口没有返回 JSON 对象。"}
                score = cls._score(payload, options)
                version = cls._version(payload, options)
                if not version and options["version_path"]:
                    health_version = _lookup(health_payload, options["version_path"])
                    version = health_version if isinstance(health_version, str) else ""
                if expected_version and version != expected_version:
                    return {"ready": False, "stage": "version", "url": base,
                            "message": f"模型版本不匹配；配置要求 {expected_version}，服务报告 {version or '未知版本'}。"}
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
            "health": {key: health_payload[key] for key in ("model_version", "encoder", "feature_dimensions", "device")
                       if key in health_payload},
            "inference": {
                "label": "sqli" if score >= threshold else "benign",
                "score": score,
                "model_version": version,
                "latency_ms": latency_ms,
            },
        }
