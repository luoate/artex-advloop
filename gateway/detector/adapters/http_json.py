# 通用 HTTP JSON 模型适配器（adapter ID: http-json）。
# 用于接入自定义请求/响应 JSON 结构的模型服务：通过模型配置中的 options
# 指定健康检查路径、推理路径、请求体形状、请求字段名、分数/版本字段路径
# 以及附加请求头，无需改代码即可接入新的 JSON 模型服务。
# 协议流程（probe）：
#   GET  <base_url><health_path>           检查状态码 200、JSON 对象、ready 字段为真；
#   POST <base_url><detect_path> 发送探测候选，校验响应 JSON 对象、score 路径
#        为 0~1 数字，按需从响应或健康检查中读取版本并比对 expected_model_version。
from __future__ import annotations

import math
import time

import httpx

from gateway.detector.adapters.base import ModelAdapter, ModelAdapterError, probe_candidate, shared_probe_client

# 适配器默认选项：未在 profile.options 中指定时使用这些值。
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
# 配置校验允许的选项键集合。
ALLOWED_OPTIONS = set(DEFAULT_OPTIONS)
# 支持的请求体形状：
#   advloop    -> {"request": {request_id, method, path, candidates}, "options": {threshold, return_features}}
#   candidates -> {request_key: [候选字典,...]}
#   texts      -> {request_key: [候选文本字符串,...]}
REQUEST_SHAPES = ("advloop", "candidates", "texts")


def _lookup(value, path: str):
    """按点分路径从嵌套 JSON 中取值。

    路径示例：``"score"``、``"data.result.score"``、``"items.0.score"``。
    支持字典键访问与列表数字下标（下标越界返回 None）。

    参数：
        value: 已解析的 JSON 根对象。
        path: 点分路径；空字符串直接返回根对象本身。

    返回：
        路径对应的值；路径不存在或类型不匹配时返回 None。
    """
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
    """合并默认选项与 profile.options，并解析 request_key 的默认值。

    若未显式配置 ``request_key``：
        request_shape 为 ``texts`` 时默认 ``"texts"``，其余默认 ``"candidates"``。

    参数：
        profile: 模型配置字典。

    返回：
        完整生效的选项字典（新字典，不修改 DEFAULT_OPTIONS）。
    """
    options = dict(DEFAULT_OPTIONS)
    raw = profile.get("options") or {}
    options.update(raw)
    if not options.get("request_key"):
        options["request_key"] = "texts" if options["request_shape"] == "texts" else "candidates"
    return options


def _candidate_dict(candidate: dict) -> dict:
    """将候选字典规范为固定五字段结构，缺失字段补空串，忽略多余字段。"""
    return {
        "location": candidate.get("location", ""),
        "name": candidate.get("name", ""),
        "raw": candidate.get("raw", ""),
        "decoded": candidate.get("decoded", ""),
        "skeleton": candidate.get("skeleton", ""),
    }


def _request_body(options: dict, candidates: list[dict], threshold: float) -> dict:
    """根据 request_shape 选项构造发往模型服务的请求体。

    三种形状：
        advloop:    原生 advloop 协议格式，包含 request 元信息与 options；
        texts:      仅发送候选的 decoded（回退 raw）文本列表；
        candidates: 发送规范化后的候选字典列表。

    ``texts`` 与 ``candidates`` 均以 ``options["request_key"]`` 作为数组字段名。

    参数：
        options: 已合并的选项字典。
        candidates: 候选字典列表。
        threshold: 判定阈值（仅 advloop 形状写入 options）。

    返回：
        可直接作为 JSON 发送的请求体字典。
    """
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
    """可配置的 HTTP JSON 适配器，面向自定义 schema 的模型服务。

    通过 profile 中的 ``options`` 描述路径与字段映射，因此只需修改配置文件
    即可接入新的 JSON 模型服务。
    """

    name = "http-json"

    @classmethod
    def validate_options(cls, profile: dict) -> None:
        """校验 http-json 适配器专属选项。

        校验内容：
            - options 必须为对象且只允许 DEFAULT_OPTIONS 中的键；
            - detect_path 必须是字符串且以 ``/`` 开头；
            - request_shape 必须属于 REQUEST_SHAPES；
            - request_key/health_path/health_ready_path/score_path/version_path
              若存在必须为字符串；
            - score_path 必须为非空字符串；
            - headers 必须为字符串到字符串的对象。

        参数：
            profile: 模型配置字典。

        异常：
            ValueError: 任意选项不合法。
        """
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
        """懒创建复用的同步 httpx 客户端（trust_env=False 避免受系统代理影响）。"""
        if not hasattr(self, "_client"):
            self._client = httpx.Client(timeout=self.timeout_s, trust_env=False)

    def close(self) -> None:
        """关闭并删除复用的 httpx 客户端。"""
        client = getattr(self, "_client", None)
        if client is not None:
            client.close()
            del self._client

    def infer(self, req) -> dict:
        """按 options 配置向模型服务发送推理请求并解析响应。

        请求：POST ``{base_url}{detect_path}``，JSON 体由 ``_request_body`` 生成，
        若配置了 options.headers 则附加这些请求头。

        响应处理：
            - 非 200 状态码 -> 抛出 inference 阶段 ModelAdapterError；
            - 响应非合法 JSON -> inference 阶段错误；
            - 响应非 JSON 对象 -> contract 阶段错误；
            - 通过 score_path/version_path 提取分数（校验 0~1）与版本。

        http-json 协议不返回规则命中与证据，因此 hits 为空列表、evidence 为空字典。

        参数：
            req: NormalizedRequest 对象。

        返回：
            ``{"score", "model_version", "hits", "evidence"}`` 字典。

        异常：
            ModelAdapterError: 连接/超时、推理或契约错误。
        """
        if not hasattr(self, "_client"):
            self.warmup()
        options = _options(self.profile)
        # 将 Candidate 数据类转为普通字典列表，便于序列化。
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
        """按 score_path 从响应中提取分数并校验其合法性。

        校验：值为数字（排除 bool 和 None），可转为 float，有限且在 0~1 之间。
        无法转换时计为 NaN 并统一按契约错误处理。

        参数：
            payload: 已解析的响应 JSON 对象。
            options: 生效选项字典（使用 score_path）。

        返回：
            0~1 之间的 float 分数。

        异常：
            ModelAdapterError: stage="contract"，分数缺失/类型错误/越界。
        """
        value = _lookup(payload, options["score_path"])
        try:
            # bool 是 int 子类，需显式排除；None 直接视为无效。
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
        """按 version_path 从响应中提取模型版本；非字符串或路径为空时返回空串。"""
        path = options.get("version_path") or ""
        value = _lookup(payload, path) if path else None
        return value if isinstance(value, str) else ""

    @classmethod
    def probe(cls, profile: dict, *, timeout_s: float, threshold: float) -> dict:
        """探测 http-json 模型服务是否健康且可正常推理。

        流程：
            1. 超时取 ``max(timeout_s, 8.0)``，确保冷启动服务有足够响应时间；
            2. 若配置了 health_path：GET 健康接口，校验 HTTP 200、JSON 对象，
               以及 health_ready_path 指向的字段为真值（若配置了该路径）；
            3. POST detect_path 发送 probe_candidate 探测推理，记录耗时；
               校验 HTTP 200、JSON 对象、按 score_path 解析分数；
            4. 版本优先取推理响应中的 version_path，缺失时回退到健康检查响应；
               配置了 expected_model_version 时必须一致；
            5. 各类网络/协议异常转换为结构化失败结果，不向外抛出。

        参数：
            profile: 模型配置字典。
            timeout_s: 超时（秒），实际至少使用 8 秒。
            threshold: 阈值，用于在结果中生成探测推理的 label。

        返回：
            成功：``{"ready": True, "stage": "ready", "url", "message", "health", "inference": {...}}``；
            失败：``{"ready": False, "stage": ..., "url", "message"}``。
        """
        base = profile["base_url"].rstrip("/")
        options = _options(profile)
        expected_version = profile.get("expected_model_version", "")
        timeout = max(float(timeout_s), 8.0)
        health_payload: dict = {}
        try:
            with shared_probe_client() as client:
                if options["health_path"]:
                    health = client.get(base + options["health_path"], timeout=timeout,
                                        headers=options.get("headers") or None)
                    if health.status_code != 200:
                        return {"ready": False, "stage": "health", "url": base,
                                "message": f"GET {options['health_path']} 返回 HTTP {health.status_code}。"}
                    health_payload = health.json()
                    if not isinstance(health_payload, dict):
                        return {"ready": False, "stage": "health", "url": base,
                                "message": f"GET {options['health_path']} 返回的不是 JSON 对象。"}
                    # health_ready_path 为空表示不需要检查就绪字段。
                    if options["health_ready_path"] and not _lookup(health_payload, options["health_ready_path"]):
                        return {"ready": False, "stage": "health", "url": base,
                                "message": "模型服务健康检查未就绪。"}

                body = _request_body(options, [probe_candidate()], threshold)
                started = time.perf_counter()
                inference = client.post(base + options["detect_path"], json=body,
                                        headers=options.get("headers") or None, timeout=timeout)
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
                # 推理响应未携带版本时，尝试从健康检查响应中读取同路径字段。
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
            # 仅挑选健康检查中公共的模型服务元信息字段展示，缺失字段不输出。
            "health": {key: health_payload[key] for key in ("model_version", "encoder", "feature_dimensions", "device")
                       if key in health_payload},
            # 探测推理的摘要结果，包含按阈值生成的标签与耗时。
            "inference": {
                "label": "sqli" if score >= threshold else "benign",
                "score": score,
                "model_version": version,
                "latency_ms": latency_ms,
            },
        }
