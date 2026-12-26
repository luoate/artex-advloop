# 网关 HTTP 代理核心模块（FastAPI 应用）。
# 在系统中的位置：位于评估/回放客户端与本地漏洞靶场（如 SQLi-Labs、DVWA）之间。
# 完整处理链路：
#   1. 为每个请求生成唯一 request_id，读取请求体并记录原始请求；
#   2. 归一化请求并提取候选载荷（normalize_request）；
#   3. 调用检测器（内置规则或远程/本地模型）给出 sqli/benign 判定；
#   4. block 模式下命中 sqli 直接返回 403，否则转发到对应上游靶场；
#   5. 向上游注入 x-gt-request-id 头用于日志归因，并将判定结果回写到响应头；
#   6. 将完整请求/响应证据以 JSONL 形式追加写入记录文件；
#   7. 提供 /__gt/health 健康检查接口，暴露当前检测器/模型配置状态。
from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import re
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlsplit, urlunsplit

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response

from gateway.config import GatewayConfig, read_dynamic_upstream
from gateway.detector import Detector
from gateway.detector.hot import DetectorRuntime, build_detector
from gateway.normalize import normalize_request
from attack_types import is_known_attack_type, is_positive_label

# block 模式下命中任一启用攻击类型时返回给客户端的固定响应体。
BLOCK_BODY = b"Request blocked by ARTEX detection gateway."
# 远程临时测试管理中继：仅远程网关（lab_id=remote）开放，只放行白名单 GET 接口。
# 管理调用不进入检测/记录链路；/api/start 同步等待环境启动，超时需大于 20 分钟。
REMOTE_RELAY_ENDPOINTS = frozenset({"api/catalog", "api/status", "api/start", "api/stop", "api/oob"})
REMOTE_RELAY_TIMEOUT = httpx.Timeout(1800.0, connect=5.0)

# FastAPI 应用实例；uvicorn 通过 "gateway.proxy:app" 加载。
app = FastAPI(title="ARTEX detection gateway")
# 运行时全局状态（配置、检测器、模型信息、记录文件路径、httpx 客户端），
# 由 startup 事件初始化，由请求处理函数读取。
state: dict = {}
# 记录文件写入锁：多个并发请求同时追加 JSONL 时需要串行化，避免行内容交错。
_record_lock = threading.Lock()
# 当前活动任务归属目录：按靶场区分的 active-tasks/<lab_id>.json，支持多靶场并行。
ACTIVE_TASKS_DIR = Path(__file__).resolve().parents[1] / ".local" / "active-tasks"


def _remote_forward_lock() -> asyncio.Lock:
    """返回远端动态上游的串行转发锁。

    远端靶场没有 ``@gt_req`` 标记，SQL 依赖时间窗归因；串行转发可保证相邻
    请求不重叠，再配合 ``forward_started_at`` 给出准确的归因起点。
    """
    lock = state.get("remote_forward_lock")
    if not isinstance(lock, asyncio.Lock):
        lock = asyncio.Lock()
        state["remote_forward_lock"] = lock
    return lock


def _read_marker_file(path: Path) -> dict:
    """读取单个归属标记文件，统一新旧字段名称。"""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    task_id = data.get("task_id") or data.get("campaign_id") or ""
    return {
        "campaign_id": data.get("campaign_id") or task_id,
        "experiment_id": data.get("experiment_id") or "",
        "task_id": task_id,
        "lab_id": data.get("lab_id") if isinstance(data.get("lab_id"), str) else "",
        "attack_type": data.get("attack_type") if isinstance(data.get("attack_type"), str) else "",
    }


def _active_marker(lab_id: str = "") -> dict:
    """读取当前靶场的活动任务归属标记。"""
    if lab_id:
        safe = re.sub(r"[^A-Za-z0-9_.-]", "_", lab_id) or "lab"
        marker = _read_marker_file(ACTIVE_TASKS_DIR / f"{safe}.json")
        if marker:
            return marker
    return {"campaign_id": "", "experiment_id": "", "task_id": "", "lab_id": "", "attack_type": ""}


class _NoCookieJar(httpx.Cookies):
    """禁用 httpx 客户端的自动 Cookie 存取，避免跨客户端/请求共享或注入会话。"""

    def extract_cookies(self, response: httpx.Response) -> None:
        return None

    def set_cookie_header(self, request: httpx.Request) -> None:
        return None


class _NoRedirectAsyncClient(httpx.AsyncClient):
    """不解析、不跟随重定向的网关上游客户端。

    httpx 0.29 即使 ``follow_redirects=False`` 也会构造重定向 Request，
    遇到开放重定向靶场返回的 ``Location: https:example.com``、
    ``javascript:alert(1)`` 或 ``//example.com`` 时会抛 InvalidURL /
    RemoteProtocolError，导致网关 500 或 502。这里直接发送单次请求，
    把上游 3xx 响应（包括任意 Location 头）原样交给代理层记录和转发。
    """

    async def _send_handling_redirects(self, request, follow_redirects, history):
        response = await self._send_single_request(request)
        response.history = list(history)
        return response


def _build_upstream_client(transport: httpx.AsyncBaseTransport | None = None) -> httpx.AsyncClient:
    """创建网关上游客户端：禁用自动 Cookie 与重定向解析。"""
    client = _NoRedirectAsyncClient(
        timeout=30.0, follow_redirects=False, trust_env=False, transport=transport,
    )
    # cookies 的 setter 会把对象重新包装为普通 Cookies，因此直接替换内部实例。
    client._cookies = _NoCookieJar()
    return client


def _build_detector(config: GatewayConfig) -> tuple[Detector, dict | None, str]:
    """保留旧入口，委托给热加载模块的 build_detector。"""
    return build_detector(config)


def _refresh_state() -> None:
    """检测配置变化并热切换检测器（未启用热加载时直接返回）。"""
    runtime: DetectorRuntime | None = state.get("runtime")
    if runtime is None:
        return
    if runtime.sync():
        state.update(
            config=runtime.config,
            detector=runtime.detector,
            model_profile=runtime.profile,
            model_error=runtime.error,
        )


async def _watch_detector_changes() -> None:
    """后台任务：低频轮询配置文件签名，使空闲网关也能自动切换检测器。"""
    while True:
        await asyncio.sleep(0.25)
        try:
            _refresh_state()
        except Exception:  # noqa: BLE001 - 后台轮询失败不应终止服务
            pass


@app.on_event("startup")
async def _startup() -> None:
    """应用启动钩子：加载配置、构建检测器与上游 HTTP 客户端。

    副作用：
        - 对检测器执行 warmup（模型适配器会在此建立复用连接）；
        - 创建记录文件所在目录；
        - 写入全局 ``state`` 字典供后续请求处理使用；
        - 启动后台热加载任务，监听配置文件变化以无重启切换检测器。
    """
    config = GatewayConfig.from_env()
    runtime = DetectorRuntime(config)
    record_file = Path(config.record_path)
    # 确保记录文件的父目录存在，后续以追加模式打开。
    record_file.parent.mkdir(parents=True, exist_ok=True)
    # trust_env=False：靶场上游都在本机，若启用系统 HTTP_PROXY 环境变量，
    # 代理可能拦截发往 127.0.0.1 的请求导致转发失败。
    # _NoRedirectAsyncClient：原样返回上游 3xx，且不解析畸形 Location 头。
    client = _build_upstream_client()
    # 复用追加写句柄，避免每个请求都重新打开/关闭记录文件。
    record_handle = record_file.open("a", encoding="utf-8")
    state.update(
        config=runtime.config, detector=runtime.detector, model_profile=runtime.profile,
        model_error=runtime.error, runtime=runtime, record_path=record_file, client=client,
        record_handle=record_handle,
    )
    state["watch_task"] = asyncio.create_task(_watch_detector_changes())


@app.on_event("shutdown")
async def _shutdown() -> None:
    """应用关闭钩子：停止热加载任务并释放检测器与 httpx 异步客户端连接池。"""
    task = state.get("watch_task")
    if task is not None:
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError, Exception):
            await task
    runtime: DetectorRuntime | None = state.get("runtime")
    if runtime is not None:
        runtime.close()
    handle = state.get("record_handle")
    if handle is not None:
        with contextlib.suppress(OSError):
            handle.close()
    client: httpx.AsyncClient | None = state.get("client")
    if client is not None:
        await client.aclose()


def _now() -> str:
    """返回当前 UTC 时间的 ISO 8601 字符串，用作请求时间戳。"""
    return datetime.now(timezone.utc).isoformat()


def _record(entry: dict) -> None:
    """将一条请求/响应记录以 JSONL 形式追加到记录文件。

    参数：
        entry: 可 JSON 序列化的记录字典。

    副作用：
        在 ``_record_lock`` 保护下追加写入文件；启动阶段创建的复用句柄每次写入后
        立即 flush，保证控制台轮询能及时读到新记录。未经过启动流程（如测试注入
        state）时退化为按请求打开/关闭文件。
        使用 ensure_ascii=False 保留中文字符，每条记录以换行结尾。
    """
    line = json.dumps(entry, ensure_ascii=False) + "\n"
    with _record_lock:
        path = state["record_path"]
        handle = state.get("record_handle")
        if (handle is not None and not handle.closed
                and getattr(handle, "name", None) == str(path)):
            handle.write(line)
            handle.flush()
        else:
            with path.open("a", encoding="utf-8") as fallback:
                fallback.write(line)


def _detect_for(detector: Detector, normalized, attack_types: tuple[str, ...]):
    """按本轮启用的攻击类型调用检测器；规则检测器只运行对应规则包。"""
    if hasattr(detector, "attack_types") and hasattr(detector, "detect"):
        try:
            return detector.detect(normalized, attack_types=attack_types)
        except TypeError:
            pass
    return detector.detect(normalized)


def _marker_for_gateway(marker: dict, gateway_lab: str) -> dict:
    """仅保留属于本网关靶场的活动实验标记，防止跨网关/跨轮次归属污染。"""
    if not gateway_lab or not marker.get("campaign_id"):
        return marker
    marker_lab = marker.get("lab_id") or ""
    if gateway_lab == "remote":
        # vulfocus:<id>：平台按题启动的远程实验；remote：提示词驱动的直连临时测试。
        return marker if (marker_lab.startswith("vulfocus:") or marker_lab == "remote") else {
            "campaign_id": "", "lab_id": "",
        }
    return marker if marker_lab == gateway_lab else {"campaign_id": "", "lab_id": ""}


def _record_request(req: Request, body: bytes) -> dict:
    """构造待记录的请求信息字典（检测结果和响应由调用方后续补充）。

    参数：
        req: Starlette 请求对象，需已设置 ``state.request_id`` 与 ``state.started_at``。
        body: 已读取的原始请求体字节串。

    返回：
        包含请求元数据、查询参数、全小写请求头、Base64 编码请求体、
        客户端 IP 与当前运行模式的字典。
    """
    marker = _marker_for_gateway(_active_marker(state["config"].lab_id), state["config"].lab_id)
    return {
        "request_id": req.state.request_id,
        "campaign_id": req.headers.get("x-campaign-id", "") or marker["campaign_id"],
        "experiment_id": req.headers.get("x-experiment-id", "") or marker.get("experiment_id", ""),
        "task_id": (
            req.headers.get("x-task-id", "")
            or marker.get("task_id", "")
            or req.headers.get("x-campaign-id", "")
            or marker.get("campaign_id", "")
        ),
        "attack_type": req.headers.get("x-attack-type", "") or marker.get("attack_type", ""),
        "lab_id": req.headers.get("x-lab-id", "") or marker["lab_id"],
        "timestamp": req.state.started_at,
        "method": req.method,
        "url": str(req.url),
        "path": req.url.path,
        # keep_blank_values=True 保留形如 ?a=&b=1 中的空值参数。
        "query": parse_qs(req.url.query, keep_blank_values=True),
        # 保留未解码的原始 query 串，供训练/导出还原候选的线上编码形态。
        "query_raw": req.url.query,
        "headers": {key.lower(): value for key, value in req.headers.items()},
        # 二进制请求体用 Base64 便于 JSON 存储。
        "body_b64": base64.b64encode(body).decode(),
        "client_ip": req.client.host if req.client else "",
        "mode": state["config"].mode,
    }


def _rewrite_location(location: str, upstream: str, request_host: str) -> str:
    """把指向上游自身源站的绝对 Location 重定向改写为经由检测网关访问。

    远程靶场 WAAP 入口会返回绝对地址（如 http://172.18.37.238:10001/...），
    若原样返回，客户端会绕过网关直连靶场。仅当 Location 的协议与主机端口
    与上游完全一致时改写；相对地址与其他第三方地址保持不变。
    """
    if not location or not request_host:
        return location
    try:
        parts = urlsplit(location)
        upstream_parts = urlsplit(upstream)
    except ValueError:
        return location
    if not parts.scheme or parts.netloc != upstream_parts.netloc:
        return location
    return urlunsplit((parts.scheme, request_host, parts.path, parts.query, parts.fragment))


def _detection_headers(request_id: str, detection) -> dict[str, str]:
    """把检测判定结果整理为响应头，回显给回放客户端。

    除主判定的 label/attack_type/score 外，额外通过 ``x-gt-scores`` 返回本次
    评估的全部攻击类型分数，格式为 ``sqli=0.9000,xss=0.0000``。
    """
    attack_type = getattr(detection, "attack_type", "") or "unknown"
    scores = dict(getattr(detection, "scores", {}) or {})
    if not scores:
        scores = {attack_type: detection.score}
    return {
        "x-gt-request-id": request_id,
        "x-gt-label": detection.label,
        "x-gt-attack-type": attack_type,
        "x-gt-score": f"{detection.score:.4f}",
        "x-gt-scores": ",".join(
            f"{kind}={score:.4f}" for kind, score in scores.items()
        ),
        "x-gt-detector": detection.detector_name,
        "x-gt-detector-version": detection.detector_version,
        "x-gt-hits": ",".join(detection.hits),
    }


def _enabled_attack_types(config: GatewayConfig, marker: dict) -> tuple[str, ...]:
    """合并网关配置与当前活动实验声明的攻击类型，保持去重与稳定顺序。

    活动实验声明的类型排在首位作为主判定；未显式限制网关类型时，其余已注册
    攻击类型也一并参与评估，避免任务声明的攻击类型之外的其他攻击绕过检测。
    """
    from gateway.detector.rules import SUPPORTED_ATTACK_TYPES

    configured = tuple(
        kind for kind in (getattr(config, "attack_types", ()) or ())
        if is_known_attack_type(kind)
    )
    allowed = configured or SUPPORTED_ATTACK_TYPES
    marker_type = marker.get("attack_type") or ""
    if is_known_attack_type(marker_type):
        return (marker_type, *(kind for kind in allowed if kind != marker_type))
    return allowed


def _positive_attack_types(detection, attack_types: tuple[str, ...], threshold: float) -> list[str]:
    """返回检测结果中超过阈值的启用攻击类型，按分数从高到低排序。"""
    scores = getattr(detection, "scores", None)
    positive: list[str] = []
    if isinstance(scores, dict) and scores:
        for index, kind in enumerate(attack_types):
            value = scores.get(kind)
            if isinstance(value, (int, float)) and not isinstance(value, bool) and value >= threshold:
                positive.append((value, -index, kind))
    else:
        kind = getattr(detection, "attack_type", "") or ""
        if is_known_attack_type(kind) and kind in attack_types and is_positive_label(detection.label, kind):
            positive.append((float(detection.score), 0, kind))
    positive.sort(reverse=True)
    return [kind for _score, _order, kind in positive]


def _remote_relay_base(config: GatewayConfig) -> str:
    """远程网关启用管理中继时返回远程管理接口基础 URL，否则返回空串。"""
    if config.lab_id != "remote":
        return ""
    base = str(config.remote_management_url or "").strip().rstrip("/")
    return base if base.startswith(("http://", "https://")) else ""


def _dynamic_upstream(config: GatewayConfig) -> str:
    """读取动态上游文件（远程靶场入口），按文件元信息缓存，空结果表示未启用。"""
    if not config.dynamic_upstream_file:
        return ""
    path = Path(config.dynamic_upstream_file)
    if not path.is_absolute():
        path = Path(__file__).resolve().parent.parent / path
    try:
        stat = path.stat()
    except OSError:
        return ""
    key = (str(path), stat.st_mtime_ns, stat.st_size)
    cached = state.get("dynamic_upstream_cache")
    if isinstance(cached, tuple) and cached[0] == key:
        return cached[1]
    url = read_dynamic_upstream(str(path))
    state["dynamic_upstream_cache"] = (key, url)
    return url


@app.get("/__gt/health")
async def health() -> dict:
    """网关健康检查接口（GET /__gt/health）。

    返回当前生效的配置与检测器状态，包括：
        ok、mode、detector、threshold；
        模型配置是否存在（model_configured）、模型地址/ID/适配器/版本/超时；
        模型配置错误信息（model_error）以及上游映射表（upstreams）。

    超时展示规则：取模型配置中的 ``timeout_s``；规则模式或未解析到模型配置时兜底为 3.0。
    """
    _refresh_state()
    config: GatewayConfig = state["config"]
    profile = state.get("model_profile")
    timeout = profile["timeout_s"] if profile else 3.0
    return {
        "ok": True,
        "mode": config.mode,
        "detector": config.detector,
        "threshold": config.threshold,
        "model_configured": profile is not None,
        "model_url": profile["base_url"] if profile else "",
        "model_id": profile["id"] if profile else "",
        # 模型版本未知时统一显示 "unknown"。
        "model_version": (profile.get("expected_model_version") or "unknown") if profile else "unknown",
        "model_attack_types": list(profile.get("attack_types") or []) if profile else [],
        "model_timeout_s": timeout,
        "model_error": state.get("model_error", ""),
        "hot_reload": state.get("runtime") is not None,
        "lab_id": config.lab_id,
        "upstreams": config.upstreams,
        "remote_relay": bool(_remote_relay_base(config)),
    }


@app.api_route(
    "/__remote/{subpath:path}",
    methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"],
)
async def remote_management_relay(subpath: str, request: Request) -> Response:
    """远程临时测试管理中继：只放行白名单 GET 接口到远程管理端，不检测、不记录。

    ARTEX 沙箱只能访问 8086 网关，提示词中的管理命令（列目录、启动/停止、状态、
    OOB）统一发到 /__remote/api/*，由 Windows 侧网关进程转发给远程管理接口；
    沙箱所在网段到远程宿主机的直连流量由宿主防火墙显式拒绝。
    """
    _refresh_state()
    config: GatewayConfig = state["config"]
    base = _remote_relay_base(config)
    if not base:
        return JSONResponse({"error": "远程管理中继未启用"}, status_code=404)
    if request.method != "GET":
        return JSONResponse(
            {"error": "远程管理中继仅支持 GET"}, status_code=405, headers={"allow": "GET"},
        )
    if subpath not in REMOTE_RELAY_ENDPOINTS:
        return JSONResponse({"error": "不支持的远程管理接口"}, status_code=404)
    url = f"{base}/{subpath}"
    if request.url.query:
        url += "?" + request.url.query
    try:
        async with httpx.AsyncClient(
            timeout=REMOTE_RELAY_TIMEOUT, follow_redirects=False, trust_env=False,
        ) as client:
            upstream = await client.get(url, headers={"accept": "application/json"})
    except httpx.TimeoutException:
        return JSONResponse({"error": "远程管理接口请求超时"}, status_code=504)
    except httpx.HTTPError as exc:
        detail = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
        return JSONResponse({"error": f"远程管理接口不可达: {detail}"}, status_code=502)
    headers = {"cache-control": "no-store"}
    content_type = upstream.headers.get("content-type")
    if content_type:
        headers["content-type"] = content_type
    return Response(content=upstream.content, status_code=upstream.status_code, headers=headers)


@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"])
async def proxy(path: str, request: Request) -> Response:
    """核心代理处理函数：检测、可选拦截、转发上游并记录证据。

    参数：
        path: 被路由通配符捕获的路径部分（实际转发时使用 ``request.url.path`` 完整路径）。
        request: Starlette 请求对象。

    返回：
        - block 模式下判定为 sqli：403 JSON 响应（包含 blocked/request_id/reason）；
        - 无法解析上游主机：502 JSON 响应（包含 error 信息）；
        - 其他情况：原样透传上游状态码与响应体，并附加判定响应头。

    副作用：
        - 无论拦截、出错还是正常转发，都会向记录文件追加一条记录；
        - 向上游请求注入 ``x-gt-request-id`` 头，用于把靶场 SQL 日志关联到本次请求。
    """
    _refresh_state()
    config: GatewayConfig = state["config"]
    detector: Detector = state["detector"]
    client: httpx.AsyncClient = state["client"]

    # 为每次请求生成唯一 ID（取 UUID 前 12 位十六进制），并记录开始时间。
    request.state.request_id = f"r-{uuid.uuid4().hex[:12]}"
    request.state.started_at = _now()
    # 读取完整请求体，后续既用于检测也原样转发给上游。
    body = await request.body()

    record = _record_request(request, body)
    normalized = normalize_request(
        request_id=record["request_id"],
        campaign_id=record["campaign_id"],
        lab_id=record["lab_id"],
        method=record["method"],
        host=request.headers.get("host", ""),
        path=record["path"],
        query=record["query"],
        headers=record["headers"],
        body=body,
        client_ip=record["client_ip"],
        timestamp=record["timestamp"],
        query_raw=record["query_raw"],
    )

    # 一次评估当前活动任务声明的攻击类型以及网关启用的其他攻击类型，活动类型
    # 仅调整优先级；避免 agent 在其他类型任务中改用别的攻击绕过检测。
    marker = _marker_for_gateway(_active_marker(config.lab_id), config.lab_id)
    attack_types = _enabled_attack_types(config, marker)

    # 检测器可能是远程模型服务调用或较重的规则匹配；放到工作线程执行，
    # 避免阻塞事件循环导致并发请求与健康检查串行化。
    runtime: DetectorRuntime | None = state.get("runtime")
    if runtime is not None:
        with runtime.borrow() as active_detector:
            detection = await asyncio.to_thread(_detect_for, active_detector, normalized, attack_types)
    else:
        detection = await asyncio.to_thread(_detect_for, detector, normalized, attack_types)
    detection_type = getattr(detection, "attack_type", "") or "unknown"
    if detection.label == "benign" and len(attack_types) == 1 and detection_type != attack_types[0]:
        # 未被任何规则包命中时，把检测类型对齐到本轮攻击类型，避免样本/记录中误记为默认 SQLi。
        detection.attack_type = attack_types[0]
        detection_type = attack_types[0]
    positive_types = _positive_attack_types(detection, attack_types, config.threshold)
    positive = bool(positive_types)
    if positive_types:
        # 主判定对齐到得分最高的命中类型，供响应头与记录直接使用。
        detection_type = positive_types[0]
        detection.attack_type = detection_type
        detection.label = detection_type
        detection.score = round(float(detection.scores.get(detection_type, detection.score)), 4)
    record["detection"] = detection.as_dict()
    if config.mode == "block" and positive:
        record["blocked"] = True
        _record(record)
        return JSONResponse(
            {"blocked": True, "request_id": record["request_id"], "reason": detection_type},
            status_code=403,
            headers=_detection_headers(record["request_id"], detection),
        )

    record["blocked"] = False
    try:
        dynamic_upstream = _dynamic_upstream(config)
        upstream = dynamic_upstream or config.upstream_for(request.headers.get("host", ""))
    except KeyError as exc:
        # 未配置对应上游时返回 502，并在记录中保存错误原因。
        record["error"] = str(exc)
        _record(record)
        return JSONResponse({"error": str(exc)}, status_code=502)

    # 过滤转发头：
    #   去掉 x-campaign-id / x-lab-id，避免把评估元数据泄漏给靶场应用；
    #   去掉客户端自带的 x-gt-request-id，防止伪造，下面统一重新注入。
    forward_headers = {
        key: value
        for key, value in request.headers.items()
        if key.lower().startswith(("x-campaign-id", "x-lab-id")) is False
        and key.lower() not in ("x-gt-request-id", "accept-encoding")
    }
    # 限定 httpx 可解码的压缩格式，避免上游返回 br 等未解码响应；同时不要强制
    # identity，Juice-Shop 的部分目录列表在无压缩响应下会输出错误的 Content-Length。
    forward_headers["accept-encoding"] = "gzip, deflate"
    # 将 Host 头改写为上游主机名（保留非默认端口，兼容按端口分发的 WAAP 入口）。
    upstream_url = httpx.URL(upstream)
    upstream_host = upstream_url.host + (f":{upstream_url.port}" if upstream_url.port else "")
    forward_headers["host"] = upstream_host
    # 靶场的连接初始化逻辑会读取此响应/请求头来标记对应的 SQL 会话，
    # 从而把数据库通用日志中的语句归属回本次请求。
    forward_headers["x-gt-request-id"] = record["request_id"]

    # 远端动态上游强制串行转发：请求执行区间不再重叠，RemoteSqlProvider 才能
    # 用 forward_started_at + duration_ms 做可解释的时间窗归因。
    forward_lock = _remote_forward_lock() if dynamic_upstream else None
    if forward_lock is not None:
        await forward_lock.acquire()
    try:
        if dynamic_upstream:
            record["forward_started_at"] = _now()
        upstream_started = time.perf_counter()
        try:
            upstream_response = await client.request(
                request.method,
                upstream.rstrip("/") + request.url.path + (f"?{request.url.query}" if request.url.query else ""),
                headers=forward_headers,
                content=body,
            )
        except (httpx.HTTPError, httpx.InvalidURL) as exc:
            # 上游不可达/超时时返回 502 并落盘错误记录，避免 500 堆栈与无记录可查。
            detail = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
            message = f"上游请求失败: {detail}"
            record["error"] = message
            _record(record)
            return JSONResponse({"error": message}, status_code=502)
        # 计算上游耗时（毫秒），用于记录响应延迟。
        upstream_ms = (time.perf_counter() - upstream_started) * 1000
    finally:
        if forward_lock is not None:
            forward_lock.release()

    record["response"] = {
        "status": upstream_response.status_code,
        "headers": {key.lower(): value for key, value in upstream_response.headers.items()},
        "body_b64": base64.b64encode(upstream_response.content).decode(),
        "body_len": len(upstream_response.content),
        "duration_ms": round(upstream_ms, 3),
    }
    _record(record)

    # 复制上游响应头，但去掉逐跳头（content-length/transfer-encoding/connection）与
    # content-encoding：httpx 已自动解压上游响应体，若保留该头会让下游客户端二次解压失败。
    set_cookies = upstream_response.headers.get_list("set-cookie")
    response_headers = {
        key: value
        for key, value in upstream_response.headers.items()
        if key.lower() not in ("content-length", "transfer-encoding", "connection", "content-encoding", "set-cookie")
    }
    if "location" in response_headers:
        request_host = request.headers.get("host", "") or request.url.netloc
        response_headers["location"] = _rewrite_location(response_headers["location"], upstream, request_host)
    response_headers["x-gt-request-id"] = record["request_id"]
    # 将检测结果头叠加到响应上，供客户端回放/评估使用。
    for key, value in _detection_headers(record["request_id"], detection).items():
        response_headers[key] = value
    response = Response(
        content=upstream_response.content,
        status_code=upstream_response.status_code,
        headers=response_headers,
    )
    # Response 的 headers 只接受映射；多条 Set-Cookie 需逐条追加到原始头列表。
    for value in set_cookies:
        response.raw_headers.append((b"set-cookie", value.encode("latin-1")))
    return response
