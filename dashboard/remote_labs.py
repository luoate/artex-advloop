"""远程靶场（Vulfocus 123 管理服务）客户端。

通过配置的环境变量 ``VULFOCUS_URL`` 访问远程靶场管理服务：
- ``GET /api/catalog`` 读取全部环境目录；
- ``GET /api/status`` 读取当前运行实例（含 WAAP 入口地址 ``url``）；
- ``GET /api/start?id=<id>`` / ``GET /api/stop?id=<id>`` 启停单个环境。

返回结构会与本地靶场目录区分开来：实验时使用 ``vulfocus:<环境ID>`` 作为 lab_id，
由控制台在实验开始前自动启动远程环境，并把入口地址写入动态上游文件供 8086 检测网关转发。
"""

from __future__ import annotations

import copy
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlencode

import httpx

# 远程靶场 lab_id 前缀：vulfocus:<环境ID>
PREFIX = "vulfocus:"

# 快照缓存 TTL（秒）与并发锁：避免远程服务慢/不可达时每次请求都重复等待网络超时。
SNAPSHOT_TTL_SECONDS = 15.0
_snapshot_lock = threading.Lock()
_snapshot_cache: dict[tuple, tuple[float, dict]] = {}


class RemoteLabError(RuntimeError):
    """远程靶场服务访问或返回格式错误。"""


def base_url() -> str:
    """返回远程靶场服务根地址（末尾不带斜杠）；未配置时返回空串。"""
    return os.getenv("VULFOCUS_URL", "").strip().rstrip("/")


def is_remote_lab(lab_id: str) -> bool:
    """判断 lab_id 是否为远程靶场标识（vulfocus:<环境ID>）。"""
    return isinstance(lab_id, str) and lab_id.startswith(PREFIX) and len(lab_id) > len(PREFIX)


def remote_item_id(lab_id: str) -> str:
    """从 vulfocus:<环境ID> 中取出环境 ID；非远程标识返回空串。"""
    return lab_id[len(PREFIX):] if is_remote_lab(lab_id) else ""


def lab_id_for(item_id: str) -> str:
    """把远程环境 ID 包装成实验使用的 lab_id。"""
    return PREFIX + item_id


def _service_url(path: str, params: dict | None = None) -> str:
    """拼接远程服务 URL（自动处理查询参数编码）。"""
    url = base_url() + path
    if params:
        url += "?" + urlencode(params)
    return url


def _get_json(url: str, timeout: float) -> dict:
    """向远程服务发起 GET 并解析 JSON 对象，失败时抛出中文 RemoteLabError。"""
    try:
        with httpx.Client(timeout=timeout, trust_env=False) as client:
            response = client.get(url)
    except httpx.HTTPError as exc:
        raise RemoteLabError(f"远程靶场服务不可达（{type(exc).__name__}）") from exc
    try:
        data = response.json()
    except ValueError as exc:
        raise RemoteLabError(f"远程靶场服务返回非 JSON（HTTP {response.status_code}）") from exc
    if not isinstance(data, dict):
        raise RemoteLabError("远程靶场服务返回格式异常")
    # start/stop 在未知 ID 时返回 400 + {"ok": false, "error": ...}，交给调用方读取 error。
    if response.status_code >= 400 and "ok" not in data:
        raise RemoteLabError(str(data.get("error") or f"HTTP {response.status_code}"))
    return data


def fetch_catalog(timeout: float = 8.0) -> list[dict]:
    """读取远程靶场目录中的全部环境条目。"""
    data = _get_json(_service_url("/api/catalog"), timeout)
    items = data.get("items")
    if not isinstance(items, list):
        raise RemoteLabError("远程靶场目录缺少 items 字段")
    return [item for item in items if isinstance(item, dict)]


def _normalize_status(data: dict) -> dict:
    """规范化 /api/status 返回结构，过滤非字典的实例项。"""
    instances = data.get("instances") if isinstance(data.get("instances"), dict) else {}
    max_running = data.get("max_running")
    return {
        "updated_at": str(data.get("updated_at") or ""),
        "max_running": max_running if isinstance(max_running, int) and not isinstance(max_running, bool) else 1,
        "instances": {str(key): value for key, value in instances.items() if isinstance(value, dict)},
    }


def fetch_status(timeout: float = 5.0) -> dict:
    """读取远程靶场当前运行状态。"""
    return _normalize_status(_get_json(_service_url("/api/status"), timeout))


def instance_for(item_id: str, status: dict | None = None) -> dict:
    """从状态字典中取出指定环境的运行实例；未运行返回空字典。"""
    if status is None:
        status = fetch_status()
    instances = status.get("instances") if isinstance(status, dict) else None
    instance = instances.get(item_id) if isinstance(instances, dict) else None
    return instance if isinstance(instance, dict) else {}


def _fetch_snapshot(url: str) -> dict:
    result = {
        "configured": bool(url),
        "url": url,
        "ok": False,
        "error": "",
        "updated_at": "",
        "max_running": 1,
        "instances": {},
        "running": [],
        "items": [],
    }
    if not url:
        result["error"] = "未配置 VULFOCUS_URL"
        return result
    with ThreadPoolExecutor(max_workers=2) as pool:
        catalog_future = pool.submit(fetch_catalog)
        status_future = pool.submit(fetch_status)
        try:
            catalog = catalog_future.result()
        except RemoteLabError as exc:
            result["error"] = str(exc)
            return result
        try:
            status = status_future.result()
        except RemoteLabError as exc:
            result["error"] = str(exc)
            return result

    instances = status["instances"]
    items = []
    for raw in catalog:
        item_id = str(raw.get("id") or "").strip()
        if not item_id:
            continue
        item = dict(raw)
        instance = instances.get(item_id) or {}
        item["id"] = item_id
        item["running"] = bool(instance)
        item["url"] = str(instance.get("url") or "")
        item["waf_port"] = instance.get("waf_port")
        item["backend_port"] = instance.get("backend_port")
        item["started_at"] = str(instance.get("started_at") or "")
        # 非 HTTP 环境没有 WAAP 入口，无法经 HTTP 检测网关转发。
        item["runnable"] = item.get("kind") == "http" and bool(item.get("waap_reachable"))
        items.append(item)
    result.update(
        ok=True,
        updated_at=status["updated_at"],
        max_running=status["max_running"],
        instances=instances,
        running=[item["id"] for item in items if item["running"]],
        items=items,
    )
    return result


def snapshot(*, force: bool = False) -> dict:
    """合并目录与运行状态，返回前端“新建实验”弹窗所需的远程靶场列表。

    结果按 (服务地址, 抓取函数) 缓存 SNAPSHOT_TTL_SECONDS 秒；缓存过期后重新
    抓取，若远程服务暂时不可达且存在旧快照则回退旧快照并标记 stale=True。
    force=True 跳过新鲜缓存强制抓取。
    """
    url = base_url()
    if not url:
        result = _fetch_snapshot(url)
        return result
    key = (url, fetch_catalog, fetch_status)
    now = time.monotonic()
    with _snapshot_lock:
        cached = _snapshot_cache.get(key)
        if not force and cached and now - cached[0] < SNAPSHOT_TTL_SECONDS:
            return copy.deepcopy(cached[1])
        result = _fetch_snapshot(url)
        if result.get("ok"):
            _snapshot_cache[key] = (time.monotonic(), copy.deepcopy(result))
            return result
        if cached:
            stale = copy.deepcopy(cached[1])
            stale["stale"] = True
            stale["error"] = result.get("error") or ""
            return stale
        return result


def start_instance(item_id: str, timeout: float = 1200.0) -> dict:
    """请求远程服务启动指定环境；启动可能耗时数分钟，超时由调用方配置。"""
    if not base_url():
        return {"ok": False, "error": "未配置 VULFOCUS_URL"}
    if not item_id:
        return {"ok": False, "error": "无效的远程环境 ID"}
    try:
        return _get_json(_service_url("/api/start", {"id": item_id}), timeout)
    except RemoteLabError as exc:
        return {"ok": False, "error": str(exc)}


def ensure_running(item_id: str, timeout: float = 1200.0) -> dict:
    """确保远程环境正在运行并返回其 WAAP 入口地址。

    已运行的环境直接复用；否则调用 /api/start，再轮询状态直到出现入口 URL。
    返回 {ok, running, already_running, url, error}。
    """
    if not base_url():
        return {"ok": False, "error": "未配置 VULFOCUS_URL"}
    try:
        instance = instance_for(item_id)
    except RemoteLabError as exc:
        return {"ok": False, "error": str(exc)}
    if instance.get("url"):
        return {"ok": True, "running": True, "already_running": True,
                "url": str(instance["url"]), "instance": instance}
    started = start_instance(item_id, timeout)
    if not started.get("ok"):
        return {"ok": False, "error": str(started.get("error") or "远程靶场启动失败")}
    deadline = time.monotonic() + 30.0
    while True:
        try:
            instance = instance_for(item_id)
        except RemoteLabError as exc:
            return {"ok": False, "error": str(exc)}
        if instance.get("url"):
            return {"ok": True, "running": True, "already_running": False,
                    "url": str(instance["url"]), "instance": instance}
        if time.monotonic() >= deadline:
            return {"ok": False, "error": "远程靶场已启动但未返回访问地址"}
        time.sleep(1.0)


def stop(item_id: str, timeout: float = 60.0) -> dict:
    """停止指定远程环境；拒绝空 ID 与 all，避免误停全部环境。"""
    if not item_id or item_id == "all":
        return {"ok": False, "error": "无效的远程环境 ID"}
    if not base_url():
        return {"ok": False, "error": "未配置 VULFOCUS_URL"}
    try:
        data = _get_json(_service_url("/api/stop", {"id": item_id}), timeout)
    except RemoteLabError as exc:
        return {"ok": False, "error": str(exc)}
    ok = bool(data.get("ok", True))
    return {"ok": ok, "error": "" if ok else str(data.get("error") or "远程靶场停止失败")}
