"""远程靶场（Vulfocus 123 管理服务）客户端与攻击类型适配器注册表。

通过配置的环境变量 ``VULFOCUS_URL`` 访问远程靶场管理服务（默认管理端 18091）：
- ``GET /api/catalog`` 读取全部环境目录；
- ``GET /api/status`` 读取当前运行实例（含入口地址与模式）；
- ``GET /api/start`` 启停单个环境，支持 ``mode=direct|waap``。

攻击类型通过 ``RemoteAttackAdapter`` 注册：适配器声明目录匹配规则与默认启动模式。
当前只注册了 SQLi 适配器；后续接入其他类型时注册新的适配器即可。

返回结构会与本地靶场目录区分开来：实验时使用 ``vulfocus:<环境ID>`` 作为 lab_id，
由控制台在实验开始前自动启动远程环境，并把入口地址写入动态上游文件供 8086 检测网关转发。
"""

from __future__ import annotations

import copy
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from urllib.parse import urlencode

import httpx

from attack_types import attack_type_ids

# 远程靶场 lab_id 前缀：vulfocus:<环境ID>
PREFIX = "vulfocus:"

# 快照缓存 TTL（秒）与并发锁：避免远程服务慢/不可达时每次请求都重复等待网络超时。
SNAPSHOT_TTL_SECONDS = 15.0
_snapshot_lock = threading.Lock()
_snapshot_cache: dict[tuple, tuple[float, dict]] = {}


class RemoteLabError(RuntimeError):
    """远程靶场服务访问或返回格式错误。"""


# 远程靶场实验可用的运行方式（控制台实验模式，非平台启动模式）。
SUPPORTED_MODES = ("live",)

# 默认启动模式：直连模式绕过 WAAP，由 ARTEX 自有检测网关转发。
DEFAULT_START_MODE = "direct"


@dataclass(frozen=True)
class RemoteAttackAdapter:
    """远程靶场攻击类型适配器。

    属性:
        attack_type: 攻击类型 ID，与 ``attack_types`` 注册表一致。
        categories: 远程目录 ``category`` 关键字（忽略空白与大小写）。
        start_mode: 默认平台启动模式（``direct`` 或 ``waap``）。
    """

    attack_type: str
    categories: tuple[str, ...]
    start_mode: str = DEFAULT_START_MODE

    def matches(self, item: dict) -> bool:
        """判断远程目录条目是否属于本攻击类型。"""
        if not isinstance(item, dict):
            return False
        category = re.sub(r"\s+", "", str(item.get("category") or "")).lower()
        if not category:
            return False
        return any(
            re.sub(r"\s+", "", keyword).lower() in category
            for keyword in self.categories
        )

    def start_options(self) -> dict:
        """返回本次启动使用的参数，可由环境变量覆盖。"""
        mode = os.getenv("VULFOCUS_REMOTE_MODE", "").strip().lower()
        if mode not in ("direct", "waap"):
            mode = self.start_mode
        return {"mode": mode}

_REMOTE_ADAPTERS: dict[str, RemoteAttackAdapter] = {}


def register_remote_attack_adapter(adapter: RemoteAttackAdapter) -> RemoteAttackAdapter:
    """注册远程靶场攻击类型适配器；类型 ID 必须属于已知攻击类型。"""
    if adapter.attack_type not in set(attack_type_ids()):
        raise ValueError(f"未知攻击类型: {adapter.attack_type}")
    _REMOTE_ADAPTERS[adapter.attack_type] = adapter
    return adapter


def registered_remote_attack_types() -> tuple[str, ...]:
    """返回所有已注册的远程攻击类型（保持注册顺序）。"""
    return tuple(_REMOTE_ADAPTERS)


def get_remote_attack_adapter(attack_type: str | None) -> RemoteAttackAdapter | None:
    """按攻击类型 ID 取出适配器；未注册时返回 None。"""
    return _REMOTE_ADAPTERS.get(str(attack_type or ""))


def supported_attack_types() -> list[str]:
    """返回当前启用的远程攻击类型；可由 VULFOCUS_ATTACK_TYPES 收窄范围。"""
    registered = list(registered_remote_attack_types())
    raw = os.getenv("VULFOCUS_ATTACK_TYPES", "").strip()
    if not raw:
        return registered
    selected = [item.strip() for item in raw.split(",") if item.strip() in registered]
    return selected or registered


def capabilities() -> dict:
    """返回远程靶场能力声明（支持矩阵），供后端校验与前端选项统一读取。"""
    return {"attack_types": supported_attack_types(), "modes": list(SUPPORTED_MODES)}


def item_attack_types(item: dict) -> list[str]:
    """返回目录条目命中的已启用远程攻击类型列表。"""
    supported = set(supported_attack_types())
    return [
        attack_type
        for attack_type, adapter in _REMOTE_ADAPTERS.items()
        if attack_type in supported and adapter.matches(item)
    ]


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


def _request_json(method: str, url: str, timeout: float, payload: dict | None = None) -> dict:
    """向远程服务发起 JSON 请求，失败时抛出中文 RemoteLabError。"""
    try:
        with httpx.Client(timeout=timeout, trust_env=False) as client:
            if payload is None:
                response = client.request(method, url)
            else:
                response = client.request(method, url, json=payload)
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


def _get_json(url: str, timeout: float) -> dict:
    """向远程服务发起 GET 并解析 JSON 对象。"""
    return _request_json("GET", url, timeout)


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


def _default_platform_mode() -> str:
    """返回当前默认平台启动模式，用于快照判断条目是否可运行。"""
    for adapter in _REMOTE_ADAPTERS.values():
        if adapter.attack_type in supported_attack_types():
            return str(adapter.start_options().get("mode") or DEFAULT_START_MODE)
    mode = os.getenv("VULFOCUS_REMOTE_MODE", DEFAULT_START_MODE).strip().lower()
    return mode if mode in ("direct", "waap") else DEFAULT_START_MODE


def _item_runnable(item: dict, attack_types: list[str]) -> bool:
    if item.get("kind") != "http" or not attack_types:
        return False
    if _default_platform_mode() == "waap":
        return bool(item.get("waap_reachable"))
    return True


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
        "platform_mode": _default_platform_mode(),
        **capabilities(),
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
        attack_types = item_attack_types(item)
        item["id"] = item_id
        item["attack_types"] = attack_types
        item["running"] = bool(instance)
        item["url"] = str(instance.get("url") or "")
        item["mode"] = str(instance.get("mode") or "")
        item["waf_port"] = instance.get("waf_port")
        item["direct_port"] = instance.get("direct_port")
        item["backend_port"] = instance.get("backend_port")
        item["started_at"] = str(instance.get("started_at") or "")
        item["runnable"] = _item_runnable(item, attack_types)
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

    结果按 (服务地址, 能力与启动模式, 抓取函数) 缓存 SNAPSHOT_TTL_SECONDS 秒；
    缓存过期后重新抓取，若远程服务暂时不可达且存在旧快照则回退旧快照并标记
    stale=True。force=True 跳过新鲜缓存强制抓取。
    """
    url = base_url()
    if not url:
        result = _fetch_snapshot(url)
        return result
    key = (
        url, fetch_catalog, fetch_status,
        tuple(supported_attack_types()), _default_platform_mode(),
    )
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


def _resolve_start_options(attack_type: str = "", mode: str = "") -> dict:
    """解析启动模式（显式参数优先于适配器/环境变量）。"""
    adapter = get_remote_attack_adapter(attack_type)
    if adapter is not None and attack_type in supported_attack_types():
        options = dict(adapter.start_options())
    else:
        mode_env = os.getenv("VULFOCUS_REMOTE_MODE", "").strip().lower()
        options = {"mode": mode_env if mode_env in ("direct", "waap") else DEFAULT_START_MODE}
    if mode:
        options["mode"] = str(mode).strip().lower()
    if options["mode"] not in ("direct", "waap"):
        options["mode"] = DEFAULT_START_MODE
    return options


def start_instance(
    item_id: str,
    timeout: float = 1200.0,
    *,
    attack_type: str = "",
    mode: str = "",
) -> dict:
    """请求远程服务启动指定环境；启动可能耗时数分钟，超时由调用方配置。"""
    if not base_url():
        return {"ok": False, "error": "未配置 VULFOCUS_URL"}
    if not item_id:
        return {"ok": False, "error": "无效的远程环境 ID"}
    options = _resolve_start_options(attack_type, mode)
    params: dict[str, str] = {"id": item_id, "mode": options["mode"]}
    try:
        return _get_json(_service_url("/api/start", params), timeout)
    except RemoteLabError as exc:
        return {"ok": False, "error": str(exc)}


def _instance_matches(instance: dict, options: dict) -> bool:
    """判断正在运行的实例是否满足本次实验需要的启动模式。"""
    if not instance.get("url"):
        return False
    current_mode = str(instance.get("mode") or "")
    return not current_mode or current_mode == options["mode"]


def ensure_running(
    item_id: str,
    timeout: float = 1200.0,
    *,
    attack_type: str = "",
    mode: str = "",
) -> dict:
    """确保远程环境按所需模式运行并返回入口地址。

    已满足模式的实例直接复用；否则调用 /api/start 重启，
    再轮询状态直到出现入口 URL。返回
    {ok, running, already_running, url, mode, instance, error}。
    """
    if not base_url():
        return {"ok": False, "error": "未配置 VULFOCUS_URL"}
    options = _resolve_start_options(attack_type, mode)
    try:
        instance = instance_for(item_id)
    except RemoteLabError as exc:
        return {"ok": False, "error": str(exc)}
    if _instance_matches(instance, options):
        return {
            "ok": True,
            "running": True,
            "already_running": True,
            "url": str(instance["url"]),
            "mode": str(instance.get("mode") or options["mode"]),
            "instance": instance,
        }
    started = start_instance(
        item_id, timeout, attack_type=attack_type, mode=options["mode"],
    )
    if not started.get("ok"):
        return {"ok": False, "error": str(started.get("error") or "远程靶场启动失败")}
    started_url = str(started.get("url") or "")
    started_mode = str(started.get("mode") or options["mode"])
    deadline = time.monotonic() + 30.0
    while True:
        try:
            instance = instance_for(item_id)
        except RemoteLabError as exc:
            return {"ok": False, "error": str(exc)}
        url = str(instance.get("url") or started_url)
        if url:
            return {
                "ok": True,
                "running": True,
                "already_running": False,
                "url": url,
                "mode": str(instance.get("mode") or started_mode),
                "instance": instance,
            }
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


register_remote_attack_adapter(RemoteAttackAdapter(
    attack_type="sqli",
    categories=("sql注入", "sqli"),
    start_mode=DEFAULT_START_MODE,
))
