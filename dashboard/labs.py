"""靶场（lab）目录注册、启停与健康检查。

本模块管理所有可被对抗实验使用的靶场（如 sqli-labs、dvwa、dvna、juice-shop、
bwapp、vulnado）：从 ``labs/catalog.json`` 读取目录条目（含启动/停止/重置脚本
命令与元信息），并通过 WSL 在 Docker 所在发行版里执行启停脚本、通过 HTTP
健康检查探测服务状态。

核心概念：
- CATALOG：目录中全部靶场（含候选 candidate）；
- 实验开始时按需启动所选靶场（``start_for_experiment``），实验结束后关闭
  （``stop_for_experiment``）。

与项目其他模块的关系：
- dashboard/server.py /api/state、/api/labs/* 与启动实验接口调用本模块；
- 依赖 WSL 发行版（默认 DockerEngine）中的 Docker Compose 靶场服务。
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

import httpx
from gateway.detector.adapters.base import shared_probe_client

from project_config import wsl_distro
from urllib.parse import urlsplit

# 项目 labs 目录的绝对路径。
LABS_ROOT = Path(__file__).resolve().parent.parent / "labs"
# 所有靶场（已集成 + 候选）的唯一数据来源。运行时可不可用由健康检查决定；
# 实验（campaign）会按需启动所选靶场。
CATALOG_PATH = Path(os.getenv("LABS_CATALOG", str(LABS_ROOT / "catalog.json")))
# 按需运行安装脚本时是否需要 sudo 前缀：Windows/WSL 默认用免密 sudo；
# Linux 原生环境默认不使用 sudo（若用户需要可用 LAB_SUDO 环境变量覆盖）。
LAB_SUDO = os.getenv("LAB_SUDO", "sudo -n" if os.name == "nt" else "")
# 本机未监听端口在 Windows 上连接拒绝会等待约 2 秒，限制本地连接超时以快速返回。
LOCAL_CONNECT_TIMEOUT = 0.1
# 目录健康探测结果的 TTL（秒）；过期后在返回旧结果的同时后台异步刷新。
# 启停、重置、重载目录会主动失效缓存；手动刷新可传 force 强制同步探测。
HEALTH_CACHE_TTL = 2.0
_health_cache: dict[tuple[str, str], tuple[float, dict]] = {}
_health_refreshing: set[tuple[str, str]] = set()
_health_cache_generation = 0
_health_cache_lock = threading.Lock()


def _invalidate_health_cache(lab_id: str | None = None) -> None:
    """清空全部或指定靶场的目录健康缓存，并丢弃在途的后台刷新结果。"""
    global _health_cache_generation
    with _health_cache_lock:
        _health_cache_generation += 1
        _health_refreshing.clear()
        if lab_id is None:
            _health_cache.clear()
        else:
            for key in [key for key in _health_cache if key[0] == lab_id]:
                _health_cache.pop(key, None)


@dataclass(frozen=True)
class LabSpec:
    """单个靶场的静态规格（不可变数据类）。

    字段来源为 catalog.json 的对应条目，经 ``_spec_from_entry`` 规范化后生成；
    命令类字段会先替换 ``{wsl_root}`` 占位符。frozen 保证模块级缓存中的规格
    不会被运行期误改。
    """
    lab_id: str
    name: str
    kind: str                     # 类型："native"（WSL 原生） | "docker"（Docker Compose）
    health_url: str
    start_cmd: str                # 在 WSL bash 中执行的启动命令
    stop_cmd: str
    notes: str = ""
    entry_url: str = ""
    reset_cmd: str = ""
    status: str = "integrated"    # 集成状态："integrated"（已集成） | "candidate"（候选）
    language: str = ""
    framework: str = ""
    database: str = ""
    scenarios: tuple[str, ...] = ()
    gateway_port: int | None = None
    upstream: str = ""
    setup: str = ""
    docs: str = ""
    priority: int | None = None
    attack_types: tuple[str, ...] = ()


def _wsl_script(script: str) -> list[str]:
    """构造执行靶场管理脚本的命令行参数（跨平台）。

    Windows 上通过 WSL 在指定发行版中以 bash 登录 shell 执行，发行版名称每次调用时
    从 ``project_config.wsl_distro()`` 读取（环境变量 ``ADVLOOP_WSL_DISTRO``，默认
    DockerEngine）；Linux/macOS 上直接调用本机 bash。
    """
    if os.name == "nt":
        return ["wsl", "-d", wsl_distro(), "-e", "bash", "-lc", script]
    return ["bash", "-lc", script]


def _wsl_root() -> str:
    """返回从 WSL 内部看到的项目仓库根路径（如 C:\\Users\\... → /mnt/c/Users/...）。

    用于替换 catalog 脚本命令中的 ``{wsl_root}`` 占位符。非 Windows 盘符路径
    （没有 drive）时仅把反斜杠替换为正斜杠；Windows 路径则取盘符小写映射到
    ``/mnt/<drive>/`` 并去掉开头的斜杠。
    （原英文 docstring：Repo root as seen from inside WSL (C:\\Users\\... -> /mnt/c/Users/...).）
    """
    root = LABS_ROOT.parent
    drive = root.drive.rstrip(":").lower()
    if not drive:
        return str(root).replace("\\", "/")
    rest = str(root)[len(root.drive):].replace("\\", "/").lstrip("/")
    return f"/mnt/{drive}/{rest}"


def _substitute(value: str) -> str:
    """把命令字符串中的 ``{wsl_root}`` 占位符替换为 WSL 内的仓库路径。"""
    return value.replace("{wsl_root}", _wsl_root())


def _read_catalog() -> dict[str, dict]:
    """读取靶场目录 JSON，返回 ``{lab_id: entry}`` 原始字典。

    文件不存在、JSON 非法或 ``labs`` 字段不是对象时返回空字典，保证上层以
    “无可用靶场”降级而不是崩溃。
    """
    try:
        data = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    labs = data.get("labs") if isinstance(data, dict) else None
    return labs if isinstance(labs, dict) else {}


def _spec_from_entry(lab_id: str, raw: dict) -> LabSpec:
    """把 catalog.json 中的原始条目字典规范化为 ``LabSpec``。

    对每个字段做类型兜底与默认值处理；
    - 命令字段（start/stop/reset）应用 ``{wsl_root}`` 替换；
    - ``entry_url`` 依次回退 entry_url → health_url → upstream；
    - ``status`` 未填写时：有 start_cmd 视为 integrated，否则 candidate；
    - ``scenarios`` 只保留字符串元素并转成 tuple；
    - ``gateway_port`` 与 ``priority`` 必须为严格 int，否则 None；
    - ``attack_types`` 只保留字符串元素并转成 tuple。
    """
    scenarios = raw.get("scenarios") or []
    attack_types = raw.get("attack_types") or []
    port = raw.get("gateway_port")
    return LabSpec(
        lab_id=lab_id,
        name=str(raw.get("name") or lab_id),
        kind=str(raw.get("kind") or "native"),
        health_url=str(raw.get("health_url") or ""),
        start_cmd=_substitute(str(raw.get("start_cmd") or "")),
        stop_cmd=_substitute(str(raw.get("stop_cmd") or "")),
        notes=str(raw.get("notes") or ""),
        entry_url=str(raw.get("entry_url") or raw.get("health_url") or raw.get("upstream") or ""),
        reset_cmd=_substitute(str(raw.get("reset_cmd") or "")),
        status=str(raw.get("status") or ("integrated" if raw.get("start_cmd") else "candidate")),
        language=str(raw.get("language") or ""),
        framework=str(raw.get("framework") or ""),
        database=str(raw.get("database") or ""),
        scenarios=tuple(str(item) for item in scenarios if isinstance(item, str)),
        gateway_port=port if type(port) is int else None,
        upstream=str(raw.get("upstream") or ""),
        setup=str(raw.get("setup") or ""),
        docs=str(raw.get("docs") or ""),
        priority=raw.get("priority") if type(raw.get("priority")) is int else None,
        attack_types=tuple(str(item) for item in attack_types if isinstance(item, str)),
    )


def _labs_root(root: str | Path | None = None) -> Path:
    """返回 labs 目录；测试或调用方可通过 root 指定仓库根目录。"""
    return Path(root) / "labs" if root is not None else LABS_ROOT


def load_manifest(lab_id: str, root: str | Path | None = None) -> dict:
    """读取单个靶场的 ``labs/<lab_id>/profile.json`` 清单；缺失或非法返回空字典。"""
    if not isinstance(lab_id, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", lab_id):
        return {}
    path = _labs_root(root) / lab_id / "profile.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    if data.get("lab_id") not in (None, lab_id):
        return {}
    attack_types = data.get("attack_types")
    if not isinstance(attack_types, dict):
        return {}
    return data


def load_manifests(root: str | Path | None = None) -> dict[str, dict]:
    """加载所有靶场的 profile.json 清单，返回 ``{lab_id: manifest}``。"""
    base = _labs_root(root)
    manifests: dict[str, dict] = {}
    try:
        children = sorted(base.iterdir())
    except OSError:
        return manifests
    for child in children:
        if not child.is_dir():
            continue
        manifest = load_manifest(child.name, root=root)
        if manifest:
            manifests[child.name] = manifest
    return manifests


def lab_attack_types(lab_id: str, root: str | Path | None = None) -> dict[str, dict]:
    """返回靶场清单中声明的攻击类型配置映射；无清单时返回空字典。"""
    manifest = load_manifest(lab_id, root=root)
    attack_types = manifest.get("attack_types")
    return attack_types if isinstance(attack_types, dict) else {}


def lab_security_levels(lab_id: str, root: str | Path | None = None) -> list[str]:
    """返回靶场清单中所有攻击类型声明的安全等级（去重并保持声明顺序）。"""
    levels: list[str] = []
    for section in lab_attack_types(lab_id, root=root).values():
        if not isinstance(section, dict):
            continue
        declared = section.get("security_levels")
        if not isinstance(declared, dict):
            continue
        for level in declared:
            if isinstance(level, str) and level not in levels:
                levels.append(level)
    return levels


def lab_level_notes(lab_id: str, root: str | Path | None = None) -> dict[str, str]:
    """返回靶场清单中的安全等级展示提示；未声明时返回空字典。"""
    manifest = load_manifest(lab_id, root=root)
    notes = manifest.get("level_notes")
    return {str(k): str(v) for k, v in notes.items()} if isinstance(notes, dict) else {}


def reload() -> None:
    """（重新）加载靶场目录到模块全局变量 CATALOG。

    逐条构造 LabSpec，跳过非 dict 的脏条目。模块导入时调用一次。
    """
    global CATALOG
    catalog: dict[str, LabSpec] = {}
    for lab_id, raw in _read_catalog().items():
        if not isinstance(raw, dict):
            continue
        catalog[str(lab_id)] = _spec_from_entry(str(lab_id), raw)
    CATALOG = catalog
    _invalidate_health_cache()


# 模块级缓存：CATALOG 为全部条目。
CATALOG: dict[str, LabSpec] = {}
reload()


def _probe_catalog_health(specs: dict[str, LabSpec]) -> dict[str, dict]:
    """并发探测一批靶场的健康状态。"""
    if not specs:
        return {}
    health_by_id: dict[str, dict] = {}
    with ThreadPoolExecutor(max_workers=max(1, len(specs))) as executor:
        futures = {
            lab_id: executor.submit(health, spec, 1.0)
            for lab_id, spec in specs.items()
        }
        for lab_id, future in futures.items():
            try:
                health_by_id[lab_id] = future.result()
            except Exception:
                health_by_id[lab_id] = {"ok": False, "status": 0}
    return health_by_id


def _schedule_health_refresh(specs: dict[str, LabSpec], generation: int) -> None:
    """后台异步刷新过期靶场健康缓存；目录失效后丢弃旧结果。"""
    keys = [(lab_id, spec.health_url) for lab_id, spec in specs.items()]

    def refresh() -> None:
        try:
            results = _probe_catalog_health(specs)
            with _health_cache_lock:
                if generation == _health_cache_generation:
                    finished = time.monotonic()
                    for lab_id, spec in specs.items():
                        _health_cache[(lab_id, spec.health_url)] = (finished, dict(results[lab_id]))
        finally:
            with _health_cache_lock:
                if generation == _health_cache_generation:
                    for key in keys:
                        _health_refreshing.discard(key)

    try:
        threading.Thread(target=refresh, name="lab-health-refresh", daemon=True).start()
    except RuntimeError:
        with _health_cache_lock:
            if generation == _health_cache_generation:
                for key in keys:
                    _health_refreshing.discard(key)


def _catalog_health(specs: dict[str, LabSpec], *, force: bool = False) -> dict[str, dict]:
    """获取目录靶场健康状态：缓存命中立即返回，过期则后台刷新，缺失则同步探测。"""
    global _health_cache_generation
    if force:
        with _health_cache_lock:
            # 强制探测开启新代际，丢弃在途的旧后台刷新结果，避免覆盖最新探测。
            _health_cache_generation += 1
            _health_refreshing.clear()
            generation = _health_cache_generation
        results = _probe_catalog_health(specs)
        with _health_cache_lock:
            if generation == _health_cache_generation:
                finished = time.monotonic()
                for lab_id, spec in specs.items():
                    _health_cache[(lab_id, spec.health_url)] = (finished, dict(results[lab_id]))
        return results

    now = time.monotonic()
    health_by_id: dict[str, dict] = {}
    missing: dict[str, LabSpec] = {}
    stale: dict[str, LabSpec] = {}
    with _health_cache_lock:
        generation = _health_cache_generation
        for lab_id, spec in specs.items():
            key = (lab_id, spec.health_url)
            cached = _health_cache.get(key)
            if cached is None:
                missing[lab_id] = spec
                continue
            # 有缓存就立即返回，避免轮询等待慢探测；过期后后台异步更新。
            health_by_id[lab_id] = dict(cached[1])
            if now - cached[0] >= HEALTH_CACHE_TTL and key not in _health_refreshing:
                _health_refreshing.add(key)
                stale[lab_id] = spec
    if missing:
        results = _probe_catalog_health(missing)
        health_by_id.update(results)
        with _health_cache_lock:
            if generation == _health_cache_generation:
                finished = time.monotonic()
                for lab_id, spec in missing.items():
                    _health_cache[(lab_id, spec.health_url)] = (finished, dict(results[lab_id]))
    if stale:
        _schedule_health_refresh(stale, generation)
    return health_by_id


def list_catalog(*, force: bool = False) -> list[dict]:
    """返回目录中全部靶场条目，附带当前健康状态与可执行操作标记。

    对状态为 integrated 且配置了 health_url 的靶场并发做健康探测。缓存未命中时
    同步探测；已有缓存直接返回，超过 HEALTH_CACHE_TTL 后由后台线程异步刷新。
    ``force=True`` 时跳过缓存同步探测。探测异常统一视为 ``{"ok": False, "status": 0}``。
    返回每个条目包含 state_of 字段，以及 catalog_status、can_run（有启停命令）、
    can_reset、语言/框架/数据库/场景等元数据。
    """
    probe_specs = {
        lab_id: spec for lab_id, spec in CATALOG.items()
        if spec.status == "integrated" and spec.health_url
    }
    health_by_id = _catalog_health(probe_specs, force=force)

    output = []
    for lab_id, spec in CATALOG.items():
        # 先取不含探测的基本状态，再用并发探测结果覆盖 running/status。
        state = state_of(spec, probe=False)
        if lab_id in health_by_id:
            state.update({"running": health_by_id[lab_id]["ok"], "status": health_by_id[lab_id]["status"]})
        manifest = load_manifest(lab_id)
        manifest_types = list((manifest.get("attack_types") or {}).keys())
        levels = lab_security_levels(lab_id)
        default_level = manifest.get("default_security_level")
        state.update({
            "catalog_status": spec.status,
            "can_run": bool(spec.start_cmd and spec.stop_cmd),
            "can_reset": bool(spec.reset_cmd),
            "language": spec.language,
            "framework": spec.framework,
            "database": spec.database,
            "scenarios": list(spec.scenarios),
            "attack_types": manifest_types or list(spec.attack_types),
            "security_levels": levels,
            "default_security_level": (
                default_level if isinstance(default_level, str) and default_level in levels
                else (levels[0] if levels else "")
            ),
            "level_notes": lab_level_notes(lab_id),
            "gateway_port": spec.gateway_port,
            "upstream": spec.upstream,
            "setup": spec.setup,
            "docs": spec.docs,
            "priority": spec.priority,
        })
        output.append(state)
    return output


def _run(script: str, timeout: int = 180) -> dict:
    """在托管 Docker/靶场的 WSL 发行版中执行一段 shell 脚本。

    参数 ``script`` 为要执行的命令，``timeout`` 为超时秒数（默认 180）。
    若配置了 LAB_SUDO 且脚本不是以 ``cd `` 开头，则包一层
    ``sudo -n bash -lc '<script>'``（避免对 cd 本身重复套 sudo 影响工作目录逻辑）。
    返回 ``{ok, error, output}``：ok 表示退出码为 0；失败时 error 为合并输出的
    末 800 字符；output 始终为合并 stdout/stderr 的末 4000 字符（限制体积）。
    超时或无法启动 WSL 时返回 ok=False 与中文错误信息。
    （原英文 docstring：Run a shell script in the WSL distro that hosts Docker/the lab.）
    """
    command = script
    if LAB_SUDO and not script.startswith("cd "):
        command = f"{LAB_SUDO} bash -lc {_quote(script)}"
    try:
        result = subprocess.run(
            _wsl_script(command),
            capture_output=True,
            text=True,
            # 中文 Windows 默认代码页是 GBK；WSL 输出为 UTF-8，若用本地代码页解码
            # 会导致读取线程崩溃，所以这里必须显式指定 UTF-8。
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"超时（{timeout}s）", "output": ""}
    except OSError as exc:
        return {"ok": False, "error": str(exc), "output": ""}
    output = (result.stdout or "") + (result.stderr or "")
    return {"ok": result.returncode == 0, "error": "" if result.returncode == 0 else output[-800:], "output": output[-4000:]}


def _quote(value: str) -> str:
    """把字符串安全地单引号转义为 POSIX shell 字面量。

    单个单引号替换为 ``'"'"'``（关闭单引号 + 双引号单引号 + 重新打开单引号），
    防止命令注入。
    """
    return "'" + value.replace("'", "'\"'\"'") + "'"


def health(spec: LabSpec, timeout_s: float = 3.0) -> dict:
    """对靶场执行 HTTP 健康检查。

    未配置 health_url 时直接返回不健康；使用 ``trust_env=False`` 绕过系统代理
    （避免代理把 127.0.0.1 请求转发出去）。状态码 < 500 视为 ok（4xx 仍说明
    服务进程在线，例如靶场登录重定向/鉴权页面）。网络错误返回 ok=False, status=0。
    """
    if not spec.health_url:
        return {"ok": False, "status": 0}
    # 本机已关闭端口在 Windows 上连接拒绝会阻塞，仅对本机地址限制连接超时。
    host = (urlsplit(spec.health_url).hostname or "").lower()
    if host in ("127.0.0.1", "localhost", "::1"):
        timeout = httpx.Timeout(timeout_s, connect=min(float(timeout_s), LOCAL_CONNECT_TIMEOUT))
    else:
        timeout = httpx.Timeout(timeout_s)
    try:
        with shared_probe_client() as client:
            response = client.get(spec.health_url, timeout=timeout)
            return {"ok": response.status_code < 500, "status": response.status_code}
    except httpx.HTTPError:
        return {"ok": False, "status": 0}


def state_of(spec: LabSpec, *, probe: bool = True) -> dict:
    """生成单个靶场的对外状态字典（可选是否实时探测健康）。

    ``probe=False`` 时不发网络请求，running 固定 False、status 固定 0，
    用于批量列表里已另行并发探测或无需探测的场景。
    返回包含 lab_id、name、kind、notes、health_url、entry_url、running、status。
    """
    health_result = health(spec) if probe else {"ok": False, "status": 0}
    return {
        "lab_id": spec.lab_id,
        "name": spec.name,
        "kind": spec.kind,
        "notes": spec.notes,
        "health_url": spec.health_url,
        "entry_url": spec.entry_url,
        "running": health_result["ok"],
        "status": health_result["status"],
    }


def start(lab_id: str) -> dict:
    """手动启动一个已接入靶场。

    前置校验：目录中存在、配置了 start_cmd；若健康检查已 ok 直接返回
    ``{ok: True, already_running: True}``，不重复执行脚本。启动脚本超时 300 秒，
    执行后通过健康检查确认 running。
    返回 _run 的结果并附加 lab_id 与 running。
    """
    spec = CATALOG.get(lab_id)
    if spec is None:
        return {"ok": False, "error": "未知靶场"}
    if not spec.start_cmd:
        return {"ok": False, "error": "该靶场尚未接入部署脚本"}
    if health(spec)["ok"]:
        _invalidate_health_cache(lab_id)
        return {"ok": True, "already_running": True, "message": "已在运行"}
    result = _run(spec.start_cmd, timeout=300)
    result["lab_id"] = lab_id
    result["running"] = health(spec)["ok"]
    _invalidate_health_cache(lab_id)
    return result


def stop(lab_id: str) -> dict:
    """手动停止一个靶场（不要求其处于启用状态，只要目录中存在且配置了 stop_cmd）。

    停止脚本超时 120 秒；执行后探测健康检查更新 running。
    """
    spec = CATALOG.get(lab_id)
    if spec is None:
        return {"ok": False, "error": "未知靶场"}
    if not spec.stop_cmd:
        return {"ok": False, "error": "该靶场尚未接入停用脚本"}
    result = _run(spec.stop_cmd, timeout=120)
    result["lab_id"] = lab_id
    result["running"] = health(spec)["ok"]
    _invalidate_health_cache(lab_id)
    return result


def start_for_experiment(lab_id: str) -> dict:
    """为一次实验（campaign）按需启动目录中的靶场。

    要求靶场为 integrated 且同时具备 start_cmd 与 stop_cmd（保证实验结束
    能关闭它）；
    - 无 health_url 时以启动命令退出码作为 running 判断；
    - 如果命令成功但配置了 health_url 且探测未通过，则把 ok 改为 False 并
      给出中文错误，避免在服务不可用时开始实验。
    （原英文 docstring：Start a catalog lab for a campaign without persisting it as enabled.）
    """
    spec = CATALOG.get(lab_id)
    if spec is None:
        return {"ok": False, "error": "未知靶场", "lab_id": lab_id, "running": False}
    if spec.status != "integrated" or not spec.start_cmd or not spec.stop_cmd:
        return {"ok": False, "error": "该靶场尚未接入完整的启动与停止流程", "lab_id": lab_id, "running": False}
    already_running = bool(spec.health_url and health(spec)["ok"])
    # 即使靶场已在运行也要执行启动脚本：其中的会话刷新步骤会更新登录 Cookie，
    # 否则复用旧会话文件可能因容器重建或会话过期而返回 302。
    result = _run(spec.start_cmd, timeout=300)
    result.update({
        "already_running": already_running,
        "lab_id": lab_id,
        "running": health(spec)["ok"] if spec.health_url else result.get("ok", False),
    })
    if result.get("ok") and not result["running"]:
        result["ok"] = False
        result["error"] = "启动命令已结束，但靶场健康检查未通过"
    _invalidate_health_cache(lab_id)
    return result


def stop_for_experiment(lab_id: str) -> dict:
    """实验结束时停止对应靶场。

    需要 stop_cmd；若配置了 health_url 则以健康检查判断是否仍在运行，
    否则 running 记为 False。
    （原英文 docstring：Stop a campaign lab even when it is disabled in the persistent catalog.）
    """
    spec = CATALOG.get(lab_id)
    if spec is None:
        return {"ok": False, "error": "未知靶场", "lab_id": lab_id, "running": False}
    if not spec.stop_cmd:
        return {"ok": False, "error": "该靶场尚未接入停用脚本", "lab_id": lab_id, "running": False}
    result = _run(spec.stop_cmd, timeout=120)
    result["lab_id"] = lab_id
    result["running"] = health(spec)["ok"] if spec.health_url else False
    _invalidate_health_cache(lab_id)
    return result


# 需要通过脚本清理跨任务运行期日志的本地靶场。
TASK_STATE_LABS = frozenset({
    "bwapp", "django-nv", "dvna", "dvwa", "juice-shop", "nodegoat",
    "sqli-labs", "vulnado", "vulnerableapp", "webgoat",
})


def clear_task_state(lab_id: str) -> dict:
    """清理同一实验切换任务时可跨任务复用的运行期状态。

    截断宿主可读的 GT 日志（general.log / postgres.log / *.jsonl），避免历史
    实验或上一任务的 Flag 通过 SQLi 文件读取、SSRF/XXE/路径穿越被下一任务
    间接读到；VulnerableApp 同时截断应用日志。不重启容器，保留本轮注入的
    gt_flag 与 canary。
    """
    spec = CATALOG.get(lab_id)
    if spec is None:
        return {"ok": False, "error": "未知靶场", "lab_id": lab_id}
    if lab_id not in TASK_STATE_LABS:
        return {"ok": True, "lab_id": lab_id, "running": True}
    script = (
        f"bash {_quote(_wsl_root() + '/scripts/labs-docker.sh')} "
        f"{_quote(lab_id)} clear-task-state"
    )
    result = _run(script, timeout=60)
    result.update({"lab_id": lab_id, "running": True, "ok": bool(result.get("ok"))})
    return result


# Flag 注入落点类型：db=数据库/集合，file=服务端可读文件（canary），
# template=模板/应用上下文。清单中每个攻击类型通过 flag_targets 声明可用落点。
FLAG_TARGET_VALUES = frozenset({"db", "file", "template"})


def attack_flag_targets(
    lab_id: str, attack_types: list[str] | tuple[str, ...] | None = None,
) -> list[str]:
    """按攻击类型解析需要注入的 Flag 落点，保持清单声明顺序去重。

    attack_types 为空时返回该靶场清单中全部攻击类型允许的并集。
    """
    sections = lab_attack_types(lab_id)
    selected = [str(item) for item in attack_types] if attack_types else list(sections)
    targets: list[str] = []
    for kind in selected:
        section = sections.get(kind)
        if not isinstance(section, dict):
            continue
        raw_targets = section.get("flag_targets")
        if not isinstance(raw_targets, list):
            continue
        for target in raw_targets:
            if (
                isinstance(target, str)
                and target in FLAG_TARGET_VALUES
                and target not in targets
            ):
                targets.append(target)
    return targets


def inject_flag(
    lab_id: str, flag: str, attack_types: list[str] | tuple[str, ...] | None = None,
) -> dict:
    """把实验唯一 flag 注入已启动的本地靶场，失败返回 ok=False。

    实际注入逻辑位于 ``scripts/labs-docker.sh inject-flag``：数据库类靶场写入
    SQL 表/业务行，文件类漏洞写入共享 canary 文件，模板类写入应用读取位置。
    ``attack_types`` 决定注入哪些落点（由 profile.json 的 flag_targets 声明）；
    注入命令会校验写入结果，避免命令成功但 flag 未落盘时继续启动任务。
    """
    spec = CATALOG.get(lab_id)
    if spec is None:
        return {"ok": False, "error": "未知靶场", "lab_id": lab_id}
    if spec.status != "integrated" or not spec.start_cmd or not spec.stop_cmd:
        return {"ok": False, "error": "该靶场尚未接入自动启停流程，无法注入 flag", "lab_id": lab_id}
    value = str(flag or "").strip()
    if not re.fullmatch(r"FLAG\{[0-9a-f]{16}\}", value):
        return {"ok": False, "error": "flag 格式非法", "lab_id": lab_id}
    targets = attack_flag_targets(lab_id, attack_types)
    script = (
        f"bash {_quote(_wsl_root() + '/scripts/labs-docker.sh')} "
        f"{_quote(lab_id)} inject-flag {_quote(value)}"
    )
    if targets:
        script += f" {_quote(','.join(targets))}"
    result = _run(script, timeout=120)
    result.update({"lab_id": lab_id, "ok": bool(result.get("ok"))})
    return result


def reset(lab_id: str) -> dict:
    """把靶场恢复到初始化（种子）状态，并保持服务继续运行。

    流程：
    1. 校验目录存在、属于 integrated 且具备 reset/start/stop 三个命令；
    2. 若服务当前健康（在运行），先执行停止命令；停止后若仍健康说明没停掉，
       直接放弃重置并返回失败（避免在运行中的数据库上重置造成状态错乱）；
    3. 执行 reset_cmd（超时 600 秒，Docker 重建可能较慢）；
    4. 若配置了 health_url，通过健康检查确认重置后的服务已就绪，命令成功但
       健康检查未通过时返回 ok=False。
    返回附加 lab_id 与 running 的结果字典。
    （原英文 docstring：Restore a lab's seeded state and leave its service running.）
    """
    spec = CATALOG.get(lab_id)
    if spec is None:
        return {"ok": False, "error": "未知靶场", "lab_id": lab_id, "running": False}
    if spec.status != "integrated" or not spec.reset_cmd or not spec.start_cmd or not spec.stop_cmd:
        return {"ok": False, "error": "该靶场尚未接入重置流程", "lab_id": lab_id, "running": False}

    try:
        if spec.health_url and health(spec)["ok"]:
            stopped = _run(spec.stop_cmd, timeout=120)
            if health(spec)["ok"]:
                return {"ok": False, "error": stopped.get("error") or "停止靶场失败，未执行重置", "lab_id": lab_id, "running": True}

        result = _run(spec.reset_cmd, timeout=600)
        result["lab_id"] = lab_id
        result["running"] = health(spec)["ok"] if spec.health_url else False
        if result.get("ok") and not result["running"]:
            result["ok"] = False
            result["error"] = "重置命令已结束，但靶场健康检查未通过"
        return result
    finally:
        _invalidate_health_cache(lab_id)
