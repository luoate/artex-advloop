"""靶场（lab）目录注册、启停与健康检查。

本模块管理所有可被对抗实验使用的靶场（如 sqli-labs、dvwa、dvna、juice-shop、
bwapp、vulnado）：从 ``labs/catalog.json`` 读取目录条目（含启动/停止/重置脚本
命令与元信息），结合本地覆盖文件与环境变量决定哪些靶场处于启用状态，并通过
WSL 在 Docker 所在发行版里执行启停脚本、通过 HTTP 健康检查探测服务状态。

核心概念：
- CATALOG：目录中全部靶场（含候选 candidate）；
- LABS：仅当前启用的靶场（由 enabled 标志过滤）；
- 启用优先级：环境变量 LABS_DISABLED / LABS_ENABLED（仅本次进程有效）>
  本地覆盖文件 .local/labs.json > catalog.json 中的 enabled 默认值；
- 实验开始时按需启动所选靶场（``start_for_experiment``），实验结束后关闭
  （``stop_for_experiment``），不会把它持久标记为启用。

与项目其他模块的关系：
- dashboard/server.py /api/state、/api/labs/* 与启动实验接口调用本模块；
- 依赖 WSL 发行版（默认 DockerEngine）中的 Docker Compose 靶场服务。
"""

from __future__ import annotations

import json
import os
import subprocess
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
# 旧版启用/禁用覆盖文件，仅为兼容旧 API 客户端而保留。
OVERRIDE_PATH = Path(os.getenv("LABS_OVERRIDE", str(LABS_ROOT.parent / ".local" / "labs.json")))
# 按需运行安装脚本时是否需要 sudo 前缀：Windows/WSL 默认用免密 sudo；
# Linux 原生环境默认不使用 sudo（若用户需要可用 LAB_SUDO 环境变量覆盖）。
LAB_SUDO = os.getenv("LAB_SUDO", "sudo -n" if os.name == "nt" else "")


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
    enabled: bool = True
    status: str = "integrated"    # 集成状态："integrated"（已集成） | "candidate"（候选）
    language: str = ""
    framework: str = ""
    database: str = ""
    scenarios: tuple[str, ...] = ()
    gateway_port: int | None = None
    upstream: str = ""
    truth: str = ""
    setup: str = ""
    docs: str = ""
    priority: int | None = None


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


def _parse_env_set(name: str) -> set[str]:
    """解析逗号分隔的环境变量为去空白、去空项的集合（如 LABS_ENABLED）。"""
    return {item.strip() for item in os.getenv(name, "").split(",") if item.strip()}


def _read_overrides() -> dict[str, bool]:
    """读取本地覆盖文件中的启用状态映射；文件缺失或格式异常时返回空字典。

    只信任 ``{"enabled": {lab_id: bool}}`` 结构；值统一转换为 bool 防止脏数据。
    """
    try:
        data = json.loads(OVERRIDE_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    enabled = data.get("enabled") if isinstance(data, dict) else None
    if not isinstance(enabled, dict):
        return {}
    return {str(key): bool(value) for key, value in enabled.items()}


def _write_overrides(overrides: dict[str, bool]) -> None:
    """原子写入本地覆盖文件：先写 .json.tmp 再 replace，避免写到一半损坏配置。"""
    OVERRIDE_PATH.parent.mkdir(parents=True, exist_ok=True)
    pending = OVERRIDE_PATH.with_suffix(".json.tmp")
    pending.write_text(json.dumps({"enabled": overrides}, ensure_ascii=False, indent=2) + "\n",
                       encoding="utf-8")
    pending.replace(OVERRIDE_PATH)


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


def _resolve_enabled(lab_id: str, default: bool, overrides: dict[str, bool],
                     env_on: set[str], env_off: set[str]) -> bool:
    """按优先级决定某靶场是否启用：环境变量（仅本进程）> 本地覆盖 > 目录默认值。"""
    if lab_id in env_off:
        return False
    if lab_id in env_on:
        return True
    if lab_id in overrides:
        return overrides[lab_id]
    return bool(default)


def _spec_from_entry(lab_id: str, raw: dict, enabled: bool) -> LabSpec:
    """把 catalog.json 中的原始条目字典规范化为 ``LabSpec``。

    对每个字段做类型兜底与默认值处理；
    - 命令字段（start/stop/reset）应用 ``{wsl_root}`` 替换；
    - ``entry_url`` 依次回退 entry_url → health_url → upstream；
    - ``status`` 未填写时：有 start_cmd 视为 integrated，否则 candidate；
    - ``scenarios`` 只保留字符串元素并转成 tuple；
    - ``gateway_port`` 与 ``priority`` 必须为严格 int，否则 None。
    """
    scenarios = raw.get("scenarios") or []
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
        enabled=enabled,
        status=str(raw.get("status") or ("integrated" if raw.get("start_cmd") else "candidate")),
        language=str(raw.get("language") or ""),
        framework=str(raw.get("framework") or ""),
        database=str(raw.get("database") or ""),
        scenarios=tuple(str(item) for item in scenarios if isinstance(item, str)),
        gateway_port=port if type(port) is int else None,
        upstream=str(raw.get("upstream") or ""),
        truth=str(raw.get("truth") or ""),
        setup=str(raw.get("setup") or ""),
        docs=str(raw.get("docs") or ""),
        priority=raw.get("priority") if type(raw.get("priority")) is int else None,
    )


def reload() -> None:
    """（重新）加载靶场目录与运行时覆盖配置到模块全局变量 CATALOG / LABS。

    读取覆盖文件与环境变量 LABS_ENABLED/LABS_DISABLED，逐条构造 LabSpec，
    跳过非 dict 的脏条目，并同步计算启用子集 LABS。模块导入时调用一次；
    修改启用状态后也会调用以刷新内存缓存。
    （原英文 docstring：(Re)load the catalog and its runtime overrides into module globals.）
    """
    global CATALOG, LABS
    overrides = _read_overrides()
    env_on, env_off = _parse_env_set("LABS_ENABLED"), _parse_env_set("LABS_DISABLED")
    catalog: dict[str, LabSpec] = {}
    for lab_id, raw in _read_catalog().items():
        if not isinstance(raw, dict):
            continue
        enabled = _resolve_enabled(lab_id, raw.get("enabled", False), overrides, env_on, env_off)
        catalog[str(lab_id)] = _spec_from_entry(str(lab_id), raw, enabled)
    CATALOG = catalog
    LABS = {lab_id: spec for lab_id, spec in catalog.items() if spec.enabled}


# 模块级缓存：CATALOG 为全部条目，LABS 仅包含已启用条目。
CATALOG: dict[str, LabSpec] = {}
LABS: dict[str, LabSpec] = {}
reload()


def get(lab_id: str) -> LabSpec | None:
    """按 ID 获取已启用的靶场规格；未启用或不存在返回 None。（仅限已启用靶场）"""
    return LABS.get(lab_id)


def list_catalog(active_lab_id: str | None = None) -> list[dict]:
    """返回目录中全部靶场条目，附带当前健康状态与可执行操作标记。

    对状态为 integrated 且配置了 health_url 的靶场并发做健康探测（每个超时
    1 秒），用线程池缩短总等待时间；探测异常统一视为 ``{"ok": False, "status": 0}``。
    返回每个条目包含 state_of 字段，以及 enabled、catalog_status、can_run
    （有启停命令）、can_reset、语言/框架/数据库/场景等元数据。
    参数 ``active_lab_id`` 目前未在函数体内使用（保留在接口签名中兼容调用方）。
    （原英文 docstring：Every catalog entry with its current health and available operations.）
    """
    probe_specs = {
        lab_id: spec for lab_id, spec in CATALOG.items()
        if spec.status == "integrated" and spec.health_url
    }
    health_by_id = {}
    # 线程数按待探测条目数动态设置（至少 1），所有探测并行进行。
    with ThreadPoolExecutor(max_workers=max(1, len(probe_specs))) as executor:
        futures = {
            lab_id: executor.submit(health, spec, 1.0)
            for lab_id, spec in probe_specs.items()
        }
        for lab_id, future in futures.items():
            try:
                health_by_id[lab_id] = future.result()
            except Exception:
                health_by_id[lab_id] = {"ok": False, "status": 0}

    output = []
    for lab_id, spec in CATALOG.items():
        # 先取不含探测的基本状态，再用并发探测结果覆盖 running/status。
        state = state_of(spec, probe=False)
        if lab_id in health_by_id:
            state.update({"running": health_by_id[lab_id]["ok"], "status": health_by_id[lab_id]["status"]})
        state.update({
            "enabled": spec.enabled,
            "catalog_status": spec.status,
            "can_run": bool(spec.start_cmd and spec.stop_cmd),
            "can_reset": bool(spec.reset_cmd),
            "language": spec.language,
            "framework": spec.framework,
            "database": spec.database,
            "scenarios": list(spec.scenarios),
            "gateway_port": spec.gateway_port,
            "upstream": spec.upstream,
            "truth": spec.truth,
            "setup": spec.setup,
            "docs": spec.docs,
            "priority": spec.priority,
        })
        output.append(state)
    return output


def set_enabled(lab_id: str, enabled: bool) -> dict:
    """持久设置某靶场的启用/禁用状态并刷新内存缓存。

    写入策略：若目标状态与 catalog 默认值一致，则从本地覆盖中移除该条目
    （保持覆盖文件精简）；否则写入覆盖。覆盖为空时删除覆盖文件。
    返回 ``{ok, lab_id, enabled, running}``；未知靶场返回 ok=False。
    若已启用，会同步探测其当前健康状态作为 running。
    副作用：修改 .local/labs.json 并调用 reload()。
    """
    catalog = _read_catalog()
    if lab_id not in catalog:
        return {"ok": False, "error": "未知靶场"}
    overrides = _read_overrides()
    default_enabled = bool(catalog[lab_id].get("enabled", False))
    if bool(enabled) == default_enabled:
        overrides.pop(lab_id, None)
    else:
        overrides[lab_id] = bool(enabled)
    if overrides:
        _write_overrides(overrides)
    else:
        OVERRIDE_PATH.unlink(missing_ok=True)
    reload()
    return {"ok": True, "lab_id": lab_id, "enabled": bool(enabled),
            "running": lab_id in LABS and health(LABS[lab_id])["ok"] if lab_id in LABS else False}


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
    # 本机已关闭端口在 Windows 上连接拒绝会阻塞约 2 秒，仅对本机地址限制连接超时。
    host = (urlsplit(spec.health_url).hostname or "").lower()
    if host in ("127.0.0.1", "localhost", "::1"):
        timeout = httpx.Timeout(timeout_s, connect=min(float(timeout_s), 0.3))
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


def list_states() -> list[dict]:
    """返回所有已启用靶场的状态（带健康探测的条目并发探测）。

    （原英文 docstring：Enabled labs only; candidates stay hidden until switched on.）
    """
    specs = list(LABS.values())
    probe_specs = [spec for spec in specs if spec.health_url]
    health_by_id = {}
    if probe_specs:
        with ThreadPoolExecutor(max_workers=max(1, len(probe_specs))) as executor:
            futures = {spec.lab_id: executor.submit(health, spec) for spec in probe_specs}
            for lab_id, future in futures.items():
                try:
                    health_by_id[lab_id] = future.result()
                except Exception:
                    health_by_id[lab_id] = {"ok": False, "status": 0}
    output = []
    for spec in specs:
        state = state_of(spec, probe=False)
        if spec.lab_id in health_by_id:
            state.update(running=health_by_id[spec.lab_id]["ok"], status=health_by_id[spec.lab_id]["status"])
        output.append(state)
    return output


def start(lab_id: str) -> dict:
    """手动启动一个已启用靶场。

    前置校验：目录中存在、已启用、配置了 start_cmd；若健康检查已 ok 直接返回
    ``{ok: True, already_running: True}``，不重复执行脚本。启动脚本超时 300 秒，
    执行后通过健康检查确认 running。
    返回 _run 的结果并附加 lab_id 与 running。
    """
    spec = CATALOG.get(lab_id)
    if spec is None:
        return {"ok": False, "error": "未知靶场"}
    if not spec.enabled:
        return {"ok": False, "error": "该靶场未启用；请先在「环境与设置」启用"}
    if not spec.start_cmd:
        return {"ok": False, "error": "该靶场尚未接入部署脚本"}
    if health(spec)["ok"]:
        return {"ok": True, "already_running": True, "message": "已在运行"}
    result = _run(spec.start_cmd, timeout=300)
    result["lab_id"] = lab_id
    result["running"] = health(spec)["ok"]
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
    return result


def start_for_experiment(lab_id: str) -> dict:
    """为一次实验（campaign）按需启动目录中的靶场，但不把它持久标为启用。

    与 ``start`` 的区别：
    - 允许启动未启用的靶场（只要它已在目录中）；
    - 要求靶场为 integrated 且同时具备 start_cmd 与 stop_cmd（保证实验结束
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
    if spec.health_url and health(spec)["ok"]:
        return {"ok": True, "already_running": True, "lab_id": lab_id, "running": True}
    result = _run(spec.start_cmd, timeout=300)
    result.update({"lab_id": lab_id, "running": health(spec)["ok"] if spec.health_url else result.get("ok", False)})
    if result.get("ok") and not result["running"]:
        result["ok"] = False
        result["error"] = "启动命令已结束，但靶场健康检查未通过"
    return result


def stop_for_experiment(lab_id: str) -> dict:
    """实验结束时停止对应靶场，即使它在持久目录中被标记为禁用。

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
