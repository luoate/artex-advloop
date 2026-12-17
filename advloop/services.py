"""项目服务生命周期：启动、停止与状态检查。

``up`` 负责按顺序准备检测器、启动检测网关（含远程靶场 8086）与控制台，并在需要时拉起
ARTEX 与 WSL 保持会话；``down`` 反向停止这些服务与 Docker 域内的容器；
``status`` 汇总各服务的实时健康状态。所有进程与 Docker 操作都复用
``advloop.process`` 与 ``advloop.docker``，不再依赖 PowerShell 脚本或
``scripts/gateways.sh``。
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from project_config import ROOT, check_config, load_dotenv, wsl_distro
from gateway.ports import (
    GATEWAY_MARKER,
    HOST_GATEWAYS,
    REMOTE_DYNAMIC_UPSTREAM_FILE,
    REMOTE_GATEWAY_LABEL,
)

from .docker import DockerUnavailable, advloop_subnet, detect_docker
from .process import (
    project_python,
    spawn_background,
    start_wsl_keepalive,
    stop_listener,
    stop_wsl_keepalive,
)

# 宿主模式下检测网关的固定端口与上游映射（含远程靶场 8086，定义在 gateway/ports.py，
# 与 Compose 网络模式的网关定义共用同一组端口和靶场标识）。
GATEWAYS = HOST_GATEWAYS
GATEWAY_PORTS = tuple(item[0] for item in GATEWAYS)
DASHBOARD_MARKER = "dashboard.server"
LAB_IDS = ("sqli-labs", "dvna", "dvwa", "juice-shop", "bwapp", "vulnado")

# 无代理的 urllib opener：本机服务请求绕过系统 HTTP 代理。
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _log_default(message: str) -> None:
    """默认日志输出：带时间戳打印到标准输出。"""
    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {message}", flush=True)


def http_status(url: str, timeout: float = 1.5) -> int:
    """请求本机地址并返回 HTTP 状态码；网络错误返回 0。"""
    try:
        with _OPENER.open(url, timeout=timeout) as response:
            return int(response.status)
    except urllib.error.HTTPError as exc:
        return int(exc.code)
    except (OSError, urllib.error.URLError):
        return 0


def http_ok(url: str, timeout: float = 1.5) -> bool:
    """判断本机地址是否可用：HTTP 状态码小于 500 视为服务在线（含 4xx 登录页）。"""
    status = http_status(url, timeout=timeout)
    return 0 < status < 500


def http_json(url: str, timeout: float = 1.5) -> tuple[bool, dict]:
    """请求本机 JSON 接口（绕过代理），返回 ``(是否成功, JSON 字典)``。"""
    try:
        with _OPENER.open(url, timeout=timeout) as response:
            if response.status != 200:
                return False, {}
            data = json.loads(response.read().decode("utf-8", "replace"))
            return isinstance(data, dict), data if isinstance(data, dict) else {}
    except (OSError, ValueError, urllib.error.URLError):
        return False, {}


def read_detector_settings(root: Path) -> dict:
    """读取 ``.local/detector.json`` 的检测器设置。

    文件不存在或无效时沿用旧启动脚本的默认值：model 检测器、block 模式、
    阈值 0.5（模型未就绪时启动流程会自动回退 rules）。
    """
    from gateway.detector.settings import DEFAULTS, load_settings, settings_path

    loaded = load_settings(settings_path(Path(root)))
    if loaded is not None:
        return loaded
    return {**DEFAULTS, "detector": "model"}


def console_port() -> int:
    """返回控制台监听端口（CONSOLE_PORT，默认 8090）。"""
    try:
        return int(os.getenv("CONSOLE_PORT", "8090") or 8090)
    except ValueError:
        return 8090


def resolve_model_id(root: Path, model_id: str = "") -> str:
    """解析实际生效的模型配置 ID（显式 ID > 设置文件 > 清单默认 > 首项）。"""
    try:
        from gateway.detector.profiles import load_catalog, profiles_path, select_profile

        profiles, default_id, _source = load_catalog(profiles_path(Path(root)))
        return str(select_profile(profiles, model_id, default_id)["id"])
    except Exception:  # noqa: BLE001 - 配置错误由后续启动探测报告
        return model_id


def _gateway_env(root: Path, settings: dict, item: tuple[int, str, str, str]) -> dict[str, str]:
    """构造单个检测网关进程的环境变量（继承当前环境并叠加 GATEWAY_* 覆盖）。"""
    port, lab, upstreams, default_upstream = item
    env = os.environ.copy()
    env.update({
        "GATEWAY_MODE": str(settings.get("mode", "block")),
        "GATEWAY_DETECTOR": str(settings.get("detector", "rules")),
        "GATEWAY_THRESHOLD": str(settings.get("threshold", 0.5)),
        "GATEWAY_MODEL_PROFILE": str(settings.get("model_id", "")) if settings.get("detector") == "model" else "",
        "GATEWAY_UPSTREAMS": upstreams,
        "GATEWAY_DEFAULT_UPSTREAM": default_upstream,
        "GATEWAY_RECORD": os.getenv("GATEWAY_RECORD", "dataset/raw/requests.jsonl"),
    })
    if lab == REMOTE_GATEWAY_LABEL:
        env["GATEWAY_DYNAMIC_UPSTREAM_FILE"] = REMOTE_DYNAMIC_UPSTREAM_FILE
    return env


def _gateway_matches(health: dict, settings: dict) -> bool:
    """判断网关健康信息是否与目标检测器设置一致。"""
    if not health.get("ok"):
        return False
    if health.get("detector") != settings.get("detector") or health.get("mode") != settings.get("mode"):
        return False
    try:
        if abs(float(health.get("threshold", -1)) - float(settings.get("threshold", 0.5))) >= 1e-8:
            return False
    except (TypeError, ValueError):
        return False
    if not health.get("upstreams"):
        return False
    if settings.get("detector") == "model":
        expected_id = str(settings.get("model_id", ""))
        if health.get("model_configured") is not True or health.get("model_error"):
            return False
        if expected_id and health.get("model_id") != expected_id:
            return False
        timeout = settings.get("model_timeout_s")
        if isinstance(timeout, (int, float)) and not isinstance(timeout, bool):
            try:
                if abs(float(health.get("model_timeout_s", -1)) - float(timeout)) >= 1e-8:
                    return False
            except (TypeError, ValueError):
                return False
    return True


def _gateway_health_host() -> str:
    """返回访问检测网关健康接口使用的主机名。

    宿主模式为 127.0.0.1；统一 Compose 模式下的控制台容器通过服务名 ``gateway``
    访问（环境变量 ``ADVLOOP_GATEWAY_HOST`` 可覆盖）。
    """
    return os.getenv("ADVLOOP_GATEWAY_HOST", "").strip() or "127.0.0.1"


def _wait_gateways(settings: dict, timeout: float = 30.0, host: str | None = None) -> dict[str, dict]:
    """轮询全部网关健康接口，直到与目标配置一致或超时。"""
    deadline = time.monotonic() + timeout
    health_host = host or _gateway_health_host()
    latest: dict[str, dict] = {}
    while True:
        latest = {}
        for port, lab, _upstreams, _default in GATEWAYS:
            ok, health = http_json(f"http://{health_host}:{port}/__gt/health", timeout=1.5)
            latest[lab] = health if ok else {"ok": False}
        if all(_gateway_matches(health, settings) for health in latest.values()):
            return latest
        if time.monotonic() >= deadline:
            details = "; ".join(
                f"{lab}: detector={data.get('detector')} mode={data.get('mode')} "
                f"model_error={data.get('model_error', '')}"
                for lab, data in latest.items() if not _gateway_matches(data, settings)
            )
            raise RuntimeError(f"检测网关未在 {int(timeout)} 秒内按目标配置就绪：{details}")
        time.sleep(0.5)


def restart_gateways(root: Path, settings: dict | None = None, log=_log_default,
                     timeout: float = 30.0) -> dict[str, dict]:
    """以给定设置重启全部检测网关并等待健康检查通过。

    步骤：停止端口上的旧网关进程（校验命令行标记）→ 后台启动 uvicorn →
    写 PID 文件 → 轮询 ``/__gt/health`` 确认 detector/mode/threshold/模型一致。
    返回 ``{lab_id: health}``；任一步失败抛出 RuntimeError。
    """
    root = Path(root).resolve()
    load_dotenv(root=root)
    settings = dict(settings or read_detector_settings(root))

    # 统一 Compose 模式：网关运行在独立 gateway 容器中，通过 Docker Socket 重启容器；
    # 新容器启动时会重新读取挂载的 .local/detector.json 与 config/models.json。
    if os.getenv("ADVLOOP_NETWORK_MODE", "").strip().lower() == "compose":
        from .docker import restart_compose_service

        container_id = restart_compose_service("advloop", "gateway")
        log(f"已重启统一 Compose 中的 gateway 容器（{container_id[:12]}）。")
        return _wait_gateways(settings, timeout=timeout, host=os.getenv("ADVLOOP_GATEWAY_HOST", "").strip() or "gateway")

    python = project_python(root)
    log_dir = root / "logs" / "gateways"
    pid_dir = log_dir / "pids"
    pid_dir.mkdir(parents=True, exist_ok=True)

    for port, _lab, _upstreams, _default in GATEWAYS:
        try:
            if stop_listener(port, GATEWAY_MARKER):
                log(f"已停止端口 {port} 上的旧检测网关。")
        except RuntimeError as exc:
            raise RuntimeError(str(exc)) from exc

    for item in GATEWAYS:
        port, lab, _upstreams, _default = item
        env = _gateway_env(root, settings, item)
        argv = [
            python, "-m", "uvicorn", "gateway.proxy:app",
            "--host", "0.0.0.0", "--port", str(port),
        ]
        try:
            pid = spawn_background(
                argv, root, env,
                log_dir / f"{port}.out.log", log_dir / f"{port}.err.log",
            )
        except OSError as exc:
            raise RuntimeError(f"启动检测网关 {port}（{lab}）失败：{exc}") from exc
        (pid_dir / f"{port}.pid").write_text(str(pid), encoding="ascii")
        log(f"已启动检测网关 {lab}：端口 {port}（PID {pid}）。")

    return _wait_gateways(settings, timeout=timeout)


def _runtime_command(root: Path, args: list[str], log) -> int:
    """调用 ``gateway.detector.runtime`` 子命令并记录输出，返回退出码。"""
    python = project_python(root)
    command = [python, "-X", "utf8", "-m", "gateway.detector.runtime", *args, "--root", str(root)]
    try:
        result = subprocess.run(
            command, cwd=str(root), capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=240, check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        log(f"调用模型运行时失败：{exc}")
        return 1
    for line in ((result.stdout or "") + (result.stderr or "")).splitlines():
        if line.strip():
            log(line.strip())
    return result.returncode


def prepare_detector_service(root: Path, log=_log_default) -> dict:
    """按 ``.local/detector.json`` 准备模型服务，必要时回退为 rules。

    返回最终生效的设置字典（detector 可能已从 model 降级为 rules）。
    """
    root = Path(root).resolve()
    settings = dict(read_detector_settings(root))
    if settings.get("detector") == "model":
        model_id = str(settings.get("model_id", "") or "")
        args = ["start"] + ([model_id] if model_id else [])
        log(f"准备模型推理服务（{model_id or '默认模型'}）...")
        code = _runtime_command(root, args, log)
        if code != 0:
            log("模型服务未就绪，回退到 Rules 检测器。")
            stop_args = ["stop"] + ([model_id] if model_id else [])
            _runtime_command(root, stop_args, log)
            settings["detector"] = "rules"
            settings["model_id"] = ""
        elif not model_id:
            settings["model_id"] = resolve_model_id(root, "")
    else:
        log("准备规则检测器，清理残留模型进程...")
        _runtime_command(root, ["stop-all"], log)
        settings["model_id"] = ""
    return settings


def _wait_http(url: str, timeout: float = 20.0) -> bool:
    """轮询 HTTP 接口直到返回 200，超时返回 False。"""
    deadline = time.monotonic() + timeout
    while True:
        ok, _body = http_json(url, timeout=2.0)
        if ok:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.5)


def start_dashboard(root: Path, log=_log_default) -> int:
    """停止旧控制台并在后台启动新的控制台进程，返回 PID。"""
    root = Path(root).resolve()
    port = console_port()
    try:
        if stop_listener(port, DASHBOARD_MARKER):
            log(f"已停止端口 {port} 上的旧控制台进程。")
    except RuntimeError as exc:
        raise RuntimeError(str(exc)) from exc
    python = project_python(root)
    env = os.environ.copy()
    env["CONSOLE_PORT"] = str(port)
    log_dir = root / "logs"
    try:
        pid = spawn_background(
            [python, "-m", "dashboard.server"], root, env,
            log_dir / "dashboard.out.log", log_dir / "dashboard.err.log",
        )
    except OSError as exc:
        raise RuntimeError(f"启动控制台失败：{exc}") from exc
    pid_file = root / ".local" / "dashboard.pid"
    pid_file.parent.mkdir(parents=True, exist_ok=True)
    pid_file.write_text(str(pid), encoding="ascii")
    if not _wait_http(f"http://127.0.0.1:{port}/api/campaign-live", timeout=20.0):
        raise RuntimeError(f"控制台未能就绪；请查看 logs/dashboard.err.log（PID {pid}）")
    log(f"控制台已就绪：http://127.0.0.1:{port}（PID {pid}）。")
    return pid


def stop_dashboard(root: Path, log=_log_default) -> bool:
    """停止控制台进程并清理 PID 文件。"""
    root = Path(root).resolve()
    stopped = False
    try:
        stopped = stop_listener(console_port(), DASHBOARD_MARKER)
    except RuntimeError as exc:
        log(f"停止控制台失败：{exc}")
        raise
    (root / ".local" / "dashboard.pid").unlink(missing_ok=True)
    if stopped:
        log("已停止控制台进程。")
    return stopped


def stop_gateways(root: Path, log=_log_default) -> None:
    """停止全部检测网关并清理 PID 文件；端口被其他程序占用时抛 RuntimeError。"""
    root = Path(root).resolve()
    for port in GATEWAY_PORTS:
        if stop_listener(port, GATEWAY_MARKER):
            log(f"已停止端口 {port} 上的检测网关。")
        (root / "logs" / "gateways" / "pids" / f"{port}.pid").unlink(missing_ok=True)


def stop_model_services(root: Path, log=_log_default) -> int:
    """停止所有 command 类型模型进程，返回命令退出码。"""
    log("停止模型推理服务...")
    return _runtime_command(Path(root).resolve(), ["stop-all"], log)


def start_artex(root: Path, docker, log=_log_default) -> bool:
    """若存在 ``artex/.env`` 则执行 ``docker compose up -d`` 启动 ARTEX。"""
    root = Path(root).resolve()
    artex_dir = root / "artex"
    if not (artex_dir / ".env").is_file():
        log("没有 artex/.env，跳过 ARTEX。")
        return False
    log(f"启动 ARTEX（{docker.description}）...")
    result = docker.compose(artex_dir, ["up", "-d"], timeout=300)
    for line in ((result.stdout or "") + (result.stderr or "")).splitlines():
        if line.strip():
            log(line.strip())
    return True


def stop_artex(root: Path, docker, log=_log_default) -> bool:
    """若存在 ``artex/.env`` 则执行 ``docker compose down`` 停止 ARTEX。"""
    root = Path(root).resolve()
    artex_dir = root / "artex"
    if not (artex_dir / ".env").is_file():
        log("没有 artex/.env，跳过 ARTEX。")
        return False
    log("停止 ARTEX Compose 服务...")
    result = docker.compose(artex_dir, ["down"], timeout=180, check=False)
    for line in ((result.stdout or "") + (result.stderr or "")).splitlines():
        if line.strip():
            log(line.strip())
    if result.returncode != 0:
        raise RuntimeError(f"docker compose down 失败（退出码 {result.returncode}）")
    return True


def stop_labs(root: Path, docker, log=_log_default) -> list[str]:
    """停止六个 Docker 靶场（保留数据卷），返回失败说明列表。"""
    root = Path(root).resolve()
    failures: list[str] = []
    for lab in LAB_IDS:
        lab_dir = root / "labs" / lab
        if not (lab_dir / "compose.yaml").is_file():
            continue
        log(f"停止靶场 {lab}...")
        result = docker.compose(
            lab_dir, ["stop", "--timeout", "15"],
            project_name=f"artex-{lab}", timeout=120, check=False,
        )
        if result.returncode != 0:
            detail = ((result.stderr or "") + (result.stdout or "")).strip()[-300:]
            failures.append(f"{lab}: {detail or result.returncode}")
    return failures


def up(root: Path = ROOT, *, open_browser: bool = False, with_artex: bool = True,
       with_dashboard: bool = True, log=_log_default) -> dict:
    """启动整套服务。

    顺序：WSL 保持会话（Windows）→ ARTEX Compose → 模型服务/规则回退 →
    检测网关（含远程靶场 8086）→ 控制台。失败时清理本次已启动的网关与控制台进程并抛出异常。
    """
    root = Path(root).resolve()
    load_dotenv(root=root)
    (root / "logs").mkdir(parents=True, exist_ok=True)
    (root / ".local").mkdir(parents=True, exist_ok=True)
    log(f"启动 ARTEX AdvLoop 服务（根目录 {root}）。")

    # Windows 下先保持 WSL 会话存活，避免后续 Compose 容器随 wsl 命令退出而停止。
    if os.name == "nt":
        pid = start_wsl_keepalive(root, wsl_distro())
        if pid:
            log(f"WSL 发行版 {wsl_distro()} 保持会话 PID {pid}。")
        else:
            log(f"警告：无法启动 WSL 发行版 {wsl_distro()} 保持会话。")

    docker = None
    try:
        docker = detect_docker()
    except DockerUnavailable as exc:
        if with_artex and (root / "artex" / ".env").is_file():
            raise RuntimeError(f"无法启动 ARTEX：{exc}") from exc
        log(f"警告：{exc}；跳过 Docker 相关步骤。")
    else:
        # 共享网络 advloop 同时供 ARTEX、靶场 ingress 与统一 Compose 栈使用。
        if docker.ensure_network("advloop", subnet=advloop_subnet()):
            log("已创建共享 Docker 网络 advloop。")
        if with_artex:
            start_artex(root, docker, log)

    started_gateways = False
    started_dashboard = False
    try:
        settings = prepare_detector_service(root, log)
        log("重启检测网关...")
        restart_gateways(root, settings, log)
        started_gateways = True
        if with_dashboard:
            start_dashboard(root, log)
            started_dashboard = True
    except Exception as exc:
        log(f"启动失败：{exc}")
        log("清理本次启动的服务...")
        if started_dashboard:
            try:
                stop_dashboard(root, log)
            except Exception:  # noqa: BLE001 - 清理阶段忽略次级错误
                pass
        if started_gateways:
            try:
                stop_gateways(root, log)
            except Exception:  # noqa: BLE001
                pass
        raise

    url = f"http://127.0.0.1:{console_port()}"
    if open_browser:
        import webbrowser
        webbrowser.open(url)
    log(f"所有服务已就绪：{url}")
    return {"console": url, "settings": settings}


def down(root: Path = ROOT, *, with_artex: bool = True, with_labs: bool = True,
         log=_log_default) -> int:
    """停止全部服务（控制台、网关、模型、靶场、ARTEX、统一 Compose 栈与 WSL 保持会话）。

    先处理 Docker 侧（靶场、ARTEX、根目录 compose.yaml 定义的 gateway/dashboard/model 容器），
    gateway 端口 8086 为远程靶场动态上游网关。
    再停止宿主模式进程与模型服务，避免容器发布的端口被误判为非本项目进程占用。
    每一步失败只记录错误并继续清理其余服务；返回 0 表示全部成功，1 表示有失败。
    """
    root = Path(root).resolve()
    load_dotenv(root=root)
    log(f"开始停止 ARTEX AdvLoop 服务（根目录 {root}）。")
    errors = 0

    docker = None
    try:
        docker = detect_docker()
    except DockerUnavailable as exc:
        if with_artex and (root / "artex" / ".env").is_file():
            errors += 1
            log(f"Docker 不可用，无法停止 ARTEX：{exc}")
        else:
            log(f"跳过 Docker 相关清理：{exc}")
    if docker is not None:
        if with_labs:
            try:
                failures = stop_labs(root, docker, log)
                if failures:
                    errors += 1
                    log("部分靶场停止失败：" + "；".join(failures))
            except Exception as exc:  # noqa: BLE001
                errors += 1
                log(f"停止靶场失败：{exc}")
        if with_artex:
            try:
                stop_artex(root, docker, log)
            except Exception as exc:  # noqa: BLE001
                errors += 1
                log(f"停止 ARTEX 失败：{exc}")
        # 根目录 compose.yaml 定义的容器（Compose 部署模式）；宿主模式下不存在时为无害的空操作。
        if (root / "compose.yaml").is_file():
            try:
                result = docker.compose(root, ["down", "--remove-orphans"], timeout=180, check=False)
                for line in ((result.stdout or "") + (result.stderr or "")).splitlines():
                    if line.strip():
                        log(line.strip())
                if result.returncode != 0:
                    # 常见于外部网络仍被其他项目引用；容器通常已停止，仅记录警告。
                    log(f"统一 Compose 栈停止返回退出码 {result.returncode}（若容器已停止可忽略）。")
            except Exception as exc:  # noqa: BLE001
                errors += 1
                log(f"停止统一 Compose 栈失败：{exc}")

    for action, func in (
        ("控制台", lambda: stop_dashboard(root, log)),
        ("检测网关", lambda: stop_gateways(root, log)),
        ("模型服务", lambda: stop_model_services(root, log)),
    ):
        try:
            result = func()
            if action == "模型服务" and result:
                raise RuntimeError(f"runtime 退出码 {result}")
        except Exception as exc:  # noqa: BLE001 - 单步失败继续
            errors += 1
            log(f"停止{action}失败：{exc}")

    if os.name == "nt" and stop_wsl_keepalive(root, wsl_distro()):
        log("已停止 WSL 保持会话。")
    log("停止流程完成。" if errors == 0 else f"停止流程部分失败（{errors} 项）。")
    return 0 if errors == 0 else 1


def preflight(root: Path = ROOT, *, check_wsl: bool = True,
              check_ports: bool = True) -> list[dict]:
    """运行启动前检查：配置自检、Python 版本、虚拟环境、磁盘与 Docker 传输。"""
    root = Path(root).resolve()
    items = check_config(root, check_wsl=check_wsl, check_ports=check_ports)
    if sys.version_info < (3, 11):
        items.append({"level": "error", "item": "python", "message": f"需要 Python 3.11+，当前 {sys.version.split()[0]}。"})
    else:
        items.append({"level": "ok", "item": "python", "message": f"Python {sys.version.split()[0]}。"})

    from project_config import venv_python

    venv = venv_python(root)
    if venv.is_file():
        items.append({"level": "ok", "item": "venv", "message": f"虚拟环境存在：{venv}"})
    else:
        items.append({"level": "warn", "item": "venv", "message": f"未找到 {venv}；请先运行 bootstrap。"})

    try:
        free_gb = shutil.disk_usage(root).free / (1024 ** 3)
        if free_gb < 2:
            items.append({"level": "warn", "item": "disk", "message": f"磁盘剩余 {free_gb:.1f} GB，建议至少 2 GB。"})
        else:
            items.append({"level": "ok", "item": "disk", "message": f"磁盘剩余 {free_gb:.1f} GB。"})
    except OSError as exc:
        items.append({"level": "warn", "item": "disk", "message": f"无法读取磁盘空间：{exc}"})

    try:
        docker = detect_docker()
    except DockerUnavailable as exc:
        # check_config 已给出 WSL/Docker 细节，这里避免重复刷屏，仅补充传输结论。
        items.append({"level": "warn", "item": "docker-transport", "message": str(exc)})
    else:
        items.append({"level": "ok", "item": "docker-transport", "message": f"Docker 可用：{docker.description}。"})
    return items


def collect_status(root: Path = ROOT) -> list[dict]:
    """收集各服务当前状态，返回检查项列表（name/ok/detail）。"""
    root = Path(root).resolve()
    load_dotenv(root=root)
    items: list[dict] = []

    port = console_port()
    ok, _body = http_json(f"http://127.0.0.1:{port}/api/campaign-live", timeout=1.5)
    items.append({"name": "console", "ok": ok, "detail": f"http://127.0.0.1:{port}"})

    for gateway_port, lab, _upstreams, _default in GATEWAYS:
        ok, health = http_json(f"http://127.0.0.1:{gateway_port}/__gt/health", timeout=1.5)
        if ok:
            detail = (
                f"detector={health.get('detector', '?')} mode={health.get('mode', '?')} "
                f"threshold={health.get('threshold', '?')}"
            )
            if health.get("detector") == "model":
                detail += f" model={health.get('model_id', '?')} configured={bool(health.get('model_configured'))}"
                if health.get("model_error"):
                    detail += f" error={health.get('model_error')}"
        else:
            detail = f"http://127.0.0.1:{gateway_port} 未响应"
        items.append({"name": f"gateway:{lab}", "ok": ok, "detail": detail})

    artex_url = os.getenv("ARTEX_URL", "http://127.0.0.1:8787").rstrip("/")
    ok, _body = http_json(f"{artex_url}/api/health", timeout=2.0)
    items.append({"name": "artex", "ok": ok, "detail": artex_url})

    # 模型配置状态：command 型同时检查 PID 记录与 HTTP 健康接口。
    try:
        from gateway.detector.profiles import load_catalog, profiles_path
        from gateway.detector.runtime import runtime_status

        profiles, _default, _source = load_catalog(profiles_path(root))
    except Exception as exc:  # noqa: BLE001
        items.append({"name": "models", "ok": False, "detail": f"配置错误：{exc}"})
    else:
        for profile in profiles:
            base_url = str(profile.get("base_url", "")).rstrip("/")
            ok, health = http_json(f"{base_url}/health", timeout=1.5)
            state = runtime_status(profile, root) if (profile.get("runtime") or {}).get("kind") == "command" else {}
            detail = f"{base_url} running={bool(state.get('running'))}"
            if ok:
                detail += f" version={health.get('model_version', '?')}"
            items.append({"name": f"model:{profile['id']}", "ok": ok, "detail": detail})

    # 靶场状态：读取 catalog.json 中的 health_url 直接探测。
    try:
        catalog = json.loads((root / "labs" / "catalog.json").read_text(encoding="utf-8")).get("labs", {})
    except (OSError, ValueError):
        catalog = {}
    for lab_id, entry in catalog.items():
        health_url = entry.get("health_url") if isinstance(entry, dict) else None
        if not health_url:
            continue
        ok = http_ok(str(health_url), timeout=1.5)
        items.append({"name": f"lab:{lab_id}", "ok": ok, "detail": str(health_url)})
    return items
