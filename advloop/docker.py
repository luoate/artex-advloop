"""Docker / Docker Compose 调用封装。

启动器不直接散落调用 ``wsl.exe``、PowerShell 或 ``wslpath``，而是通过本模块
统一选择 Docker 传输方式：
- ``native``：本机 PATH 中的 docker CLI 可以直接连接 Docker 守护进程（Linux、
  Docker Desktop 等）；
- ``wsl``：Windows 上 Docker Engine 运行在 WSL 发行版内，通过
  ``wsl.exe -d <distro> --cd <目录> -e docker ...`` 调用；目录自动转换为
  ``/mnt/<drive>/...``。

两种方式对外暴露相同的 ``compose()`` API，业务代码只写 ``docker compose`` 参数。
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import urllib.parse
from pathlib import Path

from project_config import wsl_distro

from .process import wsl_path

# advloop 共享网络的固定子网。Docker 默认从 192.168.0.0/16 顺序分配 /20，
# 容易与宿主机局域网重叠（例如 192.168.38.36 落在 192.168.32.0/20 内），
# 导致容器把局域网地址当成同网段主机直连却无法到达。
DEFAULT_ADVLOOP_SUBNET = "172.16.254.0/24"


def advloop_subnet() -> str:
    """返回 advloop 网络子网，可通过 ADVLOOP_SUBNET 覆盖。"""
    return os.environ.get("ADVLOOP_SUBNET", "").strip() or DEFAULT_ADVLOOP_SUBNET


class DockerUnavailable(RuntimeError):
    """本机既没有可用的原生 docker，也无法通过 WSL 访问 Docker Engine。"""


def _run_probe(command: list[str], timeout: float = 8.0) -> bool:
    """执行探测命令，退出码为 0 表示可用。"""
    env = os.environ.copy()
    env["WSL_UTF8"] = "1"
    try:
        result = subprocess.run(
            command, capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=timeout, check=False, env=env,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0


def detect_docker() -> "DockerRunner":
    """探测并返回可用的 DockerRunner 实例。

    Windows 上优先使用 WSL 发行版内的 Docker CLI：WSL 中的 dockerd 无法解析
    Windows 风格的 ``C:\\...`` 绑定挂载路径，由 WSL 内执行 Compose 才能让
    相对路径正确解析为 ``/mnt/<drive>/...``。WSL 不可用时再回退本机 docker
    （例如仅安装了 Docker Desktop 的环境）；其他平台直接使用本机 docker CLI。
    都不可用时抛出 DockerUnavailable。
    """
    if os.name == "nt":
        wsl = shutil.which("wsl.exe") or shutil.which("wsl")
        distro = wsl_distro()
        if wsl and _run_probe([wsl, "-d", distro, "-e", "docker", "info"]):
            return DockerRunner("wsl", distro=distro, wsl=wsl)
    native = shutil.which("docker")
    if native and _run_probe([native, "info"]):
        return DockerRunner("native", docker=native)
    raise DockerUnavailable(
        "未找到可用的 Docker：请安装并启动 Docker Engine"
        + (f"（WSL 发行版 {wsl_distro()}）" if os.name == "nt" else "")
    )


class DockerRunner:
    """统一的 docker / docker compose 命令执行器。"""

    def __init__(self, mode: str, *, docker: str = "docker", distro: str = "",
                 wsl: str = "wsl.exe"):
        self.mode = mode
        self.docker = docker
        self.distro = distro or wsl_distro()
        self.wsl = wsl

    @property
    def description(self) -> str:
        """返回人类可读的传输方式描述，用于日志与状态输出。"""
        if self.mode == "wsl":
            return f"WSL 发行版 {self.distro} 中的 Docker"
        return f"原生 Docker（{self.docker}）"

    def _command(self, args: list[str], cwd: Path | None) -> tuple[list[str], Path | None, dict[str, str]]:
        """构造实际执行的命令行、工作目录与环境变量。"""
        env = os.environ.copy()
        if self.mode == "native":
            return [self.docker, *args], Path(cwd) if cwd is not None else None, env
        env["WSL_UTF8"] = "1"
        command = [self.wsl, "-d", self.distro]
        if cwd is not None:
            command.extend(["--cd", wsl_path(Path(cwd))])
        command.extend(["-e", "docker", *args])
        return command, None, env

    def run(self, args: list[str], *, cwd: Path | None = None, timeout: float | None = None,
            check: bool = True, capture: bool = True) -> subprocess.CompletedProcess:
        """执行一条 docker 命令。

        参数：
            args: docker 子命令及参数（如 ``["compose", "up", "-d"]``）。
            cwd: 项目目录；WSL 模式下自动转换为 /mnt/ 路径并通过 --cd 传入。
            timeout: 超时秒数；None 表示不限制。
            check: 为 True 时非零退出码抛出 RuntimeError。
            capture: 为 True 时捕获 stdout/stderr；为 False 时继承当前终端。
        """
        command, real_cwd, env = self._command(args, cwd)
        try:
            result = subprocess.run(
                command, cwd=str(real_cwd) if real_cwd else None, env=env,
                capture_output=capture, text=True, encoding="utf-8", errors="replace",
                timeout=timeout, check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise RuntimeError(f"执行 docker 失败：{' '.join(command)}：{exc}") from exc
        if check and result.returncode != 0:
            detail = ((result.stderr or "") + (result.stdout or "")).strip()[-600:]
            raise RuntimeError(f"docker 命令失败（退出码 {result.returncode}）：{detail or ' '.join(args)}")
        return result

    def compose(self, cwd: Path, args: list[str], *, project_name: str = "",
                timeout: float | None = None, check: bool = True,
                capture: bool = True) -> subprocess.CompletedProcess:
        """在指定项目目录执行 ``docker compose`` 命令。"""
        compose_args = ["compose"]
        if project_name:
            compose_args.extend(["--project-name", project_name])
        compose_args.extend(args)
        return self.run(compose_args, cwd=Path(cwd), timeout=timeout, check=check, capture=capture)

    def ensure_network(self, name: str, subnet: str = "") -> bool:
        """确保指定名称的 Docker 网络存在；新建时返回 True，已存在返回 False。"""
        probe = self.run(["network", "inspect", name], check=False, capture=True)
        if probe.returncode == 0:
            return False
        args = ["network", "create"]
        if subnet:
            args.extend(["--subnet", subnet])
        args.append(name)
        self.run(args, check=True, capture=True)
        return True


def _decode_chunked(body: bytes) -> bytes:
    """解码 HTTP chunked 响应体（Docker Engine API 对大响应可能使用分块编码）。"""
    result = bytearray()
    index = 0
    while index < len(body):
        line_end = body.find(b"\r\n", index)
        if line_end == -1:
            break
        size_text = body[index:line_end].split(b";", 1)[0].strip()
        try:
            size = int(size_text, 16)
        except ValueError:
            break
        if size == 0:
            break
        start = line_end + 2
        result.extend(body[start:start + size])
        index = start + size + 2
    return bytes(result)


def docker_api(method: str, path: str, *, socket_path: str = "/var/run/docker.sock",
               timeout: float = 30.0) -> tuple[int, bytes]:
    """通过 Unix Socket 调用 Docker Engine API（容器内无 docker CLI 时使用）。

    参数：
        method: HTTP 方法（GET/POST）。
        path: API 路径（含查询字符串）。
        socket_path: Docker Engine 的 Unix Socket 路径。
        timeout: 读写超时秒数。

    返回：
        ``(HTTP 状态码, 响应体字节串)``；chunked 响应会自动解码。

    异常：
        RuntimeError: Socket 不存在、连接失败或响应格式非法。
    """
    if not Path(socket_path).exists():
        raise RuntimeError(f"Docker Socket 不存在：{socket_path}")
    request = (
        f"{method} {path} HTTP/1.1\r\n"
        "Host: docker\r\n"
        "Connection: close\r\n"
        "Content-Length: 0\r\n\r\n"
    ).encode("ascii")
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(timeout)
            client.connect(socket_path)
            client.sendall(request)
            chunks = []
            while True:
                data = client.recv(65536)
                if not data:
                    break
                chunks.append(data)
    except OSError as exc:
        raise RuntimeError(f"调用 Docker Engine API 失败：{exc}") from exc
    raw = b"".join(chunks)
    head, separator, body = raw.partition(b"\r\n\r\n")
    if not separator:
        raise RuntimeError("Docker Engine API 响应格式非法")
    status_line = head.split(b"\r\n", 1)[0].decode("ascii", "replace")
    try:
        status = int(status_line.split()[1])
    except (IndexError, ValueError) as exc:
        raise RuntimeError(f"Docker Engine API 状态行非法：{status_line}") from exc
    headers = head.decode("iso-8859-1", "replace").lower()
    if "transfer-encoding: chunked" in headers:
        body = _decode_chunked(body)
    return status, body


def restart_compose_service(project: str, service: str, *,
                            socket_path: str = "/var/run/docker.sock") -> str:
    """通过 Docker Socket 重启指定 Compose 项目中的服务容器，返回容器 ID。

    供容器化控制台在「应用检测器配置」时重启 ``advloop`` 项目的 ``gateway`` 容器：
    先按 Compose 标签查找容器，再调用 restart API（新进程会重新读取挂载的
    ``.local/detector.json`` 与 ``config/models.json``）。
    """
    filters = json.dumps({
        "label": [
            f"com.docker.compose.project={project}",
            f"com.docker.compose.service={service}",
        ],
    })
    query = "/containers/json?filters=" + urllib.parse.quote(filters)
    status, body = docker_api("GET", query, socket_path=socket_path)
    if status != 200:
        raise RuntimeError(f"查询 Compose 容器失败（HTTP {status}）")
    try:
        containers = json.loads(body.decode("utf-8", "replace"))
    except ValueError as exc:
        raise RuntimeError("Docker Engine 返回的容器列表不是合法 JSON") from exc
    if not containers:
        raise RuntimeError(f"未找到 Compose 容器：{project}/{service}")
    container_id = str(containers[0].get("Id", ""))
    if not container_id:
        raise RuntimeError(f"Compose 容器缺少 ID：{project}/{service}")
    status, _body = docker_api("POST", f"/containers/{container_id}/restart?t=15", socket_path=socket_path, timeout=60)
    if status not in (200, 204):
        raise RuntimeError(f"重启 Compose 容器失败（HTTP {status}）")
    return container_id
