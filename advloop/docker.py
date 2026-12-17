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

import os
import shutil
import subprocess
from pathlib import Path

from project_config import wsl_distro

from .process import wsl_path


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

    优先使用本机 docker CLI；在 Windows 上不可用时尝试
    ``wsl.exe -d <ADVLOOP_WSL_DISTRO> -e docker info``。
    都不可用时抛出 DockerUnavailable。
    """
    native = shutil.which("docker")
    if native and _run_probe([native, "info"]):
        return DockerRunner("native", docker=native)
    if os.name == "nt":
        wsl = shutil.which("wsl.exe") or shutil.which("wsl")
        distro = wsl_distro()
        if wsl and _run_probe([wsl, "-d", distro, "-e", "docker", "info"]):
            return DockerRunner("wsl", distro=distro, wsl=wsl)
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
