"""跨平台进程、端口与 WSL 辅助函数。

本模块只依赖标准库，供启动器各子命令复用：
- 发现并停止监听指定端口的本项目进程（Windows 使用 netstat，POSIX 读取 /proc）；
- 在后台启动常驻进程并将输出重定向到日志文件；
- 维护 Windows 下的 WSL 保持会话（sleep infinity）；
- 通过 WSL 执行靶场管理脚本（仅用于尚未迁移到 Compose 的脚本）。

进程归属校验：停止进程前始终核对命令行中的标记字符串（例如
``dashboard.server`` 或 ``gateway.proxy:app``），避免端口被其他程序占用时误杀。
"""

from __future__ import annotations

import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

from project_config import venv_python, wsl_distro


def project_python(root: Path) -> str:
    """返回启动项目服务使用的 Python 解释器。

    优先使用项目虚拟环境中的解释器（跨平台由 ``project_config.venv_python`` 给出），
    不存在时退回当前运行启动器的解释器。
    """
    candidate = venv_python(Path(root))
    return str(candidate) if candidate.is_file() else sys.executable


def is_port_open(port: int, host: str = "127.0.0.1", timeout: float = 0.2) -> bool:
    """探测指定主机端口是否已有进程监听。"""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _windows_listener_pids(port: int) -> set[int]:
    """在 Windows 上解析 ``netstat -ano`` 输出，返回监听指定端口的 PID 集合。"""
    try:
        result = subprocess.run(
            ["netstat", "-ano"], capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=10, check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError):
        return set()
    pids: set[int] = set()
    for line in (result.stdout or "").splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0].upper() != "TCP":
            continue
        if parts[3].upper() != "LISTENING":
            continue
        try:
            local_port = int(parts[1].rsplit(":", 1)[1])
            pid = int(parts[4])
        except (IndexError, ValueError):
            continue
        if local_port == port and pid > 0:
            pids.add(pid)
    return pids


def _posix_listener_pids(port: int) -> set[int]:
    """在 Linux 上通过 /proc/net/tcp* 与 /proc/<pid>/fd 查找监听指定端口的 PID。"""
    inodes: set[str] = set()
    for table in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            lines = Path(table).read_text(encoding="utf-8", errors="replace").splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) < 10 or parts[3] != "0A":
                continue
            try:
                local_port = int(parts[1].rsplit(":", 1)[1], 16)
            except (IndexError, ValueError):
                continue
            if local_port == port:
                inodes.add(parts[9])
    if not inodes:
        return set()
    pids: set[int] = set()
    proc = Path("/proc")
    try:
        entries = list(proc.iterdir())
    except OSError:
        return pids
    for entry in entries:
        if not entry.name.isdigit():
            continue
        try:
            descriptors = list((entry / "fd").iterdir())
        except OSError:
            continue
        for descriptor in descriptors:
            try:
                target = os.readlink(descriptor)
            except OSError:
                continue
            if target.startswith("socket:[") and target[8:-1] in inodes:
                pids.add(int(entry.name))
                break
    return pids


def listener_pids(port: int) -> set[int]:
    """返回本机监听指定 TCP 端口的进程 PID 集合（跨平台）。"""
    return _windows_listener_pids(port) if os.name == "nt" else _posix_listener_pids(port)


def is_alive(pid: int) -> bool:
    """判断给定 PID 的进程是否仍在运行。"""
    if pid <= 0:
        return False
    if os.name == "nt":
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(0x1000, False, pid)
        if not handle:
            return False
        try:
            code = ctypes.c_ulong()
            ok = kernel32.GetExitCodeProcess(handle, ctypes.byref(code))
            return bool(ok) and code.value == 259
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def process_command_line(pid: int) -> str | None:
    """读取指定 PID 的命令行字符串；无法获取时返回 None。"""
    if pid <= 0:
        return None
    if os.name != "nt":
        try:
            return Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", "replace")
        except OSError:
            return None
    try:
        result = subprocess.run(
            [
                "powershell.exe", "-NoProfile", "-Command",
                f"(Get-CimInstance Win32_Process -Filter 'ProcessId = {pid}').CommandLine",
            ],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=10, check=False, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError):
        return None
    text = (result.stdout or "").strip()
    return text if result.returncode == 0 and text else None


def terminate_pid(pid: int, wait_s: float = 5.0) -> None:
    """结束指定进程并等待其退出（先温和终止，超时后强制结束）。"""
    if pid <= 0 or not is_alive(pid):
        return
    try:
        if os.name == "nt":
            os.kill(pid, signal.SIGTERM)
        else:
            os.kill(pid, signal.SIGTERM)
    except OSError:
        return
    deadline = time.monotonic() + wait_s
    while time.monotonic() < deadline and is_alive(pid):
        time.sleep(0.1)
    if is_alive(pid):
        try:
            if os.name == "nt":
                os.kill(pid, signal.SIGTERM)
            else:
                os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


def stop_listener(port: int, marker: str, timeout: float = 10.0) -> bool:
    """停止监听指定端口且命令行包含 ``marker`` 的本项目进程。

    参数：
        port: 要释放的本机端口。
        marker: 命令行必须包含的标识（不区分大小写），用于防止误杀其他程序。
        timeout: 等待端口释放的最长秒数。

    返回：
        找到并停止了进程返回 True；端口本来就空闲返回 False。

    异常：
        RuntimeError: 端口被命令行不匹配（或无法识别）的进程占用。
    """
    pids = listener_pids(port)
    if not pids:
        return False
    for pid in pids:
        command = process_command_line(pid)
        if command is None:
            raise RuntimeError(f"端口 {port} 被进程 PID {pid} 占用，且无法确认其命令行")
        if marker.lower() not in command.lower():
            raise RuntimeError(f"端口 {port} 被非本项目进程占用（PID {pid}）：{command[:160]}")
        terminate_pid(pid)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline and is_port_open(port):
        time.sleep(0.1)
    if is_port_open(port):
        raise RuntimeError(f"端口 {port} 停止后仍未释放")
    return True


def spawn_background(argv: list[str], cwd: Path, env: dict[str, str] | None,
                     stdout_path: Path, stderr_path: Path) -> int:
    """在后台启动常驻进程并返回 PID。

    标准输出/错误以追加二进制方式写入日志文件；stdin 接 DEVNULL；
    Windows 使用 CREATE_NO_WINDOW 隐藏控制台窗口，POSIX 使用 start_new_session
    使子进程脱离当前终端会话。启动器退出后子进程继续运行。
    """
    stdout_path.parent.mkdir(parents=True, exist_ok=True)
    stderr_path.parent.mkdir(parents=True, exist_ok=True)
    creationflags = 0
    popen_kwargs: dict = {}
    if os.name == "nt":
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        popen_kwargs["start_new_session"] = True
    with stdout_path.open("ab") as stdout, stderr_path.open("ab") as stderr:
        process = subprocess.Popen(
            argv, cwd=str(cwd), env=env, stdin=subprocess.DEVNULL,
            stdout=stdout, stderr=stderr, creationflags=creationflags, **popen_kwargs,
        )
    return process.pid


def wsl_path(path: Path) -> str:
    """把 Windows 盘符路径转换为 WSL 内的 /mnt/<drive>/... 路径。"""
    resolved = Path(path).resolve()
    drive = resolved.drive.rstrip(":").lower()
    if not drive or os.name != "nt":
        return resolved.as_posix()
    rest = str(resolved)[len(resolved.drive):].replace("\\", "/").lstrip("/")
    return f"/mnt/{drive}/{rest}"


def _wsl_exe() -> str:
    """返回 wsl.exe 可执行文件路径或命令名。"""
    import shutil
    return shutil.which("wsl.exe") or shutil.which("wsl") or "wsl.exe"


def run_wsl_bash(command: str, timeout: float | None = None, distro: str | None = None) -> subprocess.CompletedProcess:
    """在 WSL 发行版中以 bash 登录 shell 执行命令（自动设置 UTF-8 输出）。"""
    env = os.environ.copy()
    env["WSL_UTF8"] = "1"
    return subprocess.run(
        [_wsl_exe(), "-d", distro or wsl_distro(), "-e", "bash", "-lc", command],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=timeout, check=False, env=env,
    )


def keepalive_pid_path(root: Path) -> Path:
    """返回 WSL 保持会话 PID 文件路径。"""
    return Path(root) / ".local" / "wsl-keepalive.pid"


def start_wsl_keepalive(root: Path, distro: str | None = None) -> int | None:
    """启动或复用 WSL 保持会话（sleep infinity），返回其 PID。

    仅应在 Windows 且 Docker 运行在 WSL 中时调用，否则返回 None。
    """
    distro = distro or wsl_distro()
    pid_file = keepalive_pid_path(root)
    pid_file.parent.mkdir(parents=True, exist_ok=True)
    if pid_file.is_file():
        try:
            saved = int(pid_file.read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            saved = 0
        if saved > 0 and is_alive(saved):
            command = process_command_line(saved) or ""
            if distro.lower() in command.lower() and "sleep" in command.lower():
                return saved
        pid_file.unlink(missing_ok=True)
    try:
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        process = subprocess.Popen(
            [_wsl_exe(), "-d", distro, "-e", "sleep", "infinity"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=creationflags,
        )
    except OSError:
        return None
    time.sleep(0.5)
    if process.poll() is not None:
        return None
    pid_file.write_text(str(process.pid), encoding="ascii")
    return process.pid


def stop_wsl_keepalive(root: Path, distro: str | None = None) -> bool:
    """停止启动器记录的 WSL 保持会话；返回是否实际停止了进程。"""
    distro = distro or wsl_distro()
    pid_file = keepalive_pid_path(root)
    if not pid_file.is_file():
        return False
    try:
        pid = int(pid_file.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        pid = 0
    stopped = False
    if pid > 0 and is_alive(pid):
        command = process_command_line(pid) or ""
        if distro.lower() in command.lower() and "sleep" in command.lower():
            terminate_pid(pid)
            stopped = True
    pid_file.unlink(missing_ok=True)
    return stopped
