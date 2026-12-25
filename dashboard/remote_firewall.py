"""远程临时测试硬隔离：拒绝 ARTEX 沙箱网段直连远程靶场宿主机。

中继方案下 ARTEX 只能访问 Windows 宿主上的 8086 检测网关（攻击请求）与
/__remote/ 白名单管理中继。本模块在 Docker 宿主的 ``DOCKER-USER`` 链上显式
插入一条 REJECT 规则，拒绝沙箱网段到远程宿主机的全部直连流量（包括管理端口
与 11001-11123 靶场直连端口），不依赖提示词、也不依赖 Windows 的 WSL 转发开关。

宿主模式（Windows + WSL DockerEngine）通过 ``wsl.exe`` 执行；POSIX 宿主直接执行。
"""
from __future__ import annotations

import ipaddress
import os
import subprocess
from urllib.parse import urlsplit

from project_config import wsl_distro

# 与 artex/docker-compose.yml 中 artex-sandbox 默认网段保持一致。
DEFAULT_SANDBOX_SUBNET = "172.30.0.0/16"
DOCKER_USER_CHAIN = "DOCKER-USER"


def _validate_rule(sandbox_subnet: str, remote_host: str) -> tuple[str, str]:
    """校验并规范化网段与远程宿主机地址，避免把任意字符串拼进 shell 命令。"""
    network = ipaddress.ip_network(str(sandbox_subnet or "").strip(), strict=False)
    host = ipaddress.ip_address(str(remote_host or "").strip())
    return str(network), str(host)


def remote_host_from_url(url: str) -> str:
    """从远程管理接口 URL 中取出主机名（支持 ``http://host:port``）。"""
    try:
        return urlsplit(str(url or "").strip()).hostname or ""
    except ValueError:
        return ""


def build_iptables_command(subnet: str, host: str) -> str:
    """构造幂等的 iptables 命令：规则已存在则跳过，否则插入到 DOCKER-USER 首位。"""
    rule = f"-s {subnet} -d {host}/32 -j REJECT"
    return (
        f"sudo -n iptables -C {DOCKER_USER_CHAIN} {rule} 2>/dev/null"
        f" || sudo -n iptables -I {DOCKER_USER_CHAIN} 1 {rule}"
    )


def _run_wsl(command: str, timeout: float = 15.0) -> dict:
    """在运行 Docker 的 WSL 发行版中执行命令。"""
    try:
        completed = subprocess.run(
            ["wsl.exe", "-d", wsl_distro(), "-e", "bash", "-lc", command],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=timeout, check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip()
        return {"ok": False, "error": detail or f"exit code {completed.returncode}"}
    return {"ok": True, "error": ""}


def _run_local(command: str, timeout: float = 15.0) -> dict:
    """在 POSIX 宿主上直接执行命令（Docker 宿主与网关同机时使用）。"""
    try:
        completed = subprocess.run(
            ["bash", "-lc", command],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=timeout, check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip()
        return {"ok": False, "error": detail or f"exit code {completed.returncode}"}
    return {"ok": True, "error": ""}


def ensure_remote_egress_block(
    sandbox_subnet: str = "", remote_host: str = "", *, runner=None,
) -> dict:
    """确保沙箱网段到远程宿主机的直连被 iptables REJECT；返回执行结果。

    参数:
        sandbox_subnet: 沙箱网段；空时读取 ``ARTEX_SANDBOX_SUBNET``，再缺省 172.30.0.0/16。
        remote_host: 远程靶场宿主机 IP；空时从 ``VULFOCUS_URL`` 解析。
        runner: 可注入的命令执行函数（测试用），签名 ``runner(command) -> {"ok", "error"}``。

    返回:
        ``{"ok": bool, "rule": "-s ... -d .../32 -j REJECT", "error": str}``。
    """
    subnet_raw = str(sandbox_subnet or os.getenv("ARTEX_SANDBOX_SUBNET", "") or DEFAULT_SANDBOX_SUBNET)
    host_raw = str(remote_host or "")
    if not host_raw:
        host_raw = remote_host_from_url(os.getenv("VULFOCUS_URL", ""))
    try:
        subnet, host = _validate_rule(subnet_raw, host_raw)
    except ValueError as exc:
        return {"ok": False, "rule": "", "error": f"无效的隔离规则参数: {exc}"}
    command = build_iptables_command(subnet, host)
    run = runner or (_run_wsl if os.name == "nt" else _run_local)
    result = run(command)
    return {
        "ok": bool(result.get("ok")),
        "rule": f"-s {subnet} -d {host}/32 -j REJECT",
        "error": str(result.get("error") or ""),
    }
