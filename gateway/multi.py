"""检测网关多端口进程管理器（用于统一 Compose 的单服务部署）。

容器内一个 ``gateway`` 服务需要同时监听 8080-8088 九个端口，本地靶场端口对应
不同的本地上游靶场映射，8086 为远程靶场动态上游网关。本模块为每个端口启动一个 ``uvicorn gateway.proxy:app``
子进程，注入该端口专属的 ``GATEWAY_UPSTREAMS`` / ``GATEWAY_DEFAULT_UPSTREAM``；
检测器配置由各子进程从挂载的 .local/detector.json 与 config/models.json 读取。

子进程的标准输出/错误直接继承容器 stdout/stderr，由 ``docker compose logs``
统一收集；父进程收到 SIGTERM/SIGINT 时优雅停止全部子进程，任一子进程异常
退出时也会清理其余子进程并以非零退出码结束。
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time

from gateway.ports import REMOTE_DYNAMIC_UPSTREAM_FILE, REMOTE_GATEWAY_LABEL, gateway_definitions

# 全局停止标志：由信号处理器置位，主循环据此优雅退出。
_STOP = False


def _request_stop(signum, _frame) -> None:
    """信号处理器：记录停止请求（真正终止子进程在主循环 finally 中完成）。"""
    global _STOP
    _STOP = True


def build_child_env(base_env: dict[str, str], definition: tuple[int, str, str, str]) -> dict[str, str]:
    """构造单个网关子进程的环境变量。

    参数：
        base_env: 父进程环境（上游与记录路径）。
        definition: ``(端口, 网关标识, 上游映射, 默认上游)``。
    """
    port, lab, upstreams, default_upstream = definition
    env = dict(base_env)
    env.update({
        "GATEWAY_UPSTREAMS": upstreams,
        "GATEWAY_DEFAULT_UPSTREAM": default_upstream,
        "GATEWAY_RECORD": env.get("GATEWAY_RECORD", "dataset/raw/requests.jsonl"),
        "GATEWAY_LAB_ID": lab,
    })
    if lab == REMOTE_GATEWAY_LABEL:
        env["GATEWAY_DYNAMIC_UPSTREAM_FILE"] = REMOTE_DYNAMIC_UPSTREAM_FILE
        management = (
            str(env.get("GATEWAY_REMOTE_MANAGEMENT_URL") or "").strip()
            or str(env.get("VULFOCUS_URL") or "").strip()
        )
        if management:
            env["GATEWAY_REMOTE_MANAGEMENT_URL"] = management
    return env


def main() -> int:
    """启动并监控全部检测网关子进程，返回进程退出码。"""
    global _STOP
    _STOP = False
    signal.signal(signal.SIGTERM, _request_stop)
    signal.signal(signal.SIGINT, _request_stop)

    definitions = gateway_definitions()
    children: list[tuple[int, str, subprocess.Popen]] = []
    exit_code = 0
    try:
        for definition in definitions:
            port, lab, _upstreams, _default = definition
            env = build_child_env(os.environ, definition)
            argv = [
                sys.executable, "-m", "uvicorn", "gateway.proxy:app",
                "--host", "0.0.0.0", "--port", str(port),
            ]
            child = subprocess.Popen(argv, env=env)
            children.append((port, lab, child))
            print(f"gateway {lab} listening on :{port} (pid {child.pid})", flush=True)

        while not _STOP:
            for port, lab, child in children:
                code = child.poll()
                if code is not None:
                    print(f"gateway {lab} on :{port} exited unexpectedly (code {code})", file=sys.stderr, flush=True)
                    exit_code = 1
                    _STOP = True
                    break
            time.sleep(0.5)
    finally:
        for _port, _lab, child in children:
            if child.poll() is None:
                try:
                    child.terminate()
                except OSError:
                    pass
        deadline = time.monotonic() + 5.0
        for _port, _lab, child in children:
            remaining = max(0.0, deadline - time.monotonic())
            try:
                child.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                try:
                    child.kill()
                except OSError:
                    pass
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
