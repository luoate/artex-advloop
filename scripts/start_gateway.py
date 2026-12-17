# ============================================================================
# 启动单个 Windows 侧检测网关进程的辅助脚本
# ----------------------------------------------------------------------------
# 用途：
#   由 Bash 脚本 scripts/gateways.sh 在 WSL 中通过 Windows 虚拟环境 Python
#   (.venv/Scripts/python.exe) 调用，用参数化的方式在 Windows 上拉起一个
#   uvicorn 进程运行 gateway.proxy:app，并把子进程 PID 打印到标准输出，
#   供调用方写入 logs/gateways/pids/<port>.pid 便于后续停止。
#
# 参数（位置参数，均由 gateways.sh 传入）：
#   project_root     项目根目录（Windows 路径），用于定位 .venv 与运行目录。
#   port             监听端口（8080-8086；8086 为远程靶场动态上游网关）。
#   listen_host      监听地址（当前均为 0.0.0.0，便于 WSL/宿主访问）。
#   upstreams        上游靶场映射字符串，写入 GATEWAY_UPSTREAMS。
#   default_upstream 默认上游 URL，写入 GATEWAY_DEFAULT_UPSTREAM。
#   record_path      请求记录 JSONL 路径，写入 GATEWAY_RECORD。
#   stdout_path      子进程标准输出日志文件（追加写入）。
#   stderr_path      子进程标准错误日志文件（追加写入）。
#
# 说明：
#   - 网关模式、检测器类型、阈值与模型 profile 不在此脚本内解析；由 gateway 进程
#     从 .local/detector.json 读取，或继承启动方（start-all.ps1 -> gateways.sh）
#     传入的 GATEWAY_* 环境变量覆盖。
#   - 子进程使用 CREATE_NO_WINDOW，避免弹出控制台窗口；stdin 接 DEVNULL，
#     标准输出/错误重定向到日志文件，实现后台常驻。
#   - 启动成功后打印 PID 并返回 0；异常时向标准错误打印 "gateway launch failed: ..." 并返回 1。
# ============================================================================
from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path


def main() -> int:
    # 定义命令行接口：参数名与 scripts/gateways.sh 的调用顺序严格对应。
    parser = argparse.ArgumentParser(description="Start one configured Windows gateway process")
    parser.add_argument("project_root")
    parser.add_argument("port", type=int)
    parser.add_argument("listen_host")
    parser.add_argument("upstreams")
    parser.add_argument("default_upstream")
    parser.add_argument("record_path")
    parser.add_argument("stdout_path")
    parser.add_argument("stderr_path")
    args = parser.parse_args()

    # 定位项目虚拟环境中的 Windows Python；后续 uvicorn 必须用同一个解释器才能加载项目依赖。
    root = Path(args.project_root).resolve()
    python = root / ".venv" / "Scripts" / "python.exe"
    if not python.is_file():
        raise FileNotFoundError(f"Gateway Python not found: {python}")

    # 模式、检测器和模型 profile 来自 .local/detector.json（或启动器继承的 GATEWAY_* 覆盖）。
    # 这里在继承当前环境的基础上，写入本网关专属的上游映射、默认上游和请求记录路径。
    env = os.environ.copy()
    env.update(
        {
            "GATEWAY_UPSTREAMS": args.upstreams,
            "GATEWAY_DEFAULT_UPSTREAM": args.default_upstream,
            "GATEWAY_RECORD": args.record_path,
        }
    )
    if args.port == 8086:
        # 远程靶场网关：从 .local/remote-upstream.json 动态读取入口 URL。
        env["GATEWAY_DYNAMIC_UPSTREAM_FILE"] = ".local/remote-upstream.json"

    # 确保日志文件所在目录（logs/gateways）存在；以追加二进制模式打开，保留历史日志。
    stdout_path = Path(args.stdout_path)
    stderr_path = Path(args.stderr_path)
    stdout_path.parent.mkdir(parents=True, exist_ok=True)
    stderr_path.parent.mkdir(parents=True, exist_ok=True)
    with stdout_path.open("ab") as stdout, stderr_path.open("ab") as stderr:
        # 在后台启动 uvicorn 运行 gateway.proxy:app：
        # - cwd 设为项目根目录，确保模块导入与相对路径正确；
        # - 不继承父进程控制台输入输出，日志独立落盘；
        # - CREATE_NO_WINDOW 仅在 Windows 有效，用于隐藏子进程窗口。
        process = subprocess.Popen(
            [
                str(python),
                "-m",
                "uvicorn",
                "gateway.proxy:app",
                "--host",
                args.listen_host,
                "--port",
                str(args.port),
            ],
            cwd=root,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=stdout,
            stderr=stderr,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
    # 只输出子进程 PID（不带其他内容），方便 gateways.sh 直接解析并写入 PID 文件。
    print(process.pid, flush=True)
    return 0


if __name__ == "__main__":
    # 统一入口异常处理：失败时输出明确错误并以退出码 1 结束，调用方据此判断启动失败。
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"gateway launch failed: {exc}", file=sys.stderr)
        raise SystemExit(1)
