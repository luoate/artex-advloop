"""``python -m advloop`` 命令行入口。

子命令：
    preflight   启动前检查（Python/虚拟环境/磁盘/配置/Docker 传输/端口）
    bootstrap   创建虚拟环境、安装依赖、生成 .env、自检并可选构建靶场镜像
    up          启动 ARTEX、模型服务、六个检测网关与控制台
    down        停止控制台、网关、模型、靶场、ARTEX 与 WSL 保持会话
    status      查看各服务当前健康状态
    smoke       Docker 冒烟测试（SQLi-Labs + gateway + dashboard + 真值校验）
    release     生成 .env、构建镜像并执行冒烟测试

``up``/``bootstrap``/``down``/``smoke``/``release`` 的日志同时写入 ``logs/`` 下的对应文件；
``--root`` 可指定项目根目录。
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from project_config import ROOT, load_dotenv


class TeeLogger:
    """把日志同时打印到标准输出并追加写入日志文件的记录器。"""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def __call__(self, message: str) -> None:
        line = f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {message}"
        print(line, flush=True)
        try:
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        except OSError:
            pass


def _print_items(items: list[dict]) -> int:
    """按统一格式打印检查项，返回 error 数量。"""
    labels = {"ok": "OK", "warn": "WARN", "error": "ERROR"}
    for entry in items:
        print(f"[{labels[entry['level']]:5}] {entry['item']}: {entry['message']}")
    errors = sum(1 for entry in items if entry["level"] == "error")
    warnings = sum(1 for entry in items if entry["level"] == "warn")
    print(f"\n检查完成：{errors} 个错误，{warnings} 个警告。")
    return errors


def _build_parser() -> argparse.ArgumentParser:
    """构造命令行参数解析器。"""
    root_parent = argparse.ArgumentParser(add_help=False)
    # 子命令上的 --root 使用 SUPPRESS，未显式传入时不覆盖主命令的 --root。
    root_parent.add_argument("--root", default=argparse.SUPPRESS, help="项目根目录（默认仓库根目录）")

    parser = argparse.ArgumentParser(prog="python -m advloop", description="ARTEX AdvLoop 跨平台启动器")
    parser.add_argument("--root", default=None, help="项目根目录（默认仓库根目录）")
    sub = parser.add_subparsers(dest="command", required=True)

    p_preflight = sub.add_parser("preflight", parents=[root_parent], help="启动前检查")
    p_preflight.add_argument("--json", action="store_true", help="以 JSON 输出检查结果")
    p_preflight.add_argument("--skip-wsl", action="store_true", help="跳过 WSL/Docker 前置检查")
    p_preflight.add_argument("--skip-ports", action="store_true", help="跳过端口占用检查")

    p_bootstrap = sub.add_parser("bootstrap", parents=[root_parent], help="部署准备（虚拟环境、依赖、.env、镜像）")
    p_bootstrap.add_argument("--skip-install", action="store_true", help="跳过 pip 安装依赖")
    p_bootstrap.add_argument("--model", action="store_true", help="同时安装本地模型推理依赖（.[model]）")
    p_bootstrap.add_argument("--skip-lab-images", action="store_true", help="跳过六个靶场镜像构建")
    p_bootstrap.add_argument("--docker-proxy-port", type=int, default=0, help="Docker 拉取代理端口（0 表示不配置）")

    p_up = sub.add_parser("up", parents=[root_parent], help="启动服务")
    p_up.add_argument("--open", action="store_true", help="启动完成后打开浏览器")
    p_up.add_argument("--no-artex", action="store_true", help="不启动 ARTEX Compose")
    p_up.add_argument("--no-dashboard", action="store_true", help="不启动控制台")

    p_down = sub.add_parser("down", parents=[root_parent], help="停止服务")
    p_down.add_argument("--no-artex", action="store_true", help="不停止 ARTEX Compose")
    p_down.add_argument("--no-labs", action="store_true", help="不停止 Docker 靶场")

    p_status = sub.add_parser("status", parents=[root_parent], help="查看服务状态")
    p_status.add_argument("--json", action="store_true", help="以 JSON 输出状态")

    p_smoke = sub.add_parser("smoke", parents=[root_parent], help="Docker 冒烟测试（SQLi-Labs + gateway + dashboard）")
    p_smoke.add_argument("--keep", action="store_true", help="结束后保留冒烟测试容器")
    p_smoke.add_argument("--skip-build", action="store_true", help="复用已有核心镜像，不重新构建")
    p_smoke.add_argument("--timeout", type=int, default=300, help="Compose 启动等待超时秒数")

    p_release = sub.add_parser("release", parents=[root_parent], help="生成 .env、构建镜像并执行冒烟测试")
    p_release.add_argument("--pull", action="store_true", help="构建前拉取最新基础镜像")
    p_release.add_argument("--with-model", action="store_true", help="同时构建可选模型镜像（profile: model）")
    p_release.add_argument("--skip-smoke", action="store_true", help="跳过 Docker 冒烟测试")
    p_release.add_argument("--keep", action="store_true", help="冒烟测试结束后保留容器")
    return parser


def main(argv: list[str] | None = None) -> int:
    """命令行主入口，返回进程退出码。"""
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass
    args = _build_parser().parse_args(argv)
    root = Path(args.root).resolve() if getattr(args, "root", None) else ROOT
    load_dotenv(root=root)

    if args.command == "preflight":
        from advloop.services import preflight

        items = preflight(root, check_wsl=not args.skip_wsl, check_ports=not args.skip_ports)
        if args.json:
            errors = sum(1 for entry in items if entry["level"] == "error")
            print(json.dumps({
                "root": str(root), "ok": errors == 0, "errors": errors, "items": items,
            }, ensure_ascii=False, indent=2))
            return 1 if errors else 0
        return 1 if _print_items(items) else 0

    if args.command == "bootstrap":
        from advloop.bootstrap import bootstrap

        logger = TeeLogger(root / "logs" / "deploy.log")
        try:
            return bootstrap(
                root, install=not args.skip_install, model=args.model,
                build_labs=not args.skip_lab_images, proxy_port=args.docker_proxy_port, log=logger,
            )
        except Exception as exc:  # noqa: BLE001 - 顶层错误转为退出码
            logger(f"部署失败：{exc}")
            return 1

    if args.command == "up":
        from advloop.services import up

        logger = TeeLogger(root / "logs" / "startup.log")
        try:
            up(root, open_browser=args.open, with_artex=not args.no_artex,
               with_dashboard=not args.no_dashboard, log=logger)
            return 0
        except Exception as exc:  # noqa: BLE001
            logger(f"启动未完成：{exc}")
            return 1

    if args.command == "down":
        from advloop.services import down

        logger = TeeLogger(root / "logs" / "shutdown.log")
        try:
            return down(root, with_artex=not args.no_artex, with_labs=not args.no_labs, log=logger)
        except Exception as exc:  # noqa: BLE001
            logger(f"停止流程异常：{exc}")
            return 1

    if args.command == "status":
        from advloop.services import collect_status

        items = collect_status(root)
        if args.json:
            print(json.dumps({"root": str(root), "services": items}, ensure_ascii=False, indent=2))
            return 0
        for entry in items:
            mark = "OK" if entry["ok"] else "--"
            print(f"[{mark:2}] {entry['name']}: {entry['detail']}")
        return 0

    if args.command == "smoke":
        from advloop.release import smoke

        logger = TeeLogger(root / "logs" / "smoke.log")
        return smoke(
            root, keep=args.keep, skip_build=args.skip_build,
            timeout=float(args.timeout), log=logger,
        )

    if args.command == "release":
        from advloop.release import release

        logger = TeeLogger(root / "logs" / "release.log")
        return release(
            root, pull=args.pull, with_model=args.with_model,
            skip_smoke=args.skip_smoke, keep=args.keep, log=logger,
        )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
