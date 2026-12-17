"""项目级统一配置入口：加载 .env、解析跨平台路径并提供配置自检命令。

本模块是配置约定的唯一实现，供控制台、检测网关、模型运行时和脚本共用：
- ``.env``（项目根目录，可用 ``ADVLOOP_ENV_FILE`` 指向其他文件）保存环境差异，
  如端口、代理、数据目录、模型路径和 WSL 发行版名称；进程环境变量优先于 .env。
- ``config/models.json`` 保存版本化的模型配置，路径使用 ``{root}``、``{models}``、
  ``{venv_python}``、``{env:NAME}`` 等占位符，不写死某台机器的绝对路径。
- ``.local/`` 保存运行期状态（检测器当前选择、PID 文件、WSL 会话 PID）。

命令行用法::

    python -m project_config check [--root PATH] [--json]

退出码：没有 error 级问题时为 0，否则为 1。
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys
from pathlib import Path

# 项目根目录：本文件位于仓库根目录，直接取父目录。
ROOT = Path(__file__).resolve().parent

# .env 中合法的变量名。
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
# 匹配 ``KEY=VALUE`` 行，允许可选的 ``export`` 前缀与等号两侧空白。
_ENV_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")
# 匹配 ``${NAME}`` 或 ``${NAME:-默认值}`` 形式的变量引用。
_VAR_REF_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


def env_file_path(root: Path | None = None) -> Path:
    """返回 .env 文件路径。

    优先使用环境变量 ``ADVLOOP_ENV_FILE``（可用于测试或多环境切换），
    否则取 ``<root>/.env``；``root`` 为空时使用项目根目录。
    """
    override = os.getenv("ADVLOOP_ENV_FILE", "").strip()
    if override:
        return Path(override)
    base = Path(root) if root is not None else ROOT
    return base / ".env"


def _expand_value(value: str, values: dict[str, str], depth: int = 0) -> str:
    """展开字符串中的 ``${NAME}`` / ``${NAME:-默认值}`` 引用。

    引用优先从 ``values``（.env 文件中已解析的键）查找，其次从当前进程环境变量
    查找；未定义且没有默认值时展开为空字符串。限制递归深度，避免循环引用。
    """
    if depth > 10 or "${" not in value:
        return value

    def replace(match: re.Match) -> str:
        name, default = match.group(1), match.group(2)
        found = values.get(name)
        if found is None:
            found = os.environ.get(name)
        if found is None:
            found = default if default is not None else ""
        return _expand_value(found, values, depth + 1)

    return _VAR_REF_RE.sub(replace, value)


def parse_env_file(path: Path | None = None) -> dict[str, str]:
    """解析 .env 文件并返回展开变量引用后的键值字典。

    支持的语法：空行、``#`` 注释、可选的 ``export`` 前缀、双引号/单引号包裹的值
    （单引号内不做变量展开）、未加引号值末尾的 `` # 行内注释``。
    文件不存在时返回空字典；存在但无法读取时抛出 OSError。
    """
    target = Path(path) if path is not None else env_file_path()
    raw = target.read_text(encoding="utf-8-sig")
    entries: list[tuple[str, str, bool]] = []
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = _ENV_LINE_RE.match(line)
        if not match:
            continue
        key, value = match.group(1), match.group(2).strip()
        expand = True
        if value.startswith("'"):
            end = value.find("'", 1)
            value = value[1:end] if end != -1 else value[1:]
            expand = False
        elif value.startswith('"'):
            end = value.find('"', 1)
            value = value[1:end] if end != -1 else value[1:]
            expand = True
        else:
            # 未加引号的值：去掉空白后的行内注释。
            value = re.split(r"\s+#", value, maxsplit=1)[0].strip()
            expand = True
        if _ENV_KEY_RE.match(key):
            entries.append((key, value, expand))

    # 第一遍收集原始值，第二遍统一展开，支持后定义的变量被前面的值引用。
    raw_values = {key: value for key, value, _expand in entries}
    result: dict[str, str] = {}
    for key, value, expand in entries:
        result[key] = _expand_value(value, raw_values) if expand else value
    return result


def load_dotenv(path: Path | None = None, *, override: bool = False,
                root: Path | None = None) -> dict[str, str]:
    """把 .env 中的键值加载到 ``os.environ``，已有环境变量默认不覆盖。

    参数：
        path: .env 文件路径；None 时使用 ``env_file_path(root)``。
        override: 为 True 时用 .env 覆盖进程环境变量；默认为 False，保证显式设置的
            环境变量优先。
        root: 定位默认 .env 时使用的项目根目录。

    返回：
        实际解析出的键值字典；文件不存在时返回空字典。
    """
    target = Path(path) if path is not None else env_file_path(root)
    if not target.is_file():
        return {}
    values = parse_env_file(target)
    for key, value in values.items():
        if override or key not in os.environ:
            os.environ[key] = value
    return values


def wsl_distro(default: str = "DockerEngine") -> str:
    """返回运行 Docker 的 WSL 发行版名称。

    唯一配置项为环境变量 ``ADVLOOP_WSL_DISTRO``（可写在 .env 中）；
    未设置或为空时回退到 ``default``。
    """
    return os.getenv("ADVLOOP_WSL_DISTRO", "").strip() or default


def models_dir(root: Path | None = None) -> Path:
    """返回模型权重目录（绝对路径）。

    优先读取环境变量 ``MODELS_DIR``；未设置时默认为 ``<root>/models``。
    相对路径按项目根目录解析。
    """
    base = Path(root).resolve() if root is not None else ROOT
    raw = os.getenv("MODELS_DIR", "").strip()
    if not raw:
        return base / "models"
    path = Path(raw)
    return path.resolve() if path.is_absolute() else (base / path).resolve()


def venv_python(root: Path | None = None) -> Path:
    """返回项目虚拟环境解释器的平台路径（不检查文件是否存在）。

    Windows 为 ``.venv/Scripts/python.exe``，其他平台为 ``.venv/bin/python``。
    """
    base = Path(root) if root is not None else ROOT
    if os.name == "nt":
        return base / ".venv" / "Scripts" / "python.exe"
    return base / ".venv" / "bin" / "python"


def _is_port_open(port: int, host: str = "127.0.0.1", timeout: float = 0.2) -> bool:
    """探测本机指定端口是否已有进程监听。"""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _check_wsl(items: list[dict]) -> None:
    """检查当前平台执行 Docker/靶场工作流的前置条件。"""
    if os.name != "nt":
        if not shutil.which("docker"):
            items.append({
                "level": "warn", "item": "docker",
                "message": "未找到 docker 命令；靶场与 ARTEX 编排不可用。",
            })
        else:
            items.append({"level": "ok", "item": "docker", "message": "已找到 docker 命令。"})
        return

    wsl = shutil.which("wsl.exe") or shutil.which("wsl")
    if not wsl:
        items.append({
            "level": "warn", "item": "wsl",
            "message": "未找到 wsl.exe；Windows 侧靶场与 ARTEX 无法启动。",
        })
        return
    distro = wsl_distro()
    try:
        result = subprocess.run(
            [wsl, "-l", "-q"], capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=10, check=False,
        )
        names = {
            line.replace("\x00", "").strip()
            for line in (result.stdout or "").splitlines()
            if line.replace("\x00", "").strip()
        }
    except (OSError, subprocess.SubprocessError) as exc:
        items.append({"level": "warn", "item": "wsl", "message": f"无法查询 WSL 发行版：{exc}"})
        return
    if result.returncode != 0:
        items.append({"level": "warn", "item": "wsl", "message": "wsl -l -q 执行失败，WSL 可能未安装或未启用。"})
        return
    if distro not in names:
        items.append({
            "level": "warn", "item": "wsl",
            "message": f"未找到 WSL 发行版 {distro}（ADVLOOP_WSL_DISTRO）；可用：{', '.join(sorted(names)) or '无'}",
        })
        return
    items.append({"level": "ok", "item": "wsl", "message": f"已找到 WSL 发行版 {distro}。"})
    try:
        probe = subprocess.run(
            [wsl, "-d", distro, "-e", "bash", "-lc", "docker info >/dev/null 2>&1"],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=8, check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        items.append({"level": "warn", "item": "docker", "message": f"无法在 WSL 中检查 Docker：{exc}"})
        return
    if probe.returncode == 0:
        items.append({"level": "ok", "item": "docker", "message": f"WSL 发行版 {distro} 中 Docker 可用。"})
    else:
        items.append({
            "level": "warn", "item": "docker",
            "message": f"WSL 发行版 {distro} 中 Docker 不可用（可能未启动）。",
        })


def check_config(root: Path | None = None, *, check_wsl: bool = True,
                 check_ports: bool = True) -> list[dict]:
    """执行配置自检，返回检查项列表（每项含 level/item/message）。

    level 取值：``ok``（通过）、``warn``（可继续但功能可能降级）、``error``（配置错误）。
    检查范围：.env 可读性、模型配置与运行时路径、运行目录可写性、WSL/Docker 前置、
    常用服务端口占用。
    """
    base = Path(root).resolve() if root is not None else ROOT
    items: list[dict] = []
    # 自检前先把 .env 加载进环境（不覆盖已有变量），使模型占位符检查与实际启动一致。
    load_dotenv(root=base)

    # 1) .env 文件：缺失不算错误，但提示使用进程环境变量与默认值。
    env_path = env_file_path(base)
    if env_path.is_file():
        try:
            parse_env_file(env_path)
            items.append({"level": "ok", "item": ".env", "message": f"已读取 {env_path}"})
        except (OSError, UnicodeError) as exc:
            items.append({"level": "error", "item": ".env", "message": f"无法解析 {env_path}：{exc}"})
    else:
        items.append({
            "level": "warn", "item": ".env",
            "message": f"未找到 {env_path}；将使用系统环境变量与默认值（可复制 .env.example）。",
        })

    # 2) 模型配置与运行时依赖。
    try:
        from gateway.detector.profiles import (
            ModelProfileError, load_catalog, profiles_path, resolve_runtime,
        )
    except Exception as exc:  # noqa: BLE001 - 依赖导入失败作为配置错误报告
        items.append({"level": "error", "item": "models", "message": f"无法导入模型配置模块：{exc}"})
    else:
        try:
            profiles, default_id, source = load_catalog(profiles_path(base))
        except ModelProfileError as exc:
            items.append({"level": "error", "item": "models", "message": str(exc)})
        else:
            items.append({
                "level": "ok", "item": "models",
                "message": f"{source} 有效：{len(profiles)} 个模型配置，默认 {default_id or '（未设置）'}",
            })
            for profile in profiles:
                runtime = profile.get("runtime") or {}
                if runtime.get("kind") != "command":
                    continue
                pid = profile["id"]
                try:
                    resolved = resolve_runtime(profile, base)
                except (ModelProfileError, OSError) as exc:
                    items.append({
                        "level": "warn", "item": f"model:{pid}",
                        "message": f"运行时配置无法解析：{exc}",
                    })
                    continue
                executable = Path(resolved["argv"][0])
                if not executable.is_file():
                    items.append({
                        "level": "warn", "item": f"model:{pid}",
                        "message": f"找不到模型可执行文件：{executable}",
                    })
                if not Path(resolved["working_dir"]).is_dir():
                    items.append({
                        "level": "warn", "item": f"model:{pid}",
                        "message": f"找不到模型工作目录：{resolved['working_dir']}",
                    })
                # 提示指向明显路径但文件不存在的环境变量（如权重路径）。
                missing_paths = [
                    f"{key}={value}"
                    for key, value in resolved["env"].items()
                    if (key.endswith("_PATH") or key.endswith("_FILE"))
                    and value and not Path(value).exists()
                ]
                if missing_paths:
                    items.append({
                        "level": "warn", "item": f"model:{pid}",
                        "message": "以下模型路径不存在：" + "；".join(missing_paths),
                    })
                elif executable.is_file() and Path(resolved["working_dir"]).is_dir():
                    items.append({"level": "ok", "item": f"model:{pid}", "message": "运行时路径检查通过。"})

    # 3) 运行目录可写性（不存在时创建，因为启动流程本身也会创建）。
    for rel in ("logs", ".local", "dataset/raw", "dataset/samples", "reports"):
        target = base / rel
        try:
            target.mkdir(parents=True, exist_ok=True)
            writable = os.access(target, os.W_OK)
        except OSError as exc:
            items.append({"level": "error", "item": f"目录 {rel}", "message": f"无法创建：{exc}"})
            continue
        if writable:
            items.append({"level": "ok", "item": f"目录 {rel}", "message": "可写。"})
        else:
            items.append({"level": "error", "item": f"目录 {rel}", "message": "不可写。"})

    # 4) WSL / Docker 前置条件。
    if check_wsl:
        _check_wsl(items)

    # 5) 常用服务端口占用情况（仅提示，可能正是本项目已启动的服务）。
    if check_ports:
        console_port = int(os.getenv("CONSOLE_PORT", "8090") or 8090)
        ports = [console_port, 8080, 8081, 8082, 8083, 8084, 8085]
        occupied = [str(port) for port in ports if _is_port_open(port)]
        if occupied:
            items.append({
                "level": "warn", "item": "ports",
                "message": f"以下端口已被占用：{', '.join(occupied)}（若为本项目服务在运行可忽略）。",
            })
        else:
            items.append({"level": "ok", "item": "ports", "message": "控制台与检测网关端口均空闲。"})
    return items


def main(argv: list[str] | None = None) -> int:
    """命令行入口：执行配置自检并输出结果。

    用法：``python -m project_config check [--root PATH] [--json] [--skip-wsl] [--skip-ports]``。
    """
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass
    parser = argparse.ArgumentParser(prog="python -m project_config", description="ARTEX AdvLoop 配置自检")
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check", help="检查 .env、模型配置、目录、WSL/Docker 与端口")
    check.add_argument("--root", default=str(ROOT), help="项目根目录，默认当前仓库")
    check.add_argument("--json", action="store_true", help="以 JSON 输出检查结果")
    check.add_argument("--skip-wsl", action="store_true", help="跳过 WSL/Docker 检查")
    check.add_argument("--skip-ports", action="store_true", help="跳过端口占用检查")
    args = parser.parse_args(argv)

    root = Path(args.root).resolve()
    if args.command == "check":
        load_dotenv(root=root)
        items = check_config(root, check_wsl=not args.skip_wsl, check_ports=not args.skip_ports)
        errors = [entry for entry in items if entry["level"] == "error"]
        warnings = [entry for entry in items if entry["level"] == "warn"]
        if args.json:
            print(json.dumps({
                "root": str(root),
                "ok": not errors,
                "errors": len(errors),
                "warnings": len(warnings),
                "items": items,
            }, ensure_ascii=False, indent=2))
        else:
            labels = {"ok": "OK", "warn": "WARN", "error": "ERROR"}
            for entry in items:
                print(f"[{labels[entry['level']]:5}] {entry['item']}: {entry['message']}")
            print(f"\n配置自检完成：{len(errors)} 个错误，{len(warnings)} 个警告。")
        return 1 if errors else 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
