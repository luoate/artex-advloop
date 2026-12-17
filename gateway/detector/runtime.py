"""基于配置清单的模型服务运行时控制器。

``runtime.kind == "command"`` 的模型配置描述了如何启动本地推理进程；
其余配置为 ``external``（由外部独立管理）。start/stop 脚本与控制面板
共用同一套 CLI，使进程生命周期管理逻辑集中在一处。

支持的子命令：
    start [profile]    启动或探测模型服务，等待健康检查通过；
    stop [profile]     停止指定模型服务的本地进程；
    status [profile]   查询运行状态并执行一次探测；
    stop-all           停止清单中所有 command 型本地模型进程。

退出码约定：0 成功/就绪；1 启动/停止失败或未就绪；2 配置加载错误。
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from gateway.detector.adapters import probe_profile
from gateway.detector.profiles import (
    ModelProfileError,
    ROOT,
    load_catalog,
    profiles_path,
    resolve_runtime,
    select_profile,
)
from gateway.detector.settings import gateway_settings

# PID 记录文件目录（相对项目根目录）：.local/runtime/<profile_id>.pid.json。
PID_DIR_RELATIVE = Path(".local") / "runtime"
# 进程标准输出/错误日志目录（相对项目根目录）：logs/runtime/<profile_id>.{out,err}.log。
LOG_DIR_RELATIVE = Path("logs") / "runtime"
# 发送停止信号后等待进程退出的最长时间（秒）。
KILL_WAIT_S = 10.0


def _pid_file(root: Path, profile_id: str) -> Path:
    """返回指定模型配置的 PID 记录文件路径。"""
    return root / PID_DIR_RELATIVE / f"{profile_id}.pid.json"


def _is_alive(pid: int) -> bool:
    """判断给定 PID 的进程是否仍在运行。

    参数：
        pid: 进程 ID；非正数直接视为不存活。

    返回：
        进程存活返回 True，否则 False。

    实现差异：
        - Windows：调用 kernel32.OpenProcess 获取进程句柄（0x1000 为
          PROCESS_QUERY_LIMITED_INFORMATION），再用 GetExitCodeProcess 判断
          退出码是否等于 259（STILL_ACTIVE）。无法打开句柄说明进程不存在。
        - POSIX：使用 ``os.kill(pid, 0)`` 发送空信号探测进程是否存在，
          抛出 OSError（如 ESRCH/EPERM）时返回 False。
    """
    if pid <= 0:
        return False
    if os.name == "nt":
        import ctypes

        kernel32 = ctypes.windll.kernel32
        # 0x1000 = PROCESS_QUERY_LIMITED_INFORMATION，仅需查询权限。
        handle = kernel32.OpenProcess(0x1000, False, pid)
        if not handle:
            return False
        try:
            code = ctypes.c_ulong()
            ok = kernel32.GetExitCodeProcess(handle, ctypes.byref(code))
            # 259 = STILL_ACTIVE，表示进程尚未退出。
            return bool(ok) and code.value == 259
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    # Linux 上已退出但尚未被父进程回收的进程处于僵尸状态，kill(pid, 0) 仍会成功；
    # 读取 /proc/<pid>/stat 的状态字段，把 Z（僵尸）与 X（已死亡）视为不存活。
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return True
    # comm 字段可能包含空格与括号，因此从最后一个 ')' 之后读取状态字符。
    tail = stat.rsplit(")", 1)[-1].split()
    return not (tail and tail[0] in ("Z", "X"))


def _process_command_line(pid: int) -> str | None:
    """获取指定 PID 进程的命令行字符串，用于校验 PID 是否被系统复用。

    参数：
        pid: 进程 ID。

    返回：
        命令行文本；无法获取时返回 None。

    实现差异：
        - POSIX：读取 /proc/<pid>/cmdline（以 NUL 分隔参数），替换为空格后解码；
        - Windows：调用 PowerShell 的 Get-CimInstance Win32_Process 查询 CommandLine。
    """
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
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    text = result.stdout.strip()
    return text if result.returncode == 0 and text else None


def _marker(argv: list[str]) -> str:
    """从启动参数中提取用于匹配命令行进程的标记字符串。

    优先选择第一个不以 ``-`` 开头且包含 ``.`` 的参数（通常是脚本文件名，
    如 ``model_service/http_api.py``），否则回退到可执行文件名（不含扩展名）。

    参数：
        argv: 启动命令行参数列表（非空）。

    返回：
        用于在进程命令行中做包含匹配的标记字符串。
    """
    if len(argv) > 1:
        for token in argv[1:]:
            if not token.startswith("-") and "." in token:
                return token
    return Path(argv[0]).stem


def _owned_by_profile(pid: int, stored: dict) -> bool:
    """校验 PID 文件中记录的进程是否仍然属于该模型配置。

    用于防止 PID 被操作系统复用后误杀其他进程（例如停止时杀掉无关进程）。

    参数：
        pid: PID 文件中记录的进程 ID。
        stored: PID 文件内容字典，可包含 ``argv`` 列表。

    返回：
        进程存活且（在可获取命令行时）命令行包含预期标记时返回 True。
        若命令行无法获取，则保守地认为归属仍然有效。
    """
    if not _is_alive(pid):
        return False
    argv = stored.get("argv") if isinstance(stored.get("argv"), list) else []
    if not argv:
        return True
    command_line = _process_command_line(pid)
    if not command_line:
        return True
    return _marker(argv).lower() in command_line.lower()


def _read_pid_file(path: Path) -> dict | None:
    """读取并校验 PID 文件内容。

    参数：
        path: PID 文件路径。

    返回：
        包含整数 ``pid`` 字段的字典；文件不存在、无法解析或结构不符时返回 None。
    """
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("pid"), int):
        return None
    return data


def runtime_status(profile: dict, root: Path) -> dict:
    """查询指定模型配置的运行时状态。

    参数：
        profile: 模型配置字典。
        root: 项目根目录（用于定位 PID 文件）。

    返回：
        字典，包含 ``profile_id``、``kind``、``running``、``pid``；
        若为运行中的 command 型进程，还包含 ``started_at``。
        external 类型始终返回 running=False。
    """
    runtime = profile.get("runtime") or {"kind": "external"}
    base = {"profile_id": profile["id"], "kind": runtime.get("kind", "external"), "running": False, "pid": None}
    if runtime.get("kind") != "command":
        return base
    stored = _read_pid_file(_pid_file(root, profile["id"]))
    # 只有当进程仍存活且命令行归属校验通过时才报告 running。
    if stored and _owned_by_profile(stored["pid"], stored):
        base.update(running=True, pid=stored["pid"], started_at=stored.get("started_at", ""))
    return base


def _tail(path: Path, lines: int = 20) -> str:
    """读取日志文件的最后若干行（默认 20 行），文件不存在或不可读时返回空串。"""
    try:
        content = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    return "\n".join(content[-lines:])


def _probe(profile: dict, threshold: float) -> dict:
    """对模型配置执行一次适配器探测，并将异常转换为统一失败结构。

    参数：
        profile: 模型配置字典。
        threshold: 探测推理时使用的判定阈值。

    返回：
        probe_profile 的结果字典；若抛出任意异常，返回
        ``{"ready": False, "stage": "adapter", "url": ..., "message": ...}``。
    """
    try:
        return probe_profile(profile, threshold=threshold)
    except Exception as exc:  # noqa: BLE001 - 异常作为就绪检查失败信息返回
        return {"ready": False, "stage": "adapter", "url": profile.get("base_url", ""),
                "message": f"模型适配器探测失败：{exc}"}


def stop_profile(profile: dict, root: Path) -> dict:
    """停止指定 command 型模型配置对应的本地进程。

    处理流程：
        1. external 类型直接返回「无需停止」；
        2. 读取 PID 文件，不存在则提示没有运行记录；
        3. 校验进程归属，进程已退出则清理 PID 文件；
        4. Windows 使用 ``taskkill /T /F`` 连同子进程树强制结束；
           POSIX 优先向进程组发送 SIGTERM，失败则向单个进程发送 SIGTERM；
        5. 最多等待 ``KILL_WAIT_S`` 秒（每 0.2 秒轮询）确认进程退出；
        6. 成功退出后删除 PID 文件。

    参数：
        profile: 模型配置字典。
        root: 项目根目录。

    返回：
        结果字典：profile_id、kind、stopped、message；
        成功停止时还包含 pid。
    """
    runtime = profile.get("runtime") or {"kind": "external"}
    result = {"profile_id": profile["id"], "kind": runtime.get("kind", "external"), "stopped": False, "message": ""}
    if runtime.get("kind") != "command":
        result["message"] = "外部服务，无需停止。"
        return result
    pid_path = _pid_file(root, profile["id"])
    stored = _read_pid_file(pid_path)
    if stored is None:
        result["message"] = "没有运行中的本地进程记录。"
        return result
    pid = stored["pid"]
    # 进程已退出或 PID 已被其他进程复用时，只清理过期 PID 文件，不发送信号。
    if not _owned_by_profile(pid, stored):
        pid_path.unlink(missing_ok=True)
        result["message"] = "记录的进程已退出，已清理 PID 文件。"
        return result
    try:
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/PID", str(pid), "/T", "/F"],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15, check=False,
            )
        else:
            try:
                # 子进程以 start_new_session 启动，此处按进程组终止可一并结束其子进程。
                os.killpg(os.getpgid(pid), signal.SIGTERM)
            except OSError:
                os.kill(pid, signal.SIGTERM)
    except (OSError, subprocess.SubprocessError) as exc:
        result["message"] = f"停止进程失败：{exc}"
        return result
    # 轮询等待进程退出，超时前每 0.2 秒检查一次。
    deadline = time.monotonic() + KILL_WAIT_S
    while time.monotonic() < deadline and _is_alive(pid):
        time.sleep(0.2)
    if _is_alive(pid):
        result["message"] = f"进程 {pid} 未能在 {int(KILL_WAIT_S)} 秒内退出。"
        return result
    pid_path.unlink(missing_ok=True)
    result.update(stopped=True, pid=pid, message="已停止本地模型进程。")
    return result


def start_profile(profile: dict, root: Path, *, threshold: float = 0.5, force: bool = False) -> dict:
    """启动（或确认已启动）指定模型配置对应的服务并等待其就绪。

    处理流程：
        1. external 类型：仅执行一次探测并返回结果；
        2. command 类型：先探测，若已就绪直接返回（记录已有 PID）；
        3. 若 PID 记录显示进程仍在运行则复用它，否则校验可执行文件与工作目录后启动新进程：
           - 标准输出/错误分别追加写入 logs/runtime/<id>.out.log / .err.log；
           - 环境变量继承当前进程并叠加配置中的 runtime.env；
           - Windows 使用 CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP，
             POSIX 使用 start_new_session 使子进程独立成组；
           - 启动后将 pid/argv/cwd/started_at 写入 PID 文件；
        4. 在 health_timeout_s 内每秒轮询探测：
           - 若新进程提前退出，清理 PID 文件并附带 stderr 末尾内容返回失败；
           - 探测就绪则返回成功；
        5. 超时仍未就绪时返回失败并附带最后一次探测信息。

    参数：
        profile: 模型配置字典。
        root: 项目根目录。
        threshold: 探测推理使用的阈值。
        force: 保留参数（当前实现未使用），用于接口兼容。

    返回：
        结果字典，包含 profile_id、kind、ready、started、pid、message、probe。

    副作用：
        可能启动子进程、创建日志目录与 PID 文件、删除过期 PID 文件。
    """
    runtime = profile.get("runtime") or {"kind": "external"}
    result = {
        "profile_id": profile["id"], "kind": runtime.get("kind", "external"),
        "ready": False, "started": False, "pid": None, "message": "", "probe": None,
    }
    if runtime.get("kind") == "external":
        probe = _probe(profile, threshold)
        result.update(ready=bool(probe.get("ready")), probe=probe, message=probe.get("message", ""))
        return result

    # 先探测：服务可能已经由其他途径启动，避免重复拉起进程。
    probe = _probe(profile, threshold)
    if probe.get("ready"):
        status = runtime_status(profile, root)
        result.update(ready=True, pid=status.get("pid"), probe=probe, message="模型服务已在运行。")
        return result

    resolved = resolve_runtime(profile, root)
    argv, working_dir = resolved["argv"], Path(resolved["working_dir"])
    status = runtime_status(profile, root)
    pid = None
    started_process = None
    if status["running"]:
        pid = status["pid"]
    else:
        # 启动前检查可执行文件与工作目录是否存在，尽早给出明确错误。
        if not Path(argv[0]).is_file():
            result["message"] = f"找不到模型可执行文件：{argv[0]}"
            return result
        if not working_dir.is_dir():
            result["message"] = f"找不到模型工作目录：{working_dir}"
            return result
        log_dir = root / LOG_DIR_RELATIVE
        log_dir.mkdir(parents=True, exist_ok=True)
        stdout_path = log_dir / f"{profile['id']}.out.log"
        stderr_path = log_dir / f"{profile['id']}.err.log"
        # 继承当前环境变量并用配置中的 env 覆盖/补充。
        env = os.environ.copy()
        env.update(resolved["env"])
        creationflags = 0
        popen_kwargs: dict = {}
        if os.name == "nt":
            # Windows：不弹控制台窗口，并放入新进程组便于整组停止。
            creationflags = subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            # POSIX：新建会话，使子进程成为独立进程组组长（配合 stop 的 killpg）。
            popen_kwargs["start_new_session"] = True
        # 日志以追加二进制模式打开；stdin 重定向到 DEVNULL 避免子进程等待输入。
        with stdout_path.open("ab") as stdout, stderr_path.open("ab") as stderr:
            try:
                started_process = subprocess.Popen(
                    argv, cwd=working_dir, env=env, stdin=subprocess.DEVNULL,
                    stdout=stdout, stderr=stderr, creationflags=creationflags, **popen_kwargs,
                )
            except OSError as exc:
                result["message"] = f"启动模型进程失败：{exc}"
                return result
        pid = started_process.pid
        pid_path = _pid_file(root, profile["id"])
        pid_path.parent.mkdir(parents=True, exist_ok=True)
        pid_path.write_text(json.dumps({
            "pid": pid,
            "argv": argv,
            "cwd": str(working_dir),
            "started_at": datetime.now(timezone.utc).isoformat(),
        }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        result.update(started=True, pid=pid)

    # 在健康检查超时时间内轮询探测；若刚启动的进程已退出则立即失败。
    deadline = time.monotonic() + float(resolved["health_timeout_s"])
    while time.monotonic() < deadline:
        if started_process is not None and started_process.poll() is not None:
            _pid_file(root, profile["id"]).unlink(missing_ok=True)
            stderr_path = root / LOG_DIR_RELATIVE / f"{profile['id']}.err.log"
            tail = _tail(stderr_path)
            result.update(ready=False, pid=None, started=False,
                          message="模型进程启动后立即退出。" + (f" 错误输出：{tail}" if tail else ""))
            return result
        probe = _probe(profile, threshold)
        if probe.get("ready"):
            result.update(ready=True, probe=probe, message="模型服务健康检查通过。")
            return result
        time.sleep(1.0)
    result.update(probe=probe, message=f"等待模型服务就绪超时（{int(resolved['health_timeout_s'])} 秒）：{probe.get('message', '')}")
    return result


def _load_profile(root: Path, profile_id: str = "") -> dict:
    """加载并选择要操作的模型配置。

    选择优先级：
        1. 命令行显式传入的 profile_id；
        2. 否则使用本地设置文件中的 ``model_id``；
        3. 再否则回退到清单中的 default_profile / 首项（由 select_profile 处理）。

    参数：
        root: 项目根目录。
        profile_id: 命令行指定的模型 id，可为空。

    返回：
        选中的模型配置字典。

    异常：
        ModelProfileError: 清单读取/校验失败或指定模型不存在。
    """
    profiles, default_id, _source = load_catalog(profiles_path(root))
    selected_id = profile_id or gateway_settings(root).get("model_id", "")
    return select_profile(profiles, selected_id, default_id)


def _ensure_utf8_stdout() -> None:
    """尽力将标准输出重新配置为 UTF-8 编码。

    原因：控制面板/脚本会以 JSON（含中文消息）读取本模块 CLI 的输出；
    Windows 控制台默认编码（如 cp936）可能导致中文乱码或编码异常。
    在不可重配置的流（如被替换的 StringIO）或已关闭流上静默忽略错误。
    """
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass


def main(argv: list[str] | None = None) -> int:
    """运行时控制器 CLI 主入口。

    参数：
        argv: 命令行参数列表；None 时使用 sys.argv[1:]。

    命令行为：
        stop-all: 停止所有 command 型配置，输出 ``{"profiles": [...]}``；
                  任一进程停止失败（消息以「停止」或「进程」开头）则返回 1。
        start [profile]: 启动并探测，输出结果（附加 runtime 状态）；
                  就绪返回 0，否则返回 1。
        stop [profile]: 停止指定配置；失败返回 1。
        status [profile]: 输出 runtime_status 与 probe 结果；就绪返回 0。

    返回：
        进程退出码（0/1/2）。
    """
    _ensure_utf8_stdout()
    parser = argparse.ArgumentParser(prog="python -m gateway.detector.runtime", description="Model service runtime controller")
    parser.add_argument("command", choices=("start", "stop", "status", "stop-all"))
    parser.add_argument("profile", nargs="?", default="")
    parser.add_argument("--root", default=str(ROOT))
    parser.add_argument("--threshold", type=float, default=0.5)
    args = parser.parse_args(argv)
    root = Path(args.root).resolve()

    if args.command == "stop-all":
        profiles, _default, _source = load_catalog(profiles_path(root))
        stopped = []
        failed = False
        for profile in profiles:
            if (profile.get("runtime") or {}).get("kind") == "command":
                outcome = stop_profile(profile, root)
                # 通过消息前缀判定是否发生停止失败，汇总到退出码。
                failed = failed or outcome.get("message", "").startswith(("停止", "进程"))
                stopped.append(outcome)
        print(json.dumps({"profiles": stopped}, ensure_ascii=False))
        return 1 if failed else 0
    try:
        profile = _load_profile(root, args.profile)
    except ModelProfileError as exc:
        # 配置错误使用独立退出码 2，并以 JSON 输出错误信息。
        print(json.dumps({"error": str(exc)}, ensure_ascii=False))
        return 2
    if args.command == "start":
        outcome = start_profile(profile, root, threshold=args.threshold)
        outcome["runtime"] = runtime_status(profile, root)
        print(json.dumps(outcome, ensure_ascii=False))
        return 0 if outcome["ready"] else 1
    if args.command == "stop":
        outcome = stop_profile(profile, root)
        print(json.dumps(outcome, ensure_ascii=False))
        failed = outcome.get("message", "").startswith(("停止", "进程"))
        return 1 if failed else 0
    probe = _probe(profile, args.threshold)
    print(json.dumps({**runtime_status(profile, root), "probe": probe}, ensure_ascii=False))
    return 0 if probe.get("ready") else 1


# 直接执行 ``python -m gateway.detector.runtime`` 时运行 CLI，并以返回值作为退出码。
if __name__ == "__main__":
    sys.exit(main())
