"""Data-driven runtime controller for model services.

Profiles with ``runtime.kind == "command"`` describe how to launch a local
inference process; everything else is ``external``. The same CLI is used by
start/stop scripts and the dashboard so lifecycle behavior lives in one place.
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

PID_DIR_RELATIVE = Path(".local") / "runtime"
LOG_DIR_RELATIVE = Path("logs") / "runtime"
KILL_WAIT_S = 10.0


def _pid_file(root: Path, profile_id: str) -> Path:
    return root / PID_DIR_RELATIVE / f"{profile_id}.pid.json"


def _is_alive(pid: int) -> bool:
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


def _process_command_line(pid: int) -> str | None:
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
    if len(argv) > 1:
        for token in argv[1:]:
            if not token.startswith("-") and "." in token:
                return token
    return Path(argv[0]).stem


def _owned_by_profile(pid: int, stored: dict) -> bool:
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
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("pid"), int):
        return None
    return data


def runtime_status(profile: dict, root: Path) -> dict:
    runtime = profile.get("runtime") or {"kind": "external"}
    base = {"profile_id": profile["id"], "kind": runtime.get("kind", "external"), "running": False, "pid": None}
    if runtime.get("kind") != "command":
        return base
    stored = _read_pid_file(_pid_file(root, profile["id"]))
    if stored and _owned_by_profile(stored["pid"], stored):
        base.update(running=True, pid=stored["pid"], started_at=stored.get("started_at", ""))
    return base


def _tail(path: Path, lines: int = 20) -> str:
    try:
        content = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    return "\n".join(content[-lines:])


def _probe(profile: dict, threshold: float) -> dict:
    try:
        return probe_profile(profile, threshold=threshold)
    except Exception as exc:  # noqa: BLE001 - reported as readiness failure
        return {"ready": False, "stage": "adapter", "url": profile.get("base_url", ""),
                "message": f"模型适配器探测失败：{exc}"}


def stop_profile(profile: dict, root: Path) -> dict:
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
                os.killpg(os.getpgid(pid), signal.SIGTERM)
            except OSError:
                os.kill(pid, signal.SIGTERM)
    except (OSError, subprocess.SubprocessError) as exc:
        result["message"] = f"停止进程失败：{exc}"
        return result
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
    runtime = profile.get("runtime") or {"kind": "external"}
    result = {
        "profile_id": profile["id"], "kind": runtime.get("kind", "external"),
        "ready": False, "started": False, "pid": None, "message": "", "probe": None,
    }
    if runtime.get("kind") == "external":
        probe = _probe(profile, threshold)
        result.update(ready=bool(probe.get("ready")), probe=probe, message=probe.get("message", ""))
        return result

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
        env = os.environ.copy()
        env.update(resolved["env"])
        creationflags = 0
        popen_kwargs: dict = {}
        if os.name == "nt":
            creationflags = subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            popen_kwargs["start_new_session"] = True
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
    profiles, default_id, _source = load_catalog(profiles_path(root))
    selected_id = profile_id or gateway_settings(root).get("model_id", "")
    return select_profile(profiles, selected_id, default_id)


def _ensure_utf8_stdout() -> None:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass


def main(argv: list[str] | None = None) -> int:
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
                failed = failed or outcome.get("message", "").startswith(("停止", "进程"))
                stopped.append(outcome)
        print(json.dumps({"profiles": stopped}, ensure_ascii=False))
        return 1 if failed else 0
    try:
        profile = _load_profile(root, args.profile)
    except ModelProfileError as exc:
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


if __name__ == "__main__":
    sys.exit(main())
