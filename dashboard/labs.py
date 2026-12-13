from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path

import httpx

WSL_DISTRO = os.getenv("WSL_DISTRO", "DockerEngine")
LABS_ROOT = Path(__file__).resolve().parent.parent / "labs"
# Running the setup script on demand needs WSL sudo. This account is passwordless
# for root; override with LAB_SUDO="" if you run as root already.
LAB_SUDO = os.getenv("LAB_SUDO", "sudo -n")


@dataclass(frozen=True)
class LabSpec:
    lab_id: str
    name: str
    kind: str                     # "native" | "docker"
    health_url: str
    start_cmd: str                # executed inside WSL bash
    stop_cmd: str
    notes: str = ""


def _wsl_script(script: str) -> list[str]:
    return ["wsl", "-d", WSL_DISTRO, "-e", "bash", "-lc", script]


LABS: dict[str, LabSpec] = {
    "sqli-labs": LabSpec(
        lab_id="sqli-labs",
        name="SQLi-Labs",
        kind="native",
        health_url="http://127.0.0.1:18080/Less-1/?id=1",
        start_cmd=(
            f"bash /mnt/c/Users/admin/Desktop/artex-advloop/scripts/setup-sqli-labs-native.sh"
        ),
        stop_cmd="pkill -f 'php -S 0.0.0.0:18080' ; service mariadb stop",
        notes="PHP 8 + MariaDB，general_log 真值埋点",
    ),
    "dvna": LabSpec(
        lab_id="dvna",
        name="DVNA",
        kind="native",
        health_url="http://127.0.0.1:18082/login",
        start_cmd=(
            "bash /mnt/c/Users/admin/Desktop/artex-advloop/scripts/setup-dvna-native.sh"
        ),
        stop_cmd="pkill -f 'node -r ./gt-prepend.js server.js'",
        notes="Node + MariaDB，JSON body 注入，复用 general_log 真值链",
    ),
    "dvwa": LabSpec(
        lab_id="dvwa",
        name="DVWA",
        kind="native",
        health_url="http://127.0.0.1:18081/login.php",
        start_cmd=(
            "bash /mnt/c/Users/admin/Desktop/artex-advloop/scripts/setup-dvwa-native.sh low"
        ),
        stop_cmd="pkill -f '[p]hp -S 0.0.0.0:18081'",
        notes="PHP + MariaDB，low/medium/high 难度，过滤绕过样本",
    ),
}


def _run(script: str, timeout: int = 180) -> dict:
    """Run a shell script in the WSL distro that hosts Docker/the lab."""
    command = script
    if LAB_SUDO and not script.startswith("cd "):
        command = f"{LAB_SUDO} bash -lc {_quote(script)}"
    try:
        result = subprocess.run(
            _wsl_script(command),
            capture_output=True,
            text=True,
            # Chinese Windows defaults to GBK; WSL output is UTF-8 and must not
            # be decoded with the locale codec or the reader thread dies.
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"超时（{timeout}s）", "output": ""}
    except OSError as exc:
        return {"ok": False, "error": str(exc), "output": ""}
    output = (result.stdout or "") + (result.stderr or "")
    return {"ok": result.returncode == 0, "error": "" if result.returncode == 0 else output[-800:], "output": output[-4000:]}


def _quote(value: str) -> str:
    return "'" + value.replace("'", "'\"'\"'") + "'"


def health(spec: LabSpec, timeout_s: float = 3.0) -> dict:
    try:
        with httpx.Client(timeout=timeout_s, trust_env=False) as client:
            response = client.get(spec.health_url)
            return {"ok": response.status_code < 500, "status": response.status_code}
    except httpx.HTTPError:
        return {"ok": False, "status": 0}


def state_of(spec: LabSpec) -> dict:
    health_result = health(spec)
    return {
        "lab_id": spec.lab_id,
        "name": spec.name,
        "kind": spec.kind,
        "notes": spec.notes,
        "health_url": spec.health_url,
        "running": health_result["ok"],
        "status": health_result["status"],
    }


def list_states() -> list[dict]:
    return [state_of(spec) for spec in LABS.values()]


def start(lab_id: str) -> dict:
    spec = LABS.get(lab_id)
    if spec is None:
        return {"ok": False, "error": "未知靶场"}
    if health(spec)["ok"]:
        return {"ok": True, "already_running": True, "message": "已在运行"}
    result = _run(spec.start_cmd, timeout=300)
    result["lab_id"] = lab_id
    result["running"] = health(spec)["ok"]
    return result


def stop(lab_id: str) -> dict:
    spec = LABS.get(lab_id)
    if spec is None:
        return {"ok": False, "error": "未知靶场"}
    result = _run(spec.stop_cmd, timeout=120)
    result["lab_id"] = lab_id
    result["running"] = health(spec)["ok"]
    return result
