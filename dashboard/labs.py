from __future__ import annotations

import json
import os
import subprocess
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

import httpx

WSL_DISTRO = os.getenv("WSL_DISTRO", "DockerEngine")
LABS_ROOT = Path(__file__).resolve().parent.parent / "labs"
# Source of truth for every lab (integrated + candidate). Runtime availability
# is determined by health checks; campaigns start the selected lab on demand.
CATALOG_PATH = Path(os.getenv("LABS_CATALOG", str(LABS_ROOT / "catalog.json")))
# Legacy enable/disable overrides are retained for older API clients only.
OVERRIDE_PATH = Path(os.getenv("LABS_OVERRIDE", str(LABS_ROOT.parent / ".local" / "labs.json")))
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
    entry_url: str = ""
    reset_cmd: str = ""
    enabled: bool = True
    status: str = "integrated"    # "integrated" | "candidate"
    language: str = ""
    framework: str = ""
    database: str = ""
    scenarios: tuple[str, ...] = ()
    gateway_port: int | None = None
    upstream: str = ""
    truth: str = ""
    setup: str = ""
    docs: str = ""
    priority: int | None = None


def _wsl_script(script: str) -> list[str]:
    return ["wsl", "-d", WSL_DISTRO, "-e", "bash", "-lc", script]


def _wsl_root() -> str:
    """Repo root as seen from inside WSL (C:\\Users\\... -> /mnt/c/Users/...)."""
    root = LABS_ROOT.parent
    drive = root.drive.rstrip(":").lower()
    if not drive:
        return str(root).replace("\\", "/")
    rest = str(root)[len(root.drive):].replace("\\", "/").lstrip("/")
    return f"/mnt/{drive}/{rest}"


def _substitute(value: str) -> str:
    return value.replace("{wsl_root}", _wsl_root())


def _parse_env_set(name: str) -> set[str]:
    return {item.strip() for item in os.getenv(name, "").split(",") if item.strip()}


def _read_overrides() -> dict[str, bool]:
    try:
        data = json.loads(OVERRIDE_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    enabled = data.get("enabled") if isinstance(data, dict) else None
    if not isinstance(enabled, dict):
        return {}
    return {str(key): bool(value) for key, value in enabled.items()}


def _write_overrides(overrides: dict[str, bool]) -> None:
    OVERRIDE_PATH.parent.mkdir(parents=True, exist_ok=True)
    pending = OVERRIDE_PATH.with_suffix(".json.tmp")
    pending.write_text(json.dumps({"enabled": overrides}, ensure_ascii=False, indent=2) + "\n",
                       encoding="utf-8")
    pending.replace(OVERRIDE_PATH)


def _read_catalog() -> dict[str, dict]:
    try:
        data = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    labs = data.get("labs") if isinstance(data, dict) else None
    return labs if isinstance(labs, dict) else {}


def _resolve_enabled(lab_id: str, default: bool, overrides: dict[str, bool],
                     env_on: set[str], env_off: set[str]) -> bool:
    # Precedence: explicit environment (session only) > local override > catalog.
    if lab_id in env_off:
        return False
    if lab_id in env_on:
        return True
    if lab_id in overrides:
        return overrides[lab_id]
    return bool(default)


def _spec_from_entry(lab_id: str, raw: dict, enabled: bool) -> LabSpec:
    scenarios = raw.get("scenarios") or []
    port = raw.get("gateway_port")
    return LabSpec(
        lab_id=lab_id,
        name=str(raw.get("name") or lab_id),
        kind=str(raw.get("kind") or "native"),
        health_url=str(raw.get("health_url") or ""),
        start_cmd=_substitute(str(raw.get("start_cmd") or "")),
        stop_cmd=_substitute(str(raw.get("stop_cmd") or "")),
        notes=str(raw.get("notes") or ""),
        entry_url=str(raw.get("entry_url") or raw.get("health_url") or raw.get("upstream") or ""),
        reset_cmd=_substitute(str(raw.get("reset_cmd") or "")),
        enabled=enabled,
        status=str(raw.get("status") or ("integrated" if raw.get("start_cmd") else "candidate")),
        language=str(raw.get("language") or ""),
        framework=str(raw.get("framework") or ""),
        database=str(raw.get("database") or ""),
        scenarios=tuple(str(item) for item in scenarios if isinstance(item, str)),
        gateway_port=port if type(port) is int else None,
        upstream=str(raw.get("upstream") or ""),
        truth=str(raw.get("truth") or ""),
        setup=str(raw.get("setup") or ""),
        docs=str(raw.get("docs") or ""),
        priority=raw.get("priority") if type(raw.get("priority")) is int else None,
    )


def reload() -> None:
    """(Re)load the catalog and its runtime overrides into module globals."""
    global CATALOG, LABS
    overrides = _read_overrides()
    env_on, env_off = _parse_env_set("LABS_ENABLED"), _parse_env_set("LABS_DISABLED")
    catalog: dict[str, LabSpec] = {}
    for lab_id, raw in _read_catalog().items():
        if not isinstance(raw, dict):
            continue
        enabled = _resolve_enabled(lab_id, raw.get("enabled", False), overrides, env_on, env_off)
        catalog[str(lab_id)] = _spec_from_entry(str(lab_id), raw, enabled)
    CATALOG = catalog
    LABS = {lab_id: spec for lab_id, spec in catalog.items() if spec.enabled}


CATALOG: dict[str, LabSpec] = {}
LABS: dict[str, LabSpec] = {}
reload()


def get(lab_id: str) -> LabSpec | None:
    """Enabled lab only."""
    return LABS.get(lab_id)


def list_catalog(active_lab_id: str | None = None) -> list[dict]:
    """Every catalog entry with its current health and available operations."""
    probe_specs = {
        lab_id: spec for lab_id, spec in CATALOG.items()
        if spec.status == "integrated" and spec.health_url
    }
    health_by_id = {}
    with ThreadPoolExecutor(max_workers=max(1, len(probe_specs))) as executor:
        futures = {
            lab_id: executor.submit(health, spec, 1.0)
            for lab_id, spec in probe_specs.items()
        }
        for lab_id, future in futures.items():
            try:
                health_by_id[lab_id] = future.result()
            except Exception:
                health_by_id[lab_id] = {"ok": False, "status": 0}

    output = []
    for lab_id, spec in CATALOG.items():
        state = state_of(spec, probe=False)
        if lab_id in health_by_id:
            state.update({"running": health_by_id[lab_id]["ok"], "status": health_by_id[lab_id]["status"]})
        state.update({
            "enabled": spec.enabled,
            "catalog_status": spec.status,
            "can_run": bool(spec.start_cmd and spec.stop_cmd),
            "can_reset": bool(spec.reset_cmd),
            "language": spec.language,
            "framework": spec.framework,
            "database": spec.database,
            "scenarios": list(spec.scenarios),
            "gateway_port": spec.gateway_port,
            "upstream": spec.upstream,
            "truth": spec.truth,
            "setup": spec.setup,
            "docs": spec.docs,
            "priority": spec.priority,
        })
        output.append(state)
    return output


def set_enabled(lab_id: str, enabled: bool) -> dict:
    catalog = _read_catalog()
    if lab_id not in catalog:
        return {"ok": False, "error": "未知靶场"}
    overrides = _read_overrides()
    default_enabled = bool(catalog[lab_id].get("enabled", False))
    if bool(enabled) == default_enabled:
        overrides.pop(lab_id, None)
    else:
        overrides[lab_id] = bool(enabled)
    if overrides:
        _write_overrides(overrides)
    else:
        OVERRIDE_PATH.unlink(missing_ok=True)
    reload()
    return {"ok": True, "lab_id": lab_id, "enabled": bool(enabled),
            "running": lab_id in LABS and health(LABS[lab_id])["ok"] if lab_id in LABS else False}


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
    if not spec.health_url:
        return {"ok": False, "status": 0}
    try:
        with httpx.Client(timeout=timeout_s, trust_env=False) as client:
            response = client.get(spec.health_url)
            return {"ok": response.status_code < 500, "status": response.status_code}
    except httpx.HTTPError:
        return {"ok": False, "status": 0}


def state_of(spec: LabSpec, *, probe: bool = True) -> dict:
    health_result = health(spec) if probe else {"ok": False, "status": 0}
    return {
        "lab_id": spec.lab_id,
        "name": spec.name,
        "kind": spec.kind,
        "notes": spec.notes,
        "health_url": spec.health_url,
        "entry_url": spec.entry_url,
        "running": health_result["ok"],
        "status": health_result["status"],
    }


def list_states() -> list[dict]:
    """Enabled labs only; candidates stay hidden until switched on."""
    return [state_of(spec) for spec in LABS.values()]


def start(lab_id: str) -> dict:
    spec = CATALOG.get(lab_id)
    if spec is None:
        return {"ok": False, "error": "未知靶场"}
    if not spec.enabled:
        return {"ok": False, "error": "该靶场未启用；请先在「环境与设置」启用"}
    if not spec.start_cmd:
        return {"ok": False, "error": "该靶场尚未接入部署脚本"}
    if health(spec)["ok"]:
        return {"ok": True, "already_running": True, "message": "已在运行"}
    result = _run(spec.start_cmd, timeout=300)
    result["lab_id"] = lab_id
    result["running"] = health(spec)["ok"]
    return result


def stop(lab_id: str) -> dict:
    spec = CATALOG.get(lab_id)
    if spec is None:
        return {"ok": False, "error": "未知靶场"}
    if not spec.stop_cmd:
        return {"ok": False, "error": "该靶场尚未接入停用脚本"}
    result = _run(spec.stop_cmd, timeout=120)
    result["lab_id"] = lab_id
    result["running"] = health(spec)["ok"]
    return result


def start_for_experiment(lab_id: str) -> dict:
    """Start a catalog lab for a campaign without persisting it as enabled."""
    spec = CATALOG.get(lab_id)
    if spec is None:
        return {"ok": False, "error": "未知靶场", "lab_id": lab_id, "running": False}
    if spec.status != "integrated" or not spec.start_cmd or not spec.stop_cmd:
        return {"ok": False, "error": "该靶场尚未接入完整的启动与停止流程", "lab_id": lab_id, "running": False}
    if spec.health_url and health(spec)["ok"]:
        return {"ok": True, "already_running": True, "lab_id": lab_id, "running": True}
    result = _run(spec.start_cmd, timeout=300)
    result.update({"lab_id": lab_id, "running": health(spec)["ok"] if spec.health_url else result.get("ok", False)})
    if result.get("ok") and not result["running"]:
        result["ok"] = False
        result["error"] = "启动命令已结束，但靶场健康检查未通过"
    return result


def stop_for_experiment(lab_id: str) -> dict:
    """Stop a campaign lab even when it is disabled in the persistent catalog."""
    spec = CATALOG.get(lab_id)
    if spec is None:
        return {"ok": False, "error": "未知靶场", "lab_id": lab_id, "running": False}
    if not spec.stop_cmd:
        return {"ok": False, "error": "该靶场尚未接入停用脚本", "lab_id": lab_id, "running": False}
    result = _run(spec.stop_cmd, timeout=120)
    result["lab_id"] = lab_id
    result["running"] = health(spec)["ok"] if spec.health_url else False
    return result


def reset(lab_id: str) -> dict:
    """Restore a lab's seeded state and leave its service running."""
    spec = CATALOG.get(lab_id)
    if spec is None:
        return {"ok": False, "error": "未知靶场", "lab_id": lab_id, "running": False}
    if spec.status != "integrated" or not spec.reset_cmd or not spec.start_cmd or not spec.stop_cmd:
        return {"ok": False, "error": "该靶场尚未接入重置流程", "lab_id": lab_id, "running": False}

    if spec.health_url and health(spec)["ok"]:
        stopped = _run(spec.stop_cmd, timeout=120)
        if health(spec)["ok"]:
            return {"ok": False, "error": stopped.get("error") or "停止靶场失败，未执行重置", "lab_id": lab_id, "running": True}

    result = _run(spec.reset_cmd, timeout=600)
    result["lab_id"] = lab_id
    result["running"] = health(spec)["ok"] if spec.health_url else False
    if result.get("ok") and not result["running"]:
        result["ok"] = False
        result["error"] = "重置命令已结束，但靶场健康检查未通过"
    return result
