"""Campaign-stage summaries and task-level metering snapshots."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

PHASES = (
    ("prepare", "实验准备"),
    ("baseline", "基线采集"),
    ("task", "任务执行"),
    ("capture", "网关录制"),
    ("archive", "评估归档"),
)
STAGE_PHASE = {
    "created": "prepare", "baseline": "baseline", "running": "task",
    "collecting": "capture", "evaluating": "archive",
}
TOKEN_FIELDS = ("input_tokens", "output_tokens", "cache_read_tokens", "cache_write_tokens")


def _count(value) -> int | None:
    return value if type(value) is int and 0 <= value <= 2**53 - 1 else None


def _timestamp(value) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed.isoformat() if parsed.tzinfo else None


def _origin(value) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = urlsplit(value)
        host, port = parsed.hostname, parsed.port
    except ValueError:
        return None
    if parsed.scheme not in ("http", "https") or not host:
        return None
    host = f"[{host}]" if ":" in host else host
    return f"{parsed.scheme}://{host}" + (f":{port}" if port is not None else "")


def task_id_for(campaign: dict) -> str | None:
    value = campaign.get("task_id")
    if isinstance(value, str) and value.isascii() and value.isdecimal() and 1 <= len(value) <= 19:
        return value
    return None


def _phase_times(campaign: dict) -> dict[str, str]:
    times = {}
    markers = {
        "采集基线": "baseline",
        "ARTEX 任务已创建:": "task",
        "评估完成:": "archive",
        "模拟评估完成:": "archive",
    }
    for entry in campaign.get("log") or []:
        if not isinstance(entry, str):
            continue
        stamp, _, message = entry.partition(" ")
        if observed := _timestamp(stamp):
            for prefix, phase in markers.items():
                if message.startswith(prefix):
                    times.setdefault(phase, observed)
    return times


def campaign_overview(campaign: dict, lab: str | None, usage_path: Path) -> dict:
    stage = campaign.get("stage")
    task_id = task_id_for(campaign)
    times = _phase_times(campaign)
    if started_at := _timestamp(campaign.get("started_at")):
        times["prepare"] = started_at
    if stage == "done" and (finished_at := _timestamp(campaign.get("finished_at"))):
        times["archive"] = finished_at

    captures = _count(campaign.get("records_captured"))
    samples = _count(campaign.get("samples"))
    confirmed = set(times)
    if campaign.get("baselines"):
        confirmed.add("baseline")
    if task_id or (campaign.get("mode") == "simulated" and captures):
        confirmed.add("task")
    if captures:
        confirmed.add("capture")
    if stage == "done":
        confirmed.add("archive")

    return {
        "campaign_id": campaign["campaign_id"],
        "task_id": task_id,
        "lab": lab,
        "target_origin": _origin(campaign.get("target")),
        "mode": campaign.get("mode") if campaign.get("mode") in ("live", "simulated") else None,
        "requests": captures,
        "samples": samples,
        "phases": [
            {
                "label": title,
                "state": "current" if STAGE_PHASE.get(stage) == key else
                "observed" if key in confirmed else "unknown",
                "at": times.get(key),
            }
            for key, title in PHASES
        ],
        "token_usage": read_token_snapshot(usage_path, task_id) if task_id else None,
    }


def _token_counts(values: dict) -> dict:
    counts = {key: _count(values.get(key)) for key in TOKEN_FIELDS}
    if counts["input_tokens"] is None or counts["output_tokens"] is None:
        raise ValueError("missing ARTEX token totals")
    return counts


def _token_breakdown(values) -> list[dict]:
    """Per-session / per-worker rows; malformed or partial rows are dropped."""
    if not isinstance(values, list):
        return []
    rows = []
    for item in values[:64]:
        if not isinstance(item, dict):
            continue
        name = item.get("name") or item.get("session") or item.get("worker")
        if not isinstance(name, str) or not name.strip():
            continue
        counts = {key: _count(item.get(key)) or 0 for key in TOKEN_FIELDS}
        if not any(counts.values()):
            continue
        rows.append({"name": name.strip()[:120], **counts})
    return rows


def read_token_snapshot(path: Path, task_id: str) -> dict | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or data.get("task_id") != task_id:
            return None
        stamp = _timestamp(data.get("recorded_at"))
        if stamp:
            snapshot = {"task_id": task_id, "recorded_at": stamp, **_token_counts(data)}
            sessions = _token_breakdown(data.get("sessions"))
            workers = _token_breakdown(data.get("workers"))
            if sessions:
                snapshot["sessions"] = sessions
            if workers:
                snapshot["workers"] = workers
            return snapshot
    except (OSError, ValueError):
        pass
    return None


def save_token_snapshot(path: Path, task_id: str, values: dict) -> dict:
    totals = values.get("total") if isinstance(values.get("total"), dict) else values
    snapshot = {
        "task_id": task_id,
        "recorded_at": datetime.now(timezone.utc).isoformat(),
        **_token_counts(totals),
    }
    sessions = _token_breakdown(values.get("sessions"))
    workers = _token_breakdown(values.get("workers"))
    if sessions:
        snapshot["sessions"] = sessions
    if workers:
        snapshot["workers"] = workers
    path.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=path.parent) as pending:
        temp = Path(pending) / path.name
        temp.write_text(json.dumps(snapshot, indent=2) + "\n", encoding="utf-8")
        temp.replace(path)
    return read_token_snapshot(path, task_id) or snapshot
