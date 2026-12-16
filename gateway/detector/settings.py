"""Shared read/write of the local detector settings file.

``.local/detector.json`` only selects what the gateways run (rules or model
profile, mode, threshold and an optional timeout override). Model endpoints,
adapters and runtimes live in the versioned model config file.
"""

from __future__ import annotations

import json
from pathlib import Path

SETTINGS_RELATIVE = Path(".local") / "detector.json"
DEFAULTS = {
    "detector": "rules",
    "mode": "block",
    "threshold": 0.5,
    "model_id": "",
    "model_timeout_s": None,
}


def settings_path(root: Path | None = None) -> Path:
    base = Path(root) if root is not None else Path(__file__).resolve().parents[2]
    return base / SETTINGS_RELATIVE


def parse_settings(data) -> dict:
    if not isinstance(data, dict):
        raise ValueError("检测器配置必须是 JSON 对象")
    detector = data.get("detector", DEFAULTS["detector"])
    if detector not in ("rules", "model"):
        raise ValueError("detector 必须是 rules 或 model")
    mode = data.get("mode", DEFAULTS["mode"])
    if mode not in ("observe", "block"):
        raise ValueError("mode 必须是 observe 或 block")
    threshold = data.get("threshold", DEFAULTS["threshold"])
    if isinstance(threshold, bool) or not isinstance(threshold, (int, float)) or not 0 <= threshold <= 1:
        raise ValueError("threshold 必须在 0 到 1 之间")
    model_id = data.get("model_id", DEFAULTS["model_id"])
    if not isinstance(model_id, str) or len(model_id) > 64:
        raise ValueError("model_id 必须是长度不超过 64 的字符串")
    timeout = data.get("model_timeout_s")
    if timeout is not None and (
        isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0.1 <= timeout <= 60
    ):
        raise ValueError("model_timeout_s 必须在 0.1 到 60 秒之间")
    return {
        "detector": detector,
        "mode": mode,
        "threshold": float(threshold),
        "model_id": model_id,
        "model_timeout_s": float(timeout) if timeout is not None else None,
    }


def load_settings(path: Path) -> dict | None:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return None
    try:
        return parse_settings(data)
    except ValueError:
        return None


def save_settings(path: Path, settings: dict) -> None:
    clean = parse_settings(settings)
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    pending = path.with_suffix(".json.tmp")
    pending.write_text(json.dumps(clean, indent=2) + "\n", encoding="utf-8")
    pending.replace(path)


def gateway_settings(root: Path | None = None) -> dict:
    base = Path(root) if root is not None else Path(__file__).resolve().parents[2]
    return load_settings(settings_path(base)) or dict(DEFAULTS)
