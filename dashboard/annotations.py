"""Append-only, local review decisions. Original capture files stay unchanged."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path


class Conflict(ValueError):
    pass


def journal(path: Path) -> Path:
    return path.parent.parent / "versions" / "annotations" / (path.stem + ".sqlite3")


def _stamp(path: Path) -> str:
    try:
        stat = path.stat()
    except FileNotFoundError:
        return "missing"
    return f"{stat.st_ino}-{stat.st_mtime_ns}-{stat.st_size}"


def revision(path: Path) -> str:
    archive = _stamp(path)
    return archive if archive == "missing" else archive + "." + _stamp(journal(path))


def fingerprint(sample: dict) -> str:
    content = json.dumps(sample, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return sha256(content.encode()).hexdigest()


def source_fingerprint(sample: dict) -> str:
    """Fingerprint request content without IDs, labels, predictions or evidence."""
    material = {"request": sample.get("request") or {}, "payload": sample.get("payload") or {}}
    if not material["request"] and not material["payload"]:
        return ""
    content = json.dumps(material, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return sha256(content.encode()).hexdigest()


def decisions(path: Path) -> dict[str, list[dict]]:
    file = journal(path)
    if not file.is_file():
        return {}
    events = {}
    with closing(sqlite3.connect(file)) as db:
        db.row_factory = sqlite3.Row
        for row in db.execute("SELECT * FROM decisions ORDER BY seq DESC"):
            event = dict(row)
            events.setdefault(event.pop("fingerprint"), []).append(event)
    return events


def append_decision(path: Path, row: dict, expected: str, label: str, reviewer: str, reference: str) -> dict:
    if not row["identifiable"]:
        raise Conflict("请求标识不唯一")
    if revision(path) != expected:
        raise Conflict("归档或标注已有更新，请重新读取后复核")
    file = journal(path)
    file.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(file, timeout=5)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("""CREATE TABLE IF NOT EXISTS decisions (
            seq INTEGER PRIMARY KEY, fingerprint TEXT NOT NULL, request_id TEXT NOT NULL,
            label TEXT NOT NULL, reviewer TEXT NOT NULL, reference TEXT NOT NULL, recorded_at TEXT NOT NULL
        )""")
        previous = db.execute("SELECT MAX(seq) FROM decisions WHERE fingerprint=?", (row["_fingerprint"],)).fetchone()[0]
        if (previous or 0) != row["decision_seq"] or _stamp(path) != expected.split(".")[0]:
            raise Conflict("请求已被更新，请重新读取后复核")
        recorded = datetime.now(timezone.utc).isoformat()
        cursor = db.execute(
            "INSERT INTO decisions(fingerprint,request_id,label,reviewer,reference,recorded_at) VALUES(?,?,?,?,?,?)",
            (row["_fingerprint"], row["request_id"], label, reviewer, reference, recorded),
        )
        return {"request_id": row["request_id"], "seq": cursor.lastrowid, "recorded_at": recorded}
