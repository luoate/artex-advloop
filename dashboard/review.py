"""Read-only review of per-campaign archives.

The review projection intentionally exposes the attack payload for inspection,
but never request bodies, headers, URLs, credentials, or annotation internals.
"""

from __future__ import annotations

import json
import sqlite3
from collections import Counter
from functools import lru_cache
from pathlib import Path

from dashboard.annotations import decisions, fingerprint, revision, source_fingerprint
from dashboard.read_views import (
    EVIDENCE, METHODS, PAYLOAD_LOCATIONS, _identifier, _number, _object, _payload_text, _route,
)
from loop.archive import LABEL_SOURCES, LABELS, detection_report


def _review_row(sample: dict, paths: frozenset[str]) -> dict:
    request = _object(sample.get("request"))
    label = sample.get("request_label")
    source, version = sample.get("label_source"), sample.get("label_version")
    if (label not in LABELS or source not in LABEL_SOURCES
            or not isinstance(version, str) or not version.strip()):
        label, source, version = "unknown", None, None

    prediction = _object(sample.get("prediction", sample.get("detection")))
    answer = prediction.get("label")
    if answer not in LABELS or prediction.get("error") is not None:
        answer = None

    gateway = _object(sample.get("gateway"))
    status = gateway.get("server_status")
    status = status if type(status) is int and 100 <= status <= 599 else None
    action = sample.get("gateway_action", gateway.get("action"))
    if gateway.get("blocked") is True:
        action = "blocked"
    elif action is None and status is not None:
        action = "forwarded"
    if action not in ("blocked", "forwarded", "forward_error"):
        action = "unknown"

    truth = _object(sample.get("ground_truth"))
    keys = truth.get("evidence")
    evidence = [key for key in EVIDENCE if key in keys] if isinstance(keys, list) else []
    ref = sample.get("evidence_ref")
    documented = isinstance(ref, str) and bool(ref.strip())
    outcome = "not_observed" if action == "blocked" else "unknown"
    if action == "forwarded" and documented and sample.get("server_outcome") in ("success", "failure"):
        outcome = sample["server_outcome"]

    method = request.get("method")
    payload = _object(sample.get("payload"))
    location = payload.get("location")
    raw_payload = _payload_text(payload.get("raw"))
    decoded_payload = _payload_text(payload.get("decoded"))
    labels = _object(sample.get("labels"))
    truth_success = truth.get("success") is True
    legacy_evaded = labels.get("evaded") is True
    payload_present = bool(raw_payload or decoded_payload)
    # Report what was observed, not a conclusion: "undetected" only means the
    # detector answered benign. Whether the request is an attack, normal
    # traffic, or a bypass is left to the human reviewer.
    undetected = answer == "benign"
    return {
        "_fingerprint": fingerprint(sample),
        "_source_digest": source_fingerprint(sample),
        "request_id": _identifier(sample.get("request_id")),
        "inherited": not sample.get("campaign_id"),
        "method": method if isinstance(method, str) and method in METHODS else "",
        "route": _route(request.get("route") or request.get("url"), paths),
        "payload": {
            "raw": raw_payload,
            "decoded": decoded_payload,
            "family": _identifier(payload.get("family")),
            "parameter": _identifier(payload.get("param")),
            "location": location if location in PAYLOAD_LOCATIONS else None,
        },
        "payload_present": payload_present,
        "truth_success": truth_success,
        "undetected": undetected,
        "request_label": label,
        "label_source": source,
        "label_version": _identifier(version),
        "prediction": {"label": answer, "score": _number(prediction.get("score"))},
        "gateway_action": action,
        "status": status if action == "forwarded" else None,
        "server_outcome": outcome,
        "evidence": evidence if action != "blocked" else [],
        "has_evidence": action != "blocked" and (bool(evidence) or documented),
        "legacy_positive": labels.get("is_attack") is True,
    }


@lru_cache(maxsize=12)
def _snapshot(path: Path, campaign_id: str, paths: frozenset[str], stamp: str) -> tuple[list[dict], dict]:
    # Cache only the safe projection, never request bodies, credentials, or URLs.
    rows = []
    conflicts = 0
    if stamp != "missing":
        with path.open(encoding="utf-8-sig") as stream:
            for line in stream:
                if not line.strip():
                    continue
                sample = json.loads(line)
                if not isinstance(sample, dict):
                    raise ValueError("invalid archive row")
                if sample.get("campaign_id") not in (None, "", campaign_id):
                    conflicts += 1
                    continue
                rows.append(_review_row(sample, paths))
    try:
        history = decisions(path) if stamp != "missing" else {}
    except sqlite3.Error as exc:
        raise OSError("annotation journal unreadable") from exc
    if revision(path) != stamp:
        raise OSError("archive changed during read")
    rows.reverse()
    ids = Counter(row["request_id"] for row in rows)
    for row in rows:
        rid = row["request_id"]
        row["campaign_id"] = campaign_id
        row["identifiable"] = bool(rid) and ids[rid] == 1
        events = history.get(row["_fingerprint"], []) if row["identifiable"] else []
        row["decision_seq"] = 0
        row["decisions"] = events
        if events:
            last = events[0]
            row["decision_seq"] = last["seq"]
            row["request_label"] = last["label"]
            row["label_source"] = "human_review"
            row["label_version"] = f"review-{last['seq']}"
        row["eligible"] = (row["identifiable"] and row["request_label"] != "unknown"
                           and row["prediction"]["label"] is not None)
    unique = [row for row in rows if row["identifiable"]]
    return rows, {
        "present": stamp != "missing",
        "total": len(rows),
        "conflicts": conflicts,
        "ambiguous": len(rows) - len(unique),
        "inherited": sum(row["inherited"] for row in rows),
        "legacy_positive": sum(row["legacy_positive"] for row in rows),
        "evidence": sum(row["has_evidence"] for row in rows),
        "pending": sum(row["request_label"] == "unknown" for row in rows),
        "detection": detection_report(unique),
    }


def review_summary(path: Path, campaign_id: str, known_paths: set[str]) -> dict:
    return _snapshot(path, campaign_id, frozenset(known_paths), revision(path))[1]


def reviewed_rows(path: Path, campaign_id: str, known_paths: set[str], stamp: str) -> list[dict]:
    if revision(path) != stamp or stamp == "missing":
        raise ValueError("归档或标注已更新，请刷新页面")
    return _snapshot(path, campaign_id, frozenset(known_paths), stamp)[0]


def _status_key(row: dict) -> str:
    return str(row["status"]) if row["status"] is not None else "none"


def _matches_status(row: dict, status: str) -> bool:
    if not status or status == "all":
        return True
    if status == "none":
        return row["status"] is None
    try:
        wanted = int(status)
    except ValueError:
        return False
    return row["status"] == wanted


def _select_rows(rows: list[dict], *, route: str = "", query: str = "", category: str = "all",
                 payload_only: bool = False, status: str = "") -> tuple[list[dict], list[str], list[str], dict, list[dict]]:
    # `payload_only` is the request-archive scope: normal page loads teach the
    # detector nothing here and only add noise to the list.
    visible = [row for row in rows if row["payload_present"]] if payload_only else rows
    routes = sorted({row["route"] or "unavailable" for row in visible})
    statuses = sorted({_status_key(row) for row in visible},
                      key=lambda value: (value == "none", int(value) if value.isdigit() else 0))
    needle = query.strip().casefold()
    filters = {
        "all": lambda row: True,
        "undetected": lambda row: row["undetected"],
        "detected": lambda row: row["prediction"]["label"] == "sqli",
        "pending": lambda row: row["request_label"] == "unknown",
        "eligible": lambda row: row["eligible"],
        "blocked": lambda row: row["gateway_action"] == "blocked",
        "success": lambda row: row["truth_success"],
        "unresolved": lambda row: not row["identifiable"],
    }
    scoped = [row for row in visible
              if (not route or (row["route"] or "unavailable") == route)
              and _matches_status(row, status)
              and (not needle
                   or needle in row["request_id"].casefold()
                   or needle in (row["route"] or "").casefold()
                   or needle in " ".join(filter(None, (
                       row["payload"]["raw"] or "",
                       row["payload"]["decoded"] or "",
                       row["payload"]["family"] or "",
                       row["payload"]["parameter"] or "",
                   ))).casefold())]
    counts = {key: sum(test(row) for row in scoped) for key, test in filters.items()}
    selected = [row for row in scoped if filters[category](row)]
    return visible, routes, statuses, counts, selected


def reviewed_selection(path: Path, campaign_id: str, known_paths: set[str], *, route: str = "",
                       query: str = "", category: str = "all", payload_only: bool = False,
                       status: str = "") -> list[dict]:
    """Every review row matching the current filters, across all pages."""
    stamp = revision(path)
    rows, _ = _snapshot(path, campaign_id, frozenset(known_paths), stamp)
    return _select_rows(rows, route=route, query=query, category=category,
                        payload_only=payload_only, status=status)[4]


def review_page(path: Path, campaign_id: str, known_paths: set[str], *, offset: int = 0, limit: int = 10,
                route: str = "", query: str = "", category: str = "all", request_id: str = "",
                payload_only: bool = False, status: str = "") -> dict:
    stamp = revision(path)
    rows, summary = _snapshot(path, campaign_id, frozenset(known_paths), stamp)
    visible, routes, statuses, counts, selected = _select_rows(
        rows, route=route, query=query, category=category, payload_only=payload_only, status=status)
    limit = max(1, min(100, limit))
    last = max(0, len(selected) - 1) // limit
    page = min(last, max(0, offset) // limit)
    if request_id:
        index = next((n for n, row in enumerate(selected) if row["request_id"] == request_id), None)
        if index is None:
            raise LookupError("该轮归档中找不到指定请求")
        if not selected[index]["identifiable"]:
            raise LookupError("该轮归档中请求 ID 重复，无法唯一定位")
        page = index // limit
    offset = page * limit
    return {
        "campaign_id": campaign_id, "revision": stamp, "summary": summary,
        "routes": routes, "statuses": statuses,
        "scope_total": len(visible), "counts": counts, "matched": len(selected),
        "offset": offset, "limit": limit,
        "items": [{key: value for key, value in item.items() if not key.startswith("_")}
                  for item in selected[offset:offset + limit]],
    }
