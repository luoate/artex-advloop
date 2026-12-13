"""Read-only projections for the request and evaluation views."""

from __future__ import annotations

import base64
import json
import math
import re
from collections import deque
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import urlsplit

from gateway.detector.rules_v0 import RULES

REPORTS = {
    "http-baseline-rules-v0": "HTTP 请求回归",
    "text-baseline-rules-v0": "文本基准",
}
METHODS = {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}
EVIDENCE = ("query_struct_diff", "time_based", "error_based", "canary_exfil", "side_effect")
RULE_IDS = tuple(name for name, _, _ in RULES)
PAYLOAD_LOCATIONS = ("query", "body-form", "body-json", "body", "header")


def _object(value) -> dict:
    return value if isinstance(value, dict) else {}


def _number(value) -> int | float | None:
    if type(value) is int and abs(value) <= 2**53 - 1:
        return value
    if type(value) is float and math.isfinite(value):
        return value
    return None


def _identifier(value) -> str:
    return value if isinstance(value, str) and re.fullmatch(r"[\w.-]{1,100}", value, re.ASCII) else ""


def _payload_text(value) -> str | None:
    """The actual attack string, capped so one enormous request cannot bloat the view."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    return text[:2000] if text else None


def _records(path: Path) -> Iterator[dict]:
    try:
        handle = path.open(encoding="utf-8-sig", errors="replace")
    except FileNotFoundError:
        return
    with handle:
        for line in handle:
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if isinstance(row, dict):
                yield row


def recent_samples(path: Path, limit: int = 60) -> list[dict]:
    return list(reversed(deque(_records(path), maxlen=limit)))


def sample_records(path: Path) -> list[dict]:
    return list(_records(path))


def filter_sample_rows(rows: list[dict], mode: str = "all", query: str = "") -> tuple[list[dict], dict]:
    """Filter request summaries and return the counts shown by the console."""

    def is_attack(row: dict) -> bool:
        return (row.get("labels") or {}).get("is_attack") is not False

    counts = {
        "all": len(rows),
        "attack": sum(1 for row in rows if is_attack(row)),
        "evaded": sum(1 for row in rows if (row.get("labels") or {}).get("evaded") is True),
        "blocked": sum(1 for row in rows if (row.get("gateway") or {}).get("action") == "blocked"),
        "forwarded": sum(1 for row in rows if (row.get("gateway") or {}).get("action") == "forwarded"),
        "benign": sum(1 for row in rows if not is_attack(row)),
        "success": sum(1 for row in rows if (row.get("ground_truth") or {}).get("success") is True),
    }
    selected = {
        "all": rows,
        "attack": [row for row in rows if is_attack(row)],
        "evaded": [row for row in rows if (row.get("labels") or {}).get("evaded") is True],
        "bypassed": [row for row in rows if (row.get("labels") or {}).get("evaded") is True],
        "blocked": [row for row in rows if (row.get("gateway") or {}).get("action") == "blocked"],
        "forwarded": [row for row in rows if (row.get("gateway") or {}).get("action") == "forwarded"],
        "benign": [row for row in rows if not is_attack(row)],
        "success": [row for row in rows if (row.get("ground_truth") or {}).get("success") is True],
    }.get(mode, rows)

    text = (query or "").strip().lower()
    if text:
        def haystack(row: dict) -> str:
            payload = row.get("payload") or {}
            request = row.get("request") or {}
            labels = row.get("labels") or {}
            return " ".join(str(value) for value in (
                payload.get("raw") or "", payload.get("decoded") or "",
                request.get("route") or "", row.get("request_id") or "",
                labels.get("sqli_family") or "",
            )).lower()
        selected = [row for row in selected if text in haystack(row)]
    return selected, counts


def _route(value, known_paths: set[str] | frozenset[str]) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        path = urlsplit(value).path
    except ValueError:
        return None
    if path == "/" or path in known_paths or re.fullmatch(r"/Less-[0-9]{1,3}[a-z]?/?", path):
        return path
    return None


def trace_samples(path: Path, known_paths: set[str], selected_route: str) -> tuple[list[dict], list[str]]:
    rows = deque(maxlen=60)
    routes = set()
    for sample in _records(path):
        request = _object(sample.get("request"))
        route = _route(request.get("route") or request.get("url"), known_paths) or "unavailable"
        routes.add(route)
        if not selected_route or selected_route == route:
            rows.append(sample)
    return list(reversed(rows)), sorted(routes)


def sample_summary(sample: dict, known_paths: set[str]) -> dict:
    request = _object(sample.get("request"))
    detection = _object(sample.get("detection"))
    truth = _object(sample.get("ground_truth"))
    labels = _object(sample.get("labels"))
    payload = _object(sample.get("payload"))
    gateway = _object(sample.get("gateway"))
    response = _object(sample.get("response"))
    evidence = truth.get("evidence")
    label = detection.get("label")
    method = request.get("method")
    is_attack = labels.get("is_attack")
    if type(is_attack) is not bool:
        # Older archives predate labels.is_attack; derive it the same way the
        # evaluator does so benign page loads are not shown as unverified hits.
        is_attack = truth.get("success") is True or label == "sqli"

    server_status = gateway.get("server_status")
    if type(server_status) is not int:
        server_status = response.get("status")
    if type(server_status) is not int or not 100 <= server_status <= 599:
        server_status = None
    blocked = gateway.get("blocked") is True
    if not blocked and server_status == 403:
        body = base64.b64decode(response.get("body_b64") or "")[:200]
        blocked = b'"blocked"' in body and b'"reason"' in body
    return {
        "request_id": _identifier(sample.get("request_id")),
        "source": _identifier(sample.get("source")),
        "campaign_id": _identifier(sample.get("campaign_id")),
        "request": {
            "method": method if isinstance(method, str) and method in METHODS else "",
            "route": _route(request.get("route") or request.get("url"), known_paths),
        },
        "detection": {
            "label": label if label in ("sqli", "benign") else None,
            "score": _number(detection.get("score")),
            "detector_name": _identifier(detection.get("detector_name")),
            "detector_version": _identifier(detection.get("detector_version")),
        },
        "ground_truth": {
            "success": truth.get("success") if type(truth.get("success")) is bool else None,
            "evidence": [item for item in EVIDENCE if item in evidence] if isinstance(evidence, list) else [],
        },
        "labels": {
            "sqli_family": _identifier(labels.get("sqli_family") or payload.get("family")),
            "evaded": labels.get("evaded") if type(labels.get("evaded")) is bool else None,
            "is_attack": is_attack,
        },
        "payload": {
            "raw": _payload_text(payload.get("raw")),
            "decoded": _payload_text(payload.get("decoded")),
            "family": _identifier(payload.get("family")),
            "location": payload.get("location") if payload.get("location") in PAYLOAD_LOCATIONS else None,
            "parameter": _identifier(payload.get("param")),
        },
        "gateway": {
            "action": "blocked" if blocked else "forwarded" if server_status is not None else None,
            "server_status": None if blocked else server_status,
        },
    }


def _payload_summary(sample: dict, capture: dict) -> dict:
    payload = _object(sample.get("payload"))
    detection = _object(sample.get("detection"))
    capture_detection = _object(capture.get("detection"))
    hits = detection.get("hits")
    if not isinstance(hits, list):
        hits = capture_detection.get("hits")
    location = payload.get("location")
    parameter = _identifier(payload.get("param"))
    if location not in PAYLOAD_LOCATIONS:
        location, parameter = None, ""

    query = capture.get("query")
    input_locations = {location} if location else set()
    if isinstance(query, dict) and query:
        input_locations.add("query")
    if capture.get("body_b64"):
        content_type = _object(capture.get("headers")).get("content-type")
        media_type = content_type.split(";", 1)[0].strip().lower() if isinstance(content_type, str) else ""
        input_locations.add({
            "application/x-www-form-urlencoded": "body-form",
            "application/json": "body-json",
        }.get(media_type, "body"))
    return {
        "locations": [value for value in PAYLOAD_LOCATIONS if value in input_locations],
        "parameter": parameter or None,
        "query_count": len(query) if isinstance(query, dict) else None,
        "rule_hits": [rule for rule in RULE_IDS if rule in hits] if isinstance(hits, list) else [],
        "raw": _payload_text(payload.get("raw")),
        "decoded": _payload_text(payload.get("decoded")),
    }


def campaign_trace(campaign: dict, samples: list[dict], capture_path: Path, known_paths: set[str]) -> dict:
    campaign_id = campaign["campaign_id"]
    request_ids = {sample["request_id"] for sample in samples if _identifier(sample.get("request_id"))}
    captures: dict[str, dict] = {}
    duplicates: set[str] = set()
    if request_ids:
        for record in _records(capture_path):
            request_id = _identifier(record.get("request_id"))
            if request_id not in request_ids:
                continue
            if record.get("campaign_id") not in (None, "", campaign_id):
                continue
            if request_id in captures:
                duplicates.add(request_id)
            else:
                captures[request_id] = record

    items = []
    for sample in samples:
        row = sample_summary(sample, known_paths)
        request_id = row["request_id"]
        if not request_id or row["campaign_id"] not in ("", campaign_id):
            continue
        capture = {} if request_id in duplicates else captures.get(request_id, {})
        sample_gateway = _object(sample.get("gateway"))
        if capture:
            response = _object(capture.get("response"))
            status = response.get("status")
            status = status if type(status) is int and 100 <= status <= 599 else None
            blocked = capture.get("blocked") is True
            mode = capture.get("mode")
            action = "blocked" if blocked else "forwarded" if status else "unknown"
        else:
            # Older archives may not have a matching capture record; the sample
            # itself records what the gateway did.
            status = sample_gateway.get("server_status")
            status = status if type(status) is int and 100 <= status <= 599 else None
            blocked = sample_gateway.get("blocked") is True
            mode = None
            action = "blocked" if blocked else "forwarded" if status is not None else "unknown"
        row.update(
            gateway_mode=mode if mode in ("observe", "block") else None,
            gateway_action=action,
            server_status=None if blocked else status,
            payload_summary=_payload_summary(sample, capture),
        )
        items.append(row)

    return {
        "campaign_id": campaign_id,
        "task_id": _identifier(campaign.get("task_id")),
        "task_status": _identifier(campaign.get("task_status")),
        "items": items,
    }


def _report_metrics(data: dict) -> dict:
    """Only actual observations contribute to denominators."""
    metrics = {}
    for key in ("tp", "fp", "tn", "fn", "total", "known_labels"):
        value = _number(data.get(key))
        metrics[key] = value if type(value) is int and value >= 0 else None
    if all(metrics[key] is not None for key in ("tp", "fp", "tn", "fn")):
        metrics["total"] = sum(metrics[key] for key in ("tp", "fp", "tn", "fn"))
    for key, numerator, other in (("recall", "tp", "fn"), ("precision", "tp", "fp"), ("fpr", "fp", "tn")):
        a, b = metrics[numerator], metrics[other]
        metrics[key] = round(a / (a + b), 4) if a is not None and b is not None and a + b else None
    total, known = metrics["total"], metrics["known_labels"]
    metrics["valid_prediction_coverage"] = (
        round(total / known, 4) if known and total is not None and known >= total else None
    )
    return metrics


def evaluation_reports(samples_root: Path) -> list[dict]:
    reports = []
    for key, title in REPORTS.items():
        path = samples_root / key / "report.json"
        try:
            with path.open(encoding="utf-8-sig") as handle:
                data = _object(json.load(handle))
        except FileNotFoundError:
            reports.append({"id": key, "title": title, "status": "missing"})
            continue
        except (OSError, ValueError):
            reports.append({"id": key, "title": title, "status": "invalid"})
            continue
        archive = _object(data.get("archive"))
        detector = _object(archive.get("detector"))
        dataset = _object(archive.get("request_dataset") or archive.get("text_dataset"))
        detection = _object(data.get("detection"))
        samples = _number(data.get("samples"))
        metrics = _report_metrics(detection)
        if (type(samples) is not int or samples < 0
                or any(metrics[k] is None for k in ("tp", "fp", "tn", "fn"))
                or metrics["total"] > samples
                or ("total" in detection and detection["total"] != metrics["total"])
                or ("known_labels" in detection and (metrics["known_labels"] is None
                                                      or not metrics["total"] <= metrics["known_labels"] <= samples))):
            reports.append({"id": key, "title": title, "status": "invalid"})
            continue
        groups = _object(data.get("detection_by_location"))
        reports.append({
            "id": key,
            "title": title,
            "status": "available",
            "samples": data["samples"],
            "dataset_status": _identifier(dataset.get("evaluation_status")),
            "detector": {
                "name": _identifier(detector.get("name")),
                "version": _identifier(detector.get("version")),
                "threshold": _number(detector.get("threshold")),
            },
            "detection": metrics,
            "by_location": {
                location: _report_metrics(group)
                for location in ("query", "body-form", "body-json", "header", "no_candidates")
                if (group := _object(groups.get(location)))
            },
        })
    return reports
