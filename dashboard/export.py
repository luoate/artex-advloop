"""Sample export for off-platform labelling and model training.

Labelling and training happen outside this console. The console's job is to
record what actually happened and hand it over: the request and response
messages, the verified attack-success flag, the payload and the detector
verdict. The review projection deliberately strips bodies; this export keeps
them because the consumer needs the full exchange.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Iterator

from gateway.normalize import decode_body_text

EXPORT_SCHEMA = "advloop.attack-samples.v1"


def _iter_jsonl(path: Path) -> Iterator[dict]:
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


def _decode_b64(value) -> bytes:
    if not isinstance(value, str) or not value:
        return b""
    try:
        return base64.b64decode(value, validate=False)
    except (ValueError, TypeError):
        return b""


def attack_success(sample: dict) -> bool:
    """The attack-success flag: the server-side truth confirmed the injection."""
    truth = sample.get("ground_truth") if isinstance(sample.get("ground_truth"), dict) else {}
    if truth.get("success") is True:
        return True
    labels = sample.get("labels") if isinstance(sample.get("labels"), dict) else {}
    return labels.get("success") is True


def _request_message(sample: dict, record: dict | None) -> dict:
    request = sample.get("request") if isinstance(sample.get("request"), dict) else {}
    source = record if isinstance(record, dict) else {}
    headers = source.get("headers") or request.get("headers") or {}
    body_b64 = source.get("body_b64") or ""
    body = _decode_b64(body_b64)
    return {
        "method": source.get("method") or request.get("method") or "",
        "url": source.get("url") or request.get("url") or "",
        "path": source.get("path") or "",
        "query": source.get("query") if isinstance(source.get("query"), dict) else {},
        "headers": headers,
        "body_b64": body_b64,
        "body_text": decode_body_text(headers, body) if body else "",
    }


def _response_message(record: dict | None) -> dict | None:
    if not isinstance(record, dict):
        return None
    response = record.get("response")
    if not isinstance(response, dict):
        return None
    headers = response.get("headers") if isinstance(response.get("headers"), dict) else {}
    body_b64 = response.get("body_b64") or ""
    body = _decode_b64(body_b64)
    message = {
        "status": response.get("status"),
        "headers": headers,
        "body_b64": body_b64,
        "body_text": decode_body_text(headers, body) if body else "",
    }
    for key in ("body_len", "duration_ms"):
        if key in response:
            message[key] = response[key]
    return message


def _campaign_sample(sample: dict, campaign_id: str) -> bool:
    return sample.get("campaign_id") in (None, "", campaign_id)


def _export_row(sample: dict, record: dict | None, campaign_id: str, lab_id: str) -> dict:
    truth = sample.get("ground_truth") if isinstance(sample.get("ground_truth"), dict) else {}
    return {
        "schema": EXPORT_SCHEMA,
        "campaign_id": campaign_id,
        "lab_id": sample.get("lab") or (record or {}).get("lab_id") or lab_id,
        "sample_id": sample.get("sample_id") or "",
        "request_id": sample.get("request_id") or "",
        "timestamp": (record or {}).get("timestamp") or "",
        "attack_success": attack_success(sample),
        "success_evidence": truth.get("evidence") if isinstance(truth.get("evidence"), list) else [],
        "success_confidence": truth.get("confidence"),
        "payload": sample.get("payload") if isinstance(sample.get("payload"), dict) else {},
        "detection": sample.get("detection") if isinstance(sample.get("detection"), dict) else {},
        "gateway": sample.get("gateway") if isinstance(sample.get("gateway"), dict) else {},
        "labels": sample.get("labels") if isinstance(sample.get("labels"), dict) else {},
        "ground_truth": truth,
        "request": _request_message(sample, record),
        "response": _response_message(record),
    }


def _records_for(records_path: Path, wanted: set[str]) -> dict[str, dict]:
    records: dict[str, dict] = {}
    if wanted:
        for record in _iter_jsonl(records_path):
            request_id = record.get("request_id")
            if request_id in wanted and request_id not in records:
                records[request_id] = record
    return records


def export_samples(
    samples_path: Path,
    records_path: Path,
    campaign_id: str,
    *,
    lab_id: str = "",
    request_ids: list[str] | None = None,
) -> list[dict]:
    """Join the samples selected by the review filters with the raw gateway records.

    ``request_ids`` is the ordered selection from the review view; when omitted
    every sample in the campaign archive is exported.
    """
    selected = []
    for sample in _iter_jsonl(samples_path):
        if _campaign_sample(sample, campaign_id):
            selected.append(sample)
    if request_ids is not None:
        by_id: dict[str, list[dict]] = {}
        for sample in selected:
            rid = sample.get("request_id")
            if isinstance(rid, str):
                by_id.setdefault(rid, []).append(sample)
        selected = [sample for rid in request_ids for sample in by_id.get(rid, [])]

    wanted = {sample.get("request_id") for sample in selected
              if isinstance(sample.get("request_id"), str) and sample["request_id"]}
    records = _records_for(records_path, wanted)
    return [_export_row(sample, records.get(sample.get("request_id") or ""), campaign_id, lab_id)
            for sample in selected]


def sample_detail(
    samples_path: Path,
    records_path: Path,
    campaign_id: str,
    request_id: str,
    *,
    lab_id: str = "",
) -> dict | None:
    """One exported sample with its request/response messages, for the UI detail pane."""
    sample = next((row for row in _iter_jsonl(samples_path)
                   if _campaign_sample(row, campaign_id) and row.get("request_id") == request_id), None)
    if sample is None:
        return None
    record = _records_for(records_path, {request_id}).get(request_id)
    return _export_row(sample, record, campaign_id, lab_id)


def export_jsonl(rows: list[dict]) -> str:
    return "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows)
