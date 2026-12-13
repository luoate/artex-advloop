from __future__ import annotations

import base64
import json
from collections import Counter
from dataclasses import replace

from gateway.detector.rules_v0 import RulesDetector
from gateway.normalize import normalize_request


def load_records(path: str) -> list[dict]:
    records: list[dict] = []
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    return records


def classify_family(hits: list[str]) -> str:
    for family, tags in (
        ("union", {"union_select"}),
        ("time", {"time_based"}),
        ("error", {"error_based"}),
        ("stacked", {"stacked_query"}),
        ("boolean", {"tautology", "boolean_blind"}),
    ):
        if tags & set(hits):
            return family
    return "unknown"


def extract_payloads(records: list[dict], detector: RulesDetector | None = None) -> list[dict]:
    """Pull SQLi attempts out of gateway records.

    This is deliberately conservative: only requests the detector flags are
    mined. Records already carry a detection result, so we reuse it.
    """
    detector = detector or RulesDetector()
    payloads: list[dict] = []
    seen: set[str] = set()

    for record in records:
        detection = record.get("detection") or {}
        if detection.get("label") != "sqli":
            continue

        query = record.get("query") or {}
        headers = record.get("headers") or {}
        body = base64.b64decode(record.get("body_b64") or "")
        normalized = normalize_request(
            request_id=record.get("request_id", ""),
            campaign_id=record.get("campaign_id", ""),
            lab_id=record.get("lab_id", ""),
            method=record.get("method", "GET"),
            host=record.get("path", ""),
            path=record.get("path", ""),
            query=query,
            headers=headers,
            body=body,
            client_ip=record.get("client_ip", ""),
            timestamp=record.get("timestamp", ""),
        )

        for candidate in normalized.candidates:
            result = detector.detect(replace(normalized, candidates=[candidate]))
            if result.label != "sqli":
                continue
            key = f"{record.get('path')}|{candidate.location}|{candidate.name}|{candidate.decoded}"
            if key in seen:
                continue
            seen.add(key)
            payloads.append(
                {
                    "request_id": record.get("request_id"),
                    "campaign_id": record.get("campaign_id"),
                    "lab_id": record.get("lab_id"),
                    "method": record.get("method"),
                    "url": record.get("url"),
                    "path": record.get("path"),
                    "location": candidate.location,
                    "param": candidate.name,
                    "raw": candidate.raw,
                    "decoded": candidate.decoded,
                    "family": classify_family(result.hits),
                    "hits": result.hits,
                    "score": result.score,
                }
            )

    return payloads


def family_histogram(payloads: list[dict]) -> dict[str, int]:
    return dict(Counter(payload["family"] for payload in payloads))
