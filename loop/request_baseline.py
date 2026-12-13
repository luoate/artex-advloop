from __future__ import annotations

import base64
import json
from collections.abc import Iterator
from hashlib import sha256
from pathlib import Path

from gateway.detector.base import NormalizedRequest
from gateway.detector.rules_v0 import RulesDetector
from gateway.normalize import normalize_request
from loop.archive import archive_offline_evaluation


def _json_records(content: bytes) -> Iterator[tuple[dict, str]]:
    for number, line in enumerate(content.decode("utf-8-sig").split("\n"), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            data = json.loads(line)
            if not isinstance(data, dict):
                raise ValueError("expected a JSON object")
            request_id = data.get("request_id")
            if not isinstance(request_id, str) or not request_id.strip():
                raise ValueError("request_id is required")
        except ValueError as exc:
            raise ValueError(f"JSONL line {number}: {exc}") from exc
        yield data, sha256(line.encode("utf-8")).hexdigest()


def _selected_captures(cases: list[dict], captures_path: Path | None) -> dict[str, dict]:
    expected = {case["request_id"]: case["capture_sha256"] for case in cases if "capture_sha256" in case}
    if not expected:
        return {}
    if captures_path is None:
        raise ValueError("--captures is required for cases with capture_sha256")

    matched = {}
    for capture, digest in _json_records(captures_path.read_bytes()):
        request_id = capture["request_id"]
        if request_id not in expected:
            continue
        if request_id in matched or expected[request_id] != digest:
            raise ValueError(f"capture is duplicated or does not match its frozen digest: {request_id}")
        matched[request_id] = capture
    if missing := expected.keys() - matched.keys():
        raise ValueError(f"{len(missing)} frozen capture(s) missing, including {min(missing)}")
    return matched


def _normalize_input(
    case: dict, capture: dict | None, campaign_id: str
) -> tuple[NormalizedRequest, str]:
    context = case.get("request")
    if not isinstance(context, dict):
        raise ValueError("request context is required")
    route = context.get("route")
    if not isinstance(route, str) or not route:
        raise ValueError("request.route is required")
    if capture is None:
        method = context.get("method")
        path = route
        query = context.get("query", {})
        content_type = context.get("content_type", "")
        body = context.get("body", "")
        if not isinstance(body, str):
            raise ValueError("request.body must be text")
        body = body.encode("utf-8")
    else:
        method = capture.get("method")
        path = capture.get("path")
        query = capture.get("query", {})
        headers = capture.get("headers", {})
        if not isinstance(headers, dict):
            raise ValueError("capture headers must be an object")
        content_type = headers.get("content-type", "")
        encoded_body = capture.get("body_b64", "")
        if not isinstance(encoded_body, str):
            raise ValueError("capture body_b64 must be text")
        body = base64.b64decode(encoded_body, validate=True)

    if not all(isinstance(value, str) and value for value in (method, path)):
        raise ValueError("request method and path are required")
    if not isinstance(content_type, str):
        raise ValueError("request content_type must be text")
    if not isinstance(query, dict) or any(
        not isinstance(values, list) or any(not isinstance(value, str) for value in values)
        for values in query.values()
    ):
        raise ValueError("request query must map parameter names to lists of strings")

    request = normalize_request(
        request_id=case["request_id"],
        campaign_id=campaign_id,
        lab_id="offline-request",
        method=method,
        host="",
        path=path,
        query=query,
        headers={"content-type": content_type},
        body=body,
        client_ip="",
        timestamp="",
    )
    return request, route


def _score(
    cases: list[dict], captures: dict[str, dict], detector: RulesDetector, campaign_id: str
) -> Iterator[dict]:
    for case in cases:
        capture = captures.get(case["request_id"])
        try:
            request, route = _normalize_input(case, capture, campaign_id)
        except ValueError as exc:
            raise ValueError(f"case {case['request_id']}: {exc}") from exc
        result = detector.detect(request)
        yield {
            "request_id": case["request_id"],
            "request": {
                "method": request.method,
                "route": route,
                "locations": sorted({candidate.location for candidate in request.candidates}),
            },
            "request_label": case.get("request_label", "unknown"),
            "label_source": case.get("label_source"),
            "label_version": case.get("label_version"),
            "prediction": {"label": result.label, "score": result.score},
            "server_outcome": "unknown" if capture is not None else "not_observed",
        }


def run_request_baseline(cases_path: Path, destination: Path, captures_path: Path | None = None) -> dict:
    if destination.exists():
        raise FileExistsError(f"archive already exists: {destination}")
    content = cases_path.read_bytes()
    digest = sha256(content).hexdigest()
    cases = [case for case, _ in _json_records(content)]
    captures = _selected_captures(cases, captures_path)
    detector = RulesDetector()
    campaign_id = f"request-rules-{detector.version}-{digest[:12]}"
    metadata = {
        "campaign_id": campaign_id,
        "source": "labeled-http-cases",
        "lab_id": "offline-request",
        "lab_profile": "query-and-body-v1",
        "gateway_mode": "offline",
        "detector": {"name": detector.name, "version": detector.version, "threshold": detector.threshold},
        "baseline_version": None,
        "request_dataset": {
            "file": cases_path.name,
            "sha256": digest,
            "captures_file": captures_path.name if captures else None,
            "captures": len(captures),
            "inline_cases": len(cases) - len(captures),
            "evaluation_status": "regression_usage_history_unverified",
        },
    }
    return archive_offline_evaluation(metadata, _score(cases, captures, detector, campaign_id), destination)
