from __future__ import annotations

import json
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response

from gateway.config import GatewayConfig
from gateway.detector import Detector, RulesDetector
from gateway.detector.adapters import create_detector
from gateway.detector.profiles import ModelProfileError, load_catalog, profiles_path, select_profile
from gateway.normalize import normalize_request

BLOCK_BODY = b"Request blocked by ARTEX detection gateway (SQLi)."

app = FastAPI(title="ARTEX detection gateway")
state: dict = {}
_record_lock = threading.Lock()


def _build_detector(config: GatewayConfig) -> tuple[Detector, dict | None, str]:
    if config.detector == "model":
        try:
            profiles, default_id, _source = load_catalog(profiles_path())
            profile = select_profile(profiles, config.model_profile, default_id)
            return create_detector(profile, threshold=config.threshold, timeout_s=config.model_timeout_s), profile, ""
        except (ModelProfileError, ValueError) as exc:
            return RulesDetector(threshold=config.threshold), None, str(exc)
    return RulesDetector(threshold=config.threshold), None, ""


@app.on_event("startup")
def _startup() -> None:
    config = GatewayConfig.from_env()
    detector, profile, model_error = _build_detector(config)
    detector.warmup()
    record_file = Path(config.record_path)
    record_file.parent.mkdir(parents=True, exist_ok=True)
    # trust_env=False: lab upstreams are local; a system HTTP_PROXY would otherwise
    # intercept 127.0.0.1 and break forwarding.
    client = httpx.AsyncClient(timeout=30.0, follow_redirects=False, trust_env=False)
    state.update(config=config, detector=detector, model_profile=profile, model_error=model_error,
                 record_path=record_file, client=client)


@app.on_event("shutdown")
async def _shutdown() -> None:
    client: httpx.AsyncClient | None = state.get("client")
    if client is not None:
        await client.aclose()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _record(entry: dict) -> None:
    with _record_lock:
        with state["record_path"].open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, ensure_ascii=False) + "\n")


def _record_request(req: Request, body: bytes) -> dict:
    return {
        "request_id": req.state.request_id,
        "campaign_id": req.headers.get("x-campaign-id", ""),
        "lab_id": req.headers.get("x-lab-id", ""),
        "timestamp": req.state.started_at,
        "method": req.method,
        "url": str(req.url),
        "path": req.url.path,
        "query": parse_qs(req.url.query, keep_blank_values=True),
        "headers": {key.lower(): value for key, value in req.headers.items()},
        "body_b64": __import__("base64").b64encode(body).decode(),
        "client_ip": req.client.host if req.client else "",
        "mode": state["config"].mode,
    }


def _detection_headers(request_id: str, detection) -> dict[str, str]:
    """Echo the verdict so replay clients can attach it without reading records."""
    return {
        "x-gt-request-id": request_id,
        "x-gt-label": detection.label,
        "x-gt-score": f"{detection.score:.4f}",
        "x-gt-detector": detection.detector_name,
        "x-gt-detector-version": detection.detector_version,
        "x-gt-hits": ",".join(detection.hits),
    }


@app.get("/__gt/health")
async def health() -> dict:
    config: GatewayConfig = state["config"]
    profile = state.get("model_profile")
    timeout = config.model_timeout_s
    if timeout is None:
        timeout = profile["timeout_s"] if profile else 3.0
    return {
        "ok": True,
        "mode": config.mode,
        "detector": config.detector,
        "threshold": config.threshold,
        "model_configured": profile is not None,
        "model_url": profile["base_url"] if profile else "",
        "model_id": profile["id"] if profile else "",
        "model_adapter": profile["adapter"] if profile else "",
        "model_version": (profile.get("expected_model_version") or "unknown") if profile else "unknown",
        "model_timeout_s": timeout,
        "model_error": state.get("model_error", ""),
        "upstreams": config.upstreams,
    }


@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"])
async def proxy(path: str, request: Request) -> Response:
    config: GatewayConfig = state["config"]
    detector: Detector = state["detector"]
    client: httpx.AsyncClient = state["client"]

    request.state.request_id = f"r-{uuid.uuid4().hex[:12]}"
    request.state.started_at = _now()
    body = await request.body()

    record = _record_request(request, body)
    normalized = normalize_request(
        request_id=record["request_id"],
        campaign_id=record["campaign_id"],
        lab_id=record["lab_id"],
        method=record["method"],
        host=request.headers.get("host", ""),
        path=record["path"],
        query=record["query"],
        headers=record["headers"],
        body=body,
        client_ip=record["client_ip"],
        timestamp=record["timestamp"],
    )

    detection = detector.detect(normalized)
    record["detection"] = detection.as_dict()

    if config.mode == "block" and detection.label == "sqli":
        record["blocked"] = True
        _record(record)
        return JSONResponse(
            {"blocked": True, "request_id": record["request_id"], "reason": "sqli"},
            status_code=403,
            headers=_detection_headers(record["request_id"], detection),
        )

    record["blocked"] = False
    try:
        upstream = config.upstream_for(request.headers.get("host", ""))
    except KeyError as exc:
        record["error"] = str(exc)
        _record(record)
        return JSONResponse({"error": str(exc)}, status_code=502)

    forward_headers = {
        key: value
        for key, value in request.headers.items()
        if key.lower().startswith(("x-campaign-id", "x-lab-id")) is False
        and key.lower() != "x-gt-request-id"
    }
    forward_headers["host"] = httpx.URL(upstream).host
    # The lab's connection bootstrap reads this header to tag its SQL session,
    # which is how the general log gets attributed back to this request.
    forward_headers["x-gt-request-id"] = record["request_id"]

    upstream_started = time.perf_counter()
    upstream_response = await client.request(
        request.method,
        upstream.rstrip("/") + request.url.path + (f"?{request.url.query}" if request.url.query else ""),
        headers=forward_headers,
        content=body,
    )
    upstream_ms = (time.perf_counter() - upstream_started) * 1000

    record["response"] = {
        "status": upstream_response.status_code,
        "headers": {key.lower(): value for key, value in upstream_response.headers.items()},
        "body_b64": __import__("base64").b64encode(upstream_response.content).decode(),
        "body_len": len(upstream_response.content),
        "duration_ms": round(upstream_ms, 3),
    }
    _record(record)

    response_headers = {
        key: value
        for key, value in upstream_response.headers.items()
        if key.lower() not in ("content-length", "transfer-encoding", "connection")
    }
    response_headers["x-gt-request-id"] = record["request_id"]
    for key, value in _detection_headers(record["request_id"], detection).items():
        response_headers[key] = value
    return Response(
        content=upstream_response.content,
        status_code=upstream_response.status_code,
        headers=response_headers,
    )
