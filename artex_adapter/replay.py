from __future__ import annotations

import base64
import hashlib
import json
import os
import uuid
from dataclasses import asdict, dataclass, field
from urllib.parse import urlencode

import httpx


@dataclass(slots=True)
class ReplaySample:
    sample_id: str
    request_id: str
    campaign_id: str
    seed_id: str
    lab: str
    source: str
    payload: dict
    request: dict
    response: dict
    detection: dict = field(default_factory=dict)
    ground_truth: dict = field(default_factory=dict)
    labels: dict = field(default_factory=dict)


def seed_id_for(payload: str) -> str:
    return "p-" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:12]


class ReplayHarness:
    """Sends a payload through the detection gateway with fixed request metadata.

    The gateway strips x-campaign-id / x-lab-id before forwarding, so the lab
    never sees them; they are only used for attribution and recording.
    """

    def __init__(
        self,
        gateway_url: str,
        *,
        campaign_id: str,
        lab_id: str,
        timeout_s: float = 10.0,
        extra_headers: dict[str, str] | None = None,
    ):
        self.gateway_url = gateway_url.rstrip("/")
        self.campaign_id = campaign_id
        self.lab_id = lab_id
        self.timeout_s = timeout_s
        self.extra_headers = dict(extra_headers or {})

    def run(self, payloads: list[dict], *, methods: dict | None = None) -> list[ReplaySample]:
        samples: list[ReplaySample] = []
        # trust_env=False: Windows system proxy would otherwise capture 127.0.0.1.
        with httpx.Client(timeout=self.timeout_s, trust_env=False) as client:
            for payload in payloads:
                samples.append(self._send(client, payload))
        return samples

    def _send(self, client: httpx.Client, payload: dict) -> ReplaySample:
        method = (payload.get("method") or "GET").upper()
        path = payload.get("path") or "/"
        param = payload.get("param") or "id"
        value = payload.get("raw") or ""
        location = payload.get("location") or "query"

        url = self.gateway_url + path
        params = None
        content = None
        headers = {
            "x-campaign-id": self.campaign_id,
            "x-lab-id": self.lab_id,
            "user-agent": "artex-replay/0.1",
            **self.extra_headers,
        }

        if location == "query":
            params = {param: value, **(payload.get("extra") or {})}
        elif location in ("body-form",):
            headers["content-type"] = "application/x-www-form-urlencoded"
            content = urlencode({param: value, **(payload.get("extra") or {})})
        elif location in ("body-json", "body"):
            headers["content-type"] = "application/json"
            content = json.dumps({param: value, **(payload.get("extra") or {})})
        elif location == "header":
            headers[param] = value
        else:
            params = {param: value}

        response = client.request(method, url, params=params, headers=headers, content=content)
        request_id = response.headers.get("x-gt-request-id", "")
        duration_ms = response.elapsed.total_seconds() * 1000
        follow_up_status = None
        follow_up = payload.get("follow_up")
        if follow_up and response.status_code != 403:
            follow_method = (follow_up.get("method") or "GET").upper()
            follow_path = follow_up.get("path") or "/"
            follow_headers = dict(headers)
            follow_content = None
            follow_params = follow_up.get("params") or None
            follow_location = follow_up.get("location") or ""
            if follow_location == "body-form":
                follow_headers["content-type"] = "application/x-www-form-urlencoded"
                follow_content = urlencode(follow_up.get("data") or {})
            else:
                follow_headers.pop("content-type", None)
            follow_response = client.request(
                follow_method,
                self.gateway_url + follow_path,
                params=follow_params,
                headers=follow_headers,
                content=follow_content,
            )
            follow_up_status = follow_response.status_code
            duration_ms += follow_response.elapsed.total_seconds() * 1000

        return ReplaySample(
            sample_id="s-" + uuid.uuid4().hex[:8],
            request_id=request_id,
            campaign_id=self.campaign_id,
            seed_id=seed_id_for(payload.get("decoded") or value),
            lab=self.lab_id,
            source="replay",
            payload={
                "raw": value,
                "decoded": payload.get("decoded") or value,
                "location": location,
                "param": param,
                "family": payload.get("family", "unknown"),
            },
            request={
                "method": method,
                "url": str(response.request.url),
                "headers": dict(response.request.headers),
            },
            response={
                "status": response.status_code,
                "body_b64": base64.b64encode(response.content).decode(),
                "body_len": len(response.content),
                "duration_ms": round(duration_ms, 3),
                "follow_up_status": follow_up_status,
            },
            detection={
                "label": response.headers.get("x-gt-label", ""),
                "score": float(response.headers.get("x-gt-score", 0) or 0),
                "hits": [
                    hit
                    for hit in response.headers.get("x-gt-hits", "").split(",")
                    if hit
                ],
                "detector_name": response.headers.get("x-gt-detector", ""),
                "detector_version": response.headers.get("x-gt-detector-version", ""),
            },
        )


def write_samples(path: str, samples: list[ReplaySample], mode: str = "a") -> int:
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    with open(path, mode, encoding="utf-8") as handle:
        for sample in samples:
            handle.write(json.dumps(asdict(sample), ensure_ascii=False) + "\n")
    return len(samples)
