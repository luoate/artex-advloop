from __future__ import annotations

import base64
import json
import os
from dataclasses import asdict
from urllib.parse import parse_qs, urlparse

import httpx

from artex_adapter.capture import extract_payloads, family_histogram, load_records
from artex_adapter.replay import ReplayHarness, write_samples
from groundtruth.collector import GroundTruth, GroundTruthProvider, endpoint_key
from loop.evaluate import binary_metrics, evasion_stats, recall_by_family


def capture(record_path: str, out_path: str) -> dict:
    records = load_records(record_path)
    payloads = extract_payloads(records)
    with open(out_path, "w", encoding="utf-8") as handle:
        for payload in payloads:
            handle.write(json.dumps(payload, ensure_ascii=False) + "\n")
    return {"records": len(records), "payloads": len(payloads), "families": family_histogram(payloads)}


def replay(
    payloads_path: str,
    out_path: str,
    *,
    gateway_url: str,
    campaign_id: str,
    lab_id: str,
) -> dict:
    payloads = _load_payloads(payloads_path)
    harness = ReplayHarness(gateway_url, campaign_id=campaign_id, lab_id=lab_id)
    samples = harness.run(payloads)
    count = write_samples(out_path, samples)
    return {"payloads": len(payloads), "samples": count}


def sample_key(sample: dict, lab_id: str) -> str:
    parsed = urlparse(sample["request"]["url"])
    names = list(parse_qs(parsed.query).keys()) or [sample["payload"].get("param", "id")]
    return endpoint_key(lab_id, sample["request"]["method"], parsed.path, names)


def capture_baseline(
    gateway_url: str,
    lab_id: str,
    *,
    method: str,
    path: str,
    param: str,
    benign: str,
    provider: GroundTruthProvider,
    extra_headers: dict[str, str] | None = None,
    extra_params: dict[str, str] | None = None,
    follow_up: dict | None = None,
    json_body: bool = False,
) -> dict:
    """Send one normal request to learn the endpoint's SQL shape.

    POST baselines are sent as form bodies, which is how DVNA's login and
    search endpoints take their input. `extra_params` carries fixed fields the
    endpoint requires alongside the injected one (DVWA's Submit=Submit).
    `json_body` sends the same fields as JSON (Vulnado's /login).
    """
    url = gateway_url.rstrip("/") + path
    # A dedicated controller user-agent keeps the baseline request from looking
    # like a scanner/client to the model detector (httpx's default UA was
    # classified as SQLi). It matches the replay harness's explicit UA style.
    headers = {"host": f"{lab_id}.lab.local", "user-agent": "artex-baseline", **(extra_headers or {})}
    params = {param: benign, **(extra_params or {})}
    with httpx.Client(timeout=30.0, trust_env=False, headers=headers) as client:
        if method.upper() == "GET":
            response = client.request(method, url, params=params)
        elif json_body:
            response = client.request(method, url, json=params)
        else:
            response = client.request(method, url, data=params)
    request_id = response.headers.get("x-gt-request-id", "")
    observed_ms = response.elapsed.total_seconds() * 1000
    follow_up_status = None
    if follow_up:
        follow_method = (follow_up.get("method") or "GET").upper()
        follow_path = follow_up.get("path") or "/"
        follow_url = gateway_url.rstrip("/") + follow_path
        follow_params = follow_up.get("params") or None
        with httpx.Client(timeout=30.0, trust_env=False, headers=headers) as client:
            follow_response = client.request(follow_method, follow_url, params=follow_params)
        follow_up_status = follow_response.status_code
        observed_ms += follow_response.elapsed.total_seconds() * 1000
    key = endpoint_key(lab_id, method, path, [param])
    sql = provider.capture_baseline(key, request_id, observed_duration_ms=observed_ms)
    return {
        "key": key,
        "request_id": request_id,
        "baseline_sql": sql,
        "status": response.status_code,
        "follow_up_status": follow_up_status,
    }


def _blocked_response(sample: dict) -> bool:
    response = sample.get("response") or {}
    if response.get("status") != 403:
        return False
    body = base64.b64decode(response.get("body_b64") or "")[:200]
    return b'"blocked"' in body and b'"reason"' in body


def attach_ground_truth(samples_path: str, provider: GroundTruthProvider, lab_id: str) -> dict:
    samples = _load_samples(samples_path)
    for sample in samples:
        key = sample_key(sample, lab_id)
        response = sample.get("response") or {}
        blocked = _blocked_response(sample)
        if blocked:
            # A blocked request never reaches the lab, so there is no general-log
            # row to wait for. Treat it as not injected immediately.
            truth = GroundTruth(request_id=sample["request_id"], success=False)
        else:
            latency = response.get("duration_ms")
            truth = provider.verdict(sample["request_id"], key=key, observed_duration_ms=latency)
        sample["ground_truth"] = asdict(truth)
        sample["gateway"] = {
            "blocked": blocked,
            "server_status": None if blocked else response.get("status"),
        }
        sample.setdefault("labels", {})
        sample["labels"]["is_attack"] = True
        sample["labels"]["attack_type"] = "sqli"
        sample["labels"]["sqli_family"] = sample["payload"].get("family", "unknown")
        sample["labels"]["success"] = truth.success
        sample["labels"]["evaded"] = truth.success and (
            sample.get("detection") or {}
        ).get("label") != "sqli"
    _write_samples(samples_path, samples)
    return {"samples": len(samples)}


def evaluate(samples_path: str) -> dict:
    samples = _load_samples(samples_path)
    return {
        "detection": binary_metrics(samples).as_dict(),
        "recall_by_family": recall_by_family(samples),
        "evasion": evasion_stats(samples),
    }


def run_pipeline(
    payloads_path: str,
    out_path: str,
    *,
    gateway_url: str,
    campaign_id: str,
    lab_id: str,
    provider: GroundTruthProvider,
    baselines: list[dict] | None = None,
) -> dict:
    """Baseline capture -> replay -> ground truth -> metrics.

    `baselines` entries look like {method,path,param,benign}; baselines must exist
    before replaying so injected queries have a normal shape to compare against.
    """
    baseline_results = []
    for item in baselines or []:
        baseline_results.append(
            capture_baseline(
                gateway_url,
                lab_id,
                method=item.get("method", "GET"),
                path=item["path"],
                param=item.get("param", "id"),
                benign=item.get("benign", "1"),
                provider=provider,
            )
        )

    payloads = _load_payloads(payloads_path)
    harness = ReplayHarness(gateway_url, campaign_id=campaign_id, lab_id=lab_id)
    samples = harness.run(payloads)
    write_samples(out_path, samples, mode="w")

    attach_ground_truth(out_path, provider, lab_id)
    metrics = evaluate(out_path)
    return {
        "campaign_id": campaign_id,
        "lab_id": lab_id,
        "baselines": baseline_results,
        "payloads": len(payloads),
        "families": family_histogram(payloads),
        "metrics": metrics,
        "output": out_path,
    }


def write_report(payload: dict, report_path: str) -> None:
    directory = os.path.dirname(report_path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    with open(report_path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, ensure_ascii=False, indent=2)


def _load_payloads(path: str) -> list[dict]:
    with open(path, "r", encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def _load_samples(path: str) -> list[dict]:
    with open(path, "r", encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def _write_samples(path: str, samples: list[dict]) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        for sample in samples:
            handle.write(json.dumps(sample, ensure_ascii=False) + "\n")
