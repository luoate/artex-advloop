from __future__ import annotations

import base64
import json

import pytest
from fastapi.testclient import TestClient

from dashboard import export
from dashboard import server


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode()


def _sample(request_id: str, *, attack: bool, success: bool, blocked: bool = False,
            detected: bool = False, payload: bool = True) -> dict:
    sample = {
        "sample_id": "s-" + request_id,
        "request_id": request_id,
        "campaign_id": "",
        "lab": "",
        "source": "live",
        "request": {"method": "POST", "url": "http://lab/login", "headers": {"content-type": "application/json"}},
        "gateway": {"blocked": blocked, "server_status": None if blocked else (401 if success else 500)},
        "payload": {"raw": "admin' OR '1'='1", "decoded": "admin' OR '1'='1",
                    "location": "body-json", "param": "username", "family": "boolean"},
        "detection": {"label": "sqli" if detected else "benign", "score": 0.9 if detected else 0.0},
        "ground_truth": {"success": success, "evidence": ["query_struct_diff"] if success else [],
                         "confidence": "high" if success else "low",
                         "query_before": "select * from users where username = '123' limit 1",
                         "query_after": "select * from users where username = 'admin' OR '1'='1' limit 1" if success else
                                        "select * from users where username = 'nobody' limit 1",
                         "queries": ["select * from users where username = 'admin' OR '1'='1' limit 1"] if success else []},
        "labels": {"is_attack": attack, "attack_type": "sqli", "sqli_family": "boolean",
                   "success": success, "evaded": attack and success},
    }
    if not payload:
        sample["payload"] = {}
    return sample


def _record(request_id: str, *, blocked: bool = False) -> dict:
    record = {
        "request_id": request_id,
        "timestamp": "2026-12-15T06:24:08+00:00",
        "method": "POST",
        "url": "http://lab/login",
        "path": "/login",
        "query": {},
        "headers": {"content-type": "application/json", "host": "lab"},
        "body_b64": _b64('{"username":"admin\' OR \'1\'=\'1","password":"x"}'),
        "blocked": blocked,
    }
    if not blocked:
        record["response"] = {
            "status": 401,
            "headers": {"content-type": "application/json"},
            "body_b64": _b64('{"error":"Unauthorized"}'),
            "body_len": 24,
            "duration_ms": 4.2,
        }
    return record


def _write(tmp_path, rows):
    samples = tmp_path / "samples.jsonl"
    records = tmp_path / "requests.jsonl"
    samples.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    records.write_text(
        "".join(json.dumps(_record(row["request_id"], blocked=row["gateway"]["blocked"])) + "\n"
                for row in rows),
        encoding="utf-8",
    )
    return samples, records


def test_export_samples_includes_messages_and_success_flag(tmp_path):
    samples, records = _write(tmp_path, [
        _sample("r-success", attack=True, success=True),
        _sample("r-failed", attack=True, success=False, blocked=True),
    ])
    rows = export.export_samples(samples, records, "c-test", lab_id="vulnado")

    assert [row["request_id"] for row in rows] == ["r-success", "r-failed"]
    first = rows[0]
    assert first["schema"] == export.EXPORT_SCHEMA
    assert first["lab_id"] == "vulnado"
    assert first["attack_success"] is True
    assert first["success_evidence"] == ["query_struct_diff"]
    assert first["request"]["method"] == "POST"
    assert first["request"]["path"] == "/login"
    assert "admin' OR '1'='1" in first["request"]["body_text"]
    assert first["response"]["status"] == 401
    assert "Unauthorized" in first["response"]["body_text"]
    assert first["response"]["duration_ms"] == 4.2
    assert first["payload"]["family"] == "boolean"

    failed = rows[1]
    assert failed["attack_success"] is False
    assert failed["success_evidence"] == []
    # A blocked request never got a response message.
    assert failed["response"] is None


def test_export_samples_follows_request_id_order(tmp_path):
    samples, records = _write(tmp_path, [
        _sample("r-1", attack=True, success=True),
        _sample("r-2", attack=False, success=False),
    ])
    rows = export.export_samples(samples, records, "c-test", request_ids=["r-2", "r-1"])
    assert [row["request_id"] for row in rows] == ["r-2", "r-1"]


def test_sample_detail_returns_one_sample_with_messages(tmp_path):
    samples, records = _write(tmp_path, [
        _sample("r-success", attack=True, success=True),
        _sample("r-failed", attack=True, success=False, blocked=True),
    ])
    detail = export.sample_detail(samples, records, "c-test", "r-success", lab_id="vulnado")
    assert detail["request_id"] == "r-success"
    assert detail["attack_success"] is True
    assert detail["request"]["body_text"]
    assert detail["response"]["status"] == 401
    assert export.sample_detail(samples, records, "c-test", "missing") is None


@pytest.fixture
def archive(tmp_path, monkeypatch):
    monkeypatch.setattr(server, "ROOT", tmp_path)
    monkeypatch.setattr(server, "load_campaign", lambda cid: {"campaign_id": cid, "lab_id": "vulnado",
                                                              "stage": "done", "config": {"lab_id": "vulnado"}})
    samples_dir = tmp_path / "dataset/samples"
    records_dir = tmp_path / "dataset/raw"
    samples_dir.mkdir(parents=True)
    records_dir.mkdir(parents=True)
    rows = [
        _sample("r-success", attack=True, success=True),
        _sample("r-failed", attack=True, success=False, blocked=True, detected=True),
        _sample("r-normal", attack=False, success=False, payload=False),
    ]
    (samples_dir / "c-test.jsonl").write_text(
        "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8",
    )
    (records_dir / "requests.jsonl").write_text(
        "".join(json.dumps(_record(row["request_id"], blocked=row["gateway"]["blocked"])) + "\n"
                for row in rows),
        encoding="utf-8",
    )
    with TestClient(server.app) as client:
        yield client


def test_export_endpoint_matches_review_filters(archive):
    client = archive
    response = client.get("/api/campaigns/c-test/export")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/x-ndjson")
    assert "attachment" in response.headers["content-disposition"]
    assert response.headers["x-export-count"] == "3"
    exported = [json.loads(line) for line in response.text.splitlines() if line.strip()]
    assert {row["request_id"] for row in exported} == {"r-success", "r-failed", "r-normal"}
    assert all("attack_success" in row and "request" in row and "response" in row for row in exported)

    assert client.get("/api/campaigns/c-test/export",
                      params={"category": "detected"}).headers["x-export-count"] == "1"
    assert client.get("/api/campaigns/c-test/export",
                      params={"category": "undetected"}).headers["x-export-count"] == "2"
    assert client.get("/api/campaigns/c-test/export",
                      params={"category": "success"}).headers["x-export-count"] == "1"
    # "全部" with "仅含 Payload" excludes the normal request without a payload.
    payload_only = client.get("/api/campaigns/c-test/export", params={"payload_only": "true"})
    assert payload_only.headers["x-export-count"] == "2"
    assert {json.loads(line)["request_id"] for line in payload_only.text.splitlines()
            if line.strip()} == {"r-success", "r-failed"}
    # Search applies to the export just as it does to the list.
    searched = client.get("/api/campaigns/c-test/export",
                          params={"category": "all", "q": "r-failed"})
    assert searched.headers["x-export-count"] == "1"


def test_review_and_export_filter_by_response_status(archive):
    client = archive
    data = client.get("/api/campaigns/c-test/review", params={"status": "401"}).json()
    assert data["statuses"] == ["401", "500", "none"]
    assert [row["request_id"] for row in data["items"]] == ["r-success"]
    assert data["matched"] == 1

    blocked = client.get("/api/campaigns/c-test/review", params={"status": "none"}).json()
    assert [row["request_id"] for row in blocked["items"]] == ["r-failed"]

    # A status filter combines with the other review filters and counts.
    combined = client.get("/api/campaigns/c-test/review",
                          params={"status": "401", "category": "detected"}).json()
    assert combined["matched"] == 0 and combined["counts"]["all"] == 1

    invalid = client.get("/api/campaigns/c-test/review", params={"status": "999"}).json()
    assert invalid["matched"] == 0

    exported = client.get("/api/campaigns/c-test/export", params={"status": "401"})
    assert exported.headers["x-export-count"] == "1"
    assert json.loads(exported.text.strip())["request_id"] == "r-success"
    none_export = client.get("/api/campaigns/c-test/export", params={"status": "none"})
    assert none_export.headers["x-export-count"] == "1"
    assert json.loads(none_export.text.strip())["request_id"] == "r-failed"


def test_sample_detail_endpoint(archive):
    client = archive
    response = client.get("/api/campaigns/c-test/samples/r-success")
    assert response.status_code == 200
    data = response.json()
    assert data["request_id"] == "r-success"
    assert data["attack_success"] is True
    assert "admin' OR '1'='1" in data["request"]["body_text"]
    assert data["response"]["status"] == 401
    assert "Unauthorized" in data["response"]["body_text"]
    assert data["ground_truth"]["query_before"] == "select * from users where username = '123' limit 1"
    assert "OR '1'='1'" in data["ground_truth"]["query_after"]

    blocked = client.get("/api/campaigns/c-test/samples/r-failed")
    assert blocked.status_code == 200
    assert blocked.json()["response"] is None
    assert client.get("/api/campaigns/c-test/samples/r-nope").status_code == 404
