from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from dashboard import server
from dashboard.read_views import evaluation_reports


@pytest.fixture
def archive(tmp_path, monkeypatch):
    monkeypatch.setattr(server, "ROOT", tmp_path)
    monkeypatch.setattr(server, "load_campaign", lambda cid: {"campaign_id": cid, "stage": "done", "samples": 1})
    path = tmp_path / "dataset/samples/c-a.jsonl"
    path.parent.mkdir(parents=True)

    def write(rows):
        path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
        return path

    with TestClient(server.app) as client:
        yield client, write


URL = "/api/campaigns/c-a/review"


def test_review_index_uses_only_local_metadata(archive, monkeypatch):
    client, write = archive
    write([{"request_id": "r-1"}])
    campaign = {"campaign_id": "c-a", "stage": "done", "records_captured": 1,
                "task_id": "7", "log": ["private"], "config": {"key": "private"}, "metrics": {"recall": 1}}
    monkeypatch.setattr(server, "list_campaigns", lambda _: [campaign])
    monkeypatch.setattr(server, "_ensure_session", lambda: pytest.fail("must not contact remote services"))
    response = client.get("/api/review-index")
    assert response.status_code == 200
    assert "private" not in response.text and "metrics" not in response.text
    # The console graph needs task_id, but unrelated archive fields stay out.
    assert response.json()["campaign"]["task_id"] == "7"
    assert response.json()["campaign"]["review_revision"] == client.get(URL).json()["revision"]


def test_live_requests_show_observed_payload_for_every_request(archive, monkeypatch, tmp_path):
    client, write = archive
    write([])
    record_path = tmp_path / "dataset/raw/requests.jsonl"
    record_path.parent.mkdir(parents=True)
    records = [
        {"request_id": "r-sqli", "campaign_id": "c-a", "timestamp": "2026-12-14T07:37:52+00:00",
         "method": "POST", "path": "/app/usersearch", "query": {},
         "headers": {"user-agent": "curl/7.88.1"},
         "detection": {"label": "sqli", "score": 1.0}, "blocked": True},
        {"request_id": "r-page", "campaign_id": "c-a", "timestamp": "2026-12-14T07:37:53+00:00",
         "method": "GET", "path": "/learn", "query": {},
         "headers": {"user-agent": "curl/7.88.1"},
         "detection": {"label": "benign", "score": 0.0},
         "response": {"status": 200}, "blocked": False},
        {"request_id": "r-query", "campaign_id": "c-a", "timestamp": "2026-12-14T07:37:54+00:00",
         "method": "GET", "path": "/search", "query": {"q": ["apple"]},
         "headers": {"user-agent": "curl/7.88.1"},
         "detection": {"label": "benign", "score": 0.0},
         "response": {"status": 200}, "blocked": False},
        {"request_id": "r-header-sqli", "campaign_id": "c-a",
         "timestamp": "2026-12-14T07:37:55+00:00",
         "method": "GET", "path": "/learn", "query": {},
         "headers": {"user-agent": "curl/7.88.1 ' OR 1=1--"},
         "detection": {"label": "sqli", "score": 1.0}, "blocked": True},
    ]
    record_path.write_text("".join(json.dumps(row) + "\n" for row in records), encoding="utf-8")
    monkeypatch.setattr(server, "load_campaign",
                        lambda cid: {"campaign_id": cid, "stage": "done", "samples": 1,
                                     "record_byte_offset": 0})
    data = client.get("/api/campaigns/c-a/live-requests", params={"limit": 10}).json()
    items = {row["request_id"]: row for row in data["items"]}
    assert items["r-sqli"]["payload"]["raw"]
    # A benign page load with no query/body shows no "observed parameter":
    # the client User-Agent is not request input and must not be displayed.
    assert items["r-page"]["payload"]["raw"] == ""
    assert items["r-page"]["gateway_action"] == "forwarded"
    # Real parameter values are still shown for benign requests.
    assert items["r-query"]["payload"]["raw"] == "apple"
    assert items["r-query"]["payload"]["location"] == "query"
    # Header-only requests are shown when the detector flagged that header.
    assert items["r-header-sqli"]["payload"]["raw"] == "curl/7.88.1 ' OR 1=1--"


def test_live_review_falls_back_to_raw_records_with_categories(archive, monkeypatch, tmp_path):
    client, _write = archive
    # No sample archive yet: the round is still running.
    record_path = tmp_path / "dataset/raw/requests.jsonl"
    record_path.parent.mkdir(parents=True)
    records = [
        {"request_id": f"r-sqli-{n}", "campaign_id": "c-a", "timestamp": "2026-12-14T07:37:52+00:00",
         "method": "POST", "path": "/app/usersearch",
         "headers": {"user-agent": "curl/7.88.1"},
         "query": {"login": f"x' OR {n}=1-- "},
         "detection": {"label": "sqli", "score": 1.0}, "blocked": n % 2 == 0}
        for n in range(1, 4)
    ] + [
        {"request_id": "r-page", "campaign_id": "c-a", "timestamp": "2026-12-14T07:37:53+00:00",
         "method": "GET", "path": "/learn", "query": {},
         "headers": {"user-agent": "curl/7.88.1"},
         "detection": {"label": "benign", "score": 0.0},
         "response": {"status": 200}, "blocked": False},
    ]
    record_path.write_text("".join(json.dumps(row) + "\n" for row in records), encoding="utf-8")
    monkeypatch.setattr(server, "load_campaign",
                        lambda cid: {"campaign_id": cid, "stage": "running", "samples": 0,
                                     "record_byte_offset": 0})
    data = client.get("/api/campaigns/c-a/live-review", params={"limit": 2}).json()
    assert data["source"] == "live"
    # The default scope includes every request, benign ones too.
    assert data["scope_total"] == 4
    assert data["counts"]["all"] == 4
    assert data["counts"]["detected"] == 3
    assert data["counts"]["undetected"] == 1
    assert data["counts"]["success"] == 0
    assert data["matched"] == 4 and len(data["items"]) == 2
    second = client.get("/api/campaigns/c-a/live-review", params={"limit": 2, "offset": 2}).json()
    assert len(second["items"]) == 2
    undetected = client.get("/api/campaigns/c-a/live-review",
                            params={"limit": 10, "category": "undetected"}).json()
    assert undetected["matched"] == 1 and undetected["items"][0]["request_id"] == "r-page"
    success = client.get("/api/campaigns/c-a/live-review",
                         params={"limit": 10, "category": "success"}).json()
    assert success["matched"] == 0
    removed = client.get("/api/campaigns/c-a/live-review",
                         params={"limit": 10, "category": "blocked"}).json()
    assert removed["matched"] == 4


def test_live_review_uses_archive_when_finished(archive):
    client, write = archive
    rows = [
        {"request_id": "r-hit", "request": {"method": "GET", "url": "http://example.test/?id=1"},
         "payload": {"raw": "1' OR 1=1--", "decoded": "1' OR 1=1--"}, "labels": {"is_attack": True},
         "detection": {"label": "sqli"}, "ground_truth": {"success": True}},
        {"request_id": "r-miss", "request": {"method": "GET", "url": "http://example.test/?id=2"},
         "payload": {"raw": "1' OR 2=2--", "decoded": "1' OR 2=2--"}, "labels": {"is_attack": True},
         "detection": {"label": "benign"}, "ground_truth": {"success": True}},
        {"request_id": "r-page", "request": {"method": "GET", "url": "http://example.test/"},
         "payload": {"raw": ""}, "detection": {"label": "benign"},
         "ground_truth": {"success": False}},
    ]
    write(rows)
    data = client.get("/api/campaigns/c-a/live-review", params={"limit": 10}).json()
    assert data["source"] == "archive"
    assert data["scope_total"] == 3
    assert data["counts"]["detected"] == 1
    assert data["counts"]["undetected"] == 2
    assert data["counts"]["success"] == 2
    assert {row["request_id"] for row in data["items"]} == {"r-hit", "r-miss", "r-page"}
    success = client.get("/api/campaigns/c-a/live-review",
                         params={"limit": 10, "category": "success"}).json()
    assert success["matched"] == 2
    assert {row["request_id"] for row in success["items"]} == {"r-hit", "r-miss"}
    # The normal page load has no payload; it is only hidden when the list is
    # explicitly limited to payload-bearing requests.
    payload_only = client.get("/api/campaigns/c-a/live-review",
                              params={"limit": 10, "payload_only": 1}).json()
    assert payload_only["scope_total"] == 2
    assert {row["request_id"] for row in payload_only["items"]} == {"r-hit", "r-miss"}


def test_review_exposes_truth_success_for_live_bypass_rows(archive):
    client, write = archive
    write([{
        "request_id": "r-bypass",
        "payload": {"raw": "admin' OR '1'='1", "decoded": "admin' OR '1'='1",
                    "location": "body-json", "param": "username", "family": "boolean"},
        "detection": {"label": "benign"},
        "ground_truth": {"success": True, "evidence": ["query_struct_diff"]},
        "gateway": {"blocked": False, "server_status": 401},
    }])
    item = client.get(URL).json()["items"][0]
    assert item["truth_success"] is True
    assert item["prediction"]["label"] == "benign"
    assert item["gateway_action"] == "forwarded"
    assert item["evidence"] == ["query_struct_diff"]
    assert item["payload"]["parameter"] == "username"


def test_review_resolves_old_rows_by_archive_and_request(archive):
    client, write = archive
    rows = [
        {"request_id": f"r-{n}", "request": {"method": "GET", "url": "http://example.test/?token=url-secret"},
         "payload": {"raw": f"1' OR {n}=1--", "decoded": f"1' OR {n}=1--"}, "labels": {"is_attack": True},
         "detection": {"label": "sqli"}, "ground_truth": {"success": True}}
        for n in range(1, 86)
    ]
    write(rows + [{"campaign_id": "c-b", "request_id": "foreign"}])
    response = client.get(URL, params={"request_id": "r-25"})
    assert response.status_code == 200
    data = response.json()
    assert data["offset"] == 60 and data["items"][0]["request_id"] == "r-25"
    assert all(row["campaign_id"] == "c-a" for row in data["items"])
    assert "url-secret" not in response.text
    assert data["items"][0]["payload"]["raw"] == "1' OR 25=1--"
    summary = data["summary"]
    assert summary["total"] == summary["inherited"] == summary["pending"] == 85
    assert summary["conflicts"] == 1
    assert summary["detection"]["recall"] is None
    assert summary["detection"]["total"] == 0
    assert data["items"][0]["server_outcome"] == "unknown"
    assert client.get(URL, params={"request_id": "foreign"}).status_code == 404
    assert client.get("/api/campaigns/c-a/overview").json()["archived"] == 85
    assert client.get(URL, params={"route": "/", "q": "R-25"}).json()["matched"] == 1
    assert client.get(URL, params={"q": "OR 25=1"}).json()["matched"] == 1
    assert client.get(URL, params={"offset": 400}).json()["offset"] == 80
    assert client.get(URL, params={"category": "unknown"}).status_code == 422


def test_review_independent_labels_and_blocked_outcome(archive):
    client, write = archive
    base = {"request_label": "benign", "label_source": "human_review", "label_version": "v3",
            "prediction": {"label": "sqli"}}
    write([
        dict(base, request_id="fp", gateway_action="blocked", evidence_ref="e", server_outcome="success"),
        dict(base, request_id="missing", prediction={"error": "timeout"}),
        dict(base, request_id="tp", request_label="sqli", label_source="curated_case"),
        dict(base, request_id="fn", request_label="sqli", prediction={"label": "benign"}),
        dict(base, request_id="bad_source", label_source="inferred"),
        dict(base, request_id="bad_version", label_version="  "),
    ])
    result = client.get(URL).json()
    assert set(result["counts"]) == {"all", "undetected", "success", "detected"}
    assert result["counts"] == {"all": 6, "undetected": 1, "success": 0, "detected": 4}
    blocked = next(row for row in result["items"] if row["request_id"] == "fp")
    assert blocked["server_outcome"] == "not_observed"
    assert blocked["has_evidence"] is False
    assert client.get(URL, params={"category": "blocked"}).status_code == 422
    assert client.get(URL, params={"category": "pending"}).status_code == 422
    metrics = result["summary"]["detection"]
    assert metrics["fp"] == metrics["fn"] == metrics["tp"] == 1
    assert metrics["recall"] == 0.5
    assert metrics["valid_prediction_coverage"] == 0.75


def test_review_ambiguous_ids_excluded_even_when_filtered(archive):
    client, write = archive
    base = {"request_id": "dup", "request_label": "benign", "label_source": "human_review",
            "label_version": "v1", "detection": {"label": "benign"}}
    write([base, dict(base, request={"route": "/"}), {"request_id": ""}])
    data = client.get(URL).json()
    assert data["summary"]["ambiguous"] == 3
    assert data["summary"]["detection"]["total"] == 0
    assert client.get(URL, params={"request_id": "dup", "route": "/"}).status_code == 404


def test_review_cache_invalidation_and_partial_files(archive):
    client, write = archive
    assert not client.get(URL).json()["summary"]["present"]
    path = write([{"request_id": "first"}])
    before = client.get(URL).json()
    write([{"request_id": "another-row"}, {"request_id": "latest"}])
    after = client.get(URL).json()
    assert before["revision"] != after["revision"] and after["summary"]["total"] == 2
    path.write_text('{"request_id":', encoding="utf-8")
    assert client.get(URL).status_code == 503
    write([])
    assert client.get(URL).json()["summary"]["total"] == 0


def test_report_uses_scored_denominator_and_preserves_unknown(tmp_path):
    report = tmp_path / "http-baseline-rules-v0/report.json"
    report.parent.mkdir()
    detection = dict(tp=0, fn=0, tn=3, fp=0, recall=0, known_labels=4)
    report.write_text(json.dumps({"samples": 8, "detection": detection}), encoding="utf-8")
    result = evaluation_reports(tmp_path)[0]
    assert result["samples"] == 8 and result["detection"]["total"] == 3
    assert result["detection"]["recall"] is None and result["detection"]["precision"] is None
    assert result["detection"]["fpr"] == 0
    assert result["detection"]["valid_prediction_coverage"] == 0.75
    report.write_text(json.dumps({"samples": 1, "detection": detection}), encoding="utf-8")
    assert evaluation_reports(tmp_path)[0]["status"] == "invalid"


def test_payload_scope_and_bypass_categories(archive):
    client, write = archive
    write([
        {
            "request_id": "bypass",
            "payload": {"raw": "1' OR 1=1--", "decoded": "1' OR 1=1--"},
            "detection": {"label": "benign"},
            "ground_truth": {"success": True, "evidence": ["query_struct_diff"]},
            "gateway": {"blocked": False, "server_status": 200},
        },
        {
            "request_id": "detected",
            "payload": {"raw": "1 UNION SELECT 1"},
            "detection": {"label": "sqli"},
            "ground_truth": {"success": False},
            "gateway": {"blocked": False, "server_status": 403},
        },
        {
            "request_id": "normal",
            "request": {"method": "GET", "url": "http://lab/Less-1/?id=1"},
            "detection": {"label": "benign"},
            "ground_truth": {"success": False},
        },
        {
            "request_id": "plain-value",
            "payload": {"raw": "admin@example.com", "decoded": "admin@example.com"},
            "detection": {"label": "benign"},
            "ground_truth": {"success": True, "evidence": ["query_struct_diff"]},
            "gateway": {"blocked": False, "server_status": 200},
        },
    ])
    data = client.get(URL, params={"payload_only": 1}).json()
    assert data["scope_total"] == 3
    assert data["counts"]["all"] == 3
    # "Undetected" is just the observed answer: the detector said benign and
    # the request carried a payload. No bypass judgement is applied here.
    assert data["counts"]["undetected"] == 2
    assert data["counts"]["detected"] == 1
    assert {row["request_id"] for row in data["items"]} == {"bypass", "detected", "plain-value"}
    plain = next(row for row in data["items"] if row["request_id"] == "plain-value")
    assert plain["undetected"] is True

    undetected = client.get(URL, params={"payload_only": 1, "category": "undetected"}).json()
    assert undetected["matched"] == 2
    assert {row["request_id"] for row in undetected["items"]} == {"bypass", "plain-value"}
    detected = client.get(URL, params={"payload_only": 1, "category": "detected"}).json()
    assert detected["matched"] == 1 and detected["items"][0]["request_id"] == "detected"
