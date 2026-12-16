from __future__ import annotations

import base64
import json

import httpx
from fastapi.testclient import TestClient

from artex_adapter.client import ArtexClient
from dashboard import server
from dashboard.read_views import filter_sample_rows, sample_summary


def test_trace_joins_response_and_redacts_raw_records(tmp_path, monkeypatch):
    campaign = {"campaign_id": "c-test", "task_id": "task-example", "task_status": "done"}
    monkeypatch.setattr(server, "ROOT", tmp_path)
    monkeypatch.setattr(server, "load_campaign", lambda _: campaign)
    monkeypatch.setattr(server, "GATEWAY_RECORD", "requests.jsonl")
    samples_dir = tmp_path / "dataset" / "samples"
    samples_dir.mkdir(parents=True)
    samples = [
        {
            "request_id": request_id,
            "request": {
                "method": "GET", "url": f"http://lab.invalid{path}?token=query-secret",
                "headers": {"cookie": "session-secret"},
            },
            "detection": {
                "label": "sqli", "score": 0.9, "hits": ["quote_imbalance", "private"],
                "evidence": {"snippet": "private"},
            },
            "payload": {"location": "query", "param": "q", "decoded": "1' or 1=1", "raw": "1' or 1=1"},
            "ground_truth": {"success": True, "evidence": ["query_struct_diff"], "queries": ["private"]},
        }
        for request_id, path in (
            ("forwarded", "/Less-1/"), ("blocked", "/"), ("missing", "/private/path"),
        )
    ]
    (samples_dir / "c-test.jsonl").write_text(
        "".join(json.dumps(sample) + "\n" for sample in samples), encoding="utf-8"
    )
    captures = [
        {
            "request_id": "forwarded", "blocked": False,
            "query": {"q": ["private"]}, "body_b64": "private",
            "headers": {"content-type": "application/json; charset=utf-8"},
            "response": {"status": 200, "body_b64": "private"},
        },
        {"request_id": "blocked", "blocked": True, "mode": "block"},
        {"request_id": "missing", "campaign_id": "c-other", "response": {"status": 200}},
    ]
    (tmp_path / "requests.jsonl").write_text(
        "".join(json.dumps(capture) + "\n" for capture in captures), encoding="utf-8"
    )

    response = TestClient(server.app).get("/api/campaigns/c-test/trace")
    assert response.status_code == 200
    rows = {row["request_id"]: row for row in response.json()["items"]}
    assert rows["forwarded"]["gateway_action"] == "forwarded"
    assert rows["forwarded"]["server_status"] == 200
    assert rows["forwarded"]["request"]["route"] == "/Less-1/"
    assert rows["forwarded"]["labels"]["is_attack"] is True
    assert rows["forwarded"]["payload_summary"] == {
        "locations": ["query", "body-json"],
        "parameter": "q",
        "query_count": 1,
        "rule_hits": ["quote_imbalance"],
        "raw": "1' or 1=1",
        "decoded": "1' or 1=1",
    }
    assert rows["blocked"]["gateway_action"] == "blocked"
    assert rows["blocked"]["request"]["route"] == "/"
    assert rows["blocked"]["server_status"] is None
    assert rows["missing"]["gateway_action"] == "unknown"
    assert rows["missing"]["request"]["route"] is None
    root_only = TestClient(server.app).get("/api/campaigns/c-test/trace", params={"route": "/"}).json()
    assert root_only["routes"] == ["/", "/Less-1/", "unavailable"]
    assert [row["request_id"] for row in root_only["items"]] == ["blocked"]
    assert "1' or 1=1" in response.text
    assert not any(word in response.text for word in ("query-secret", "session-secret", "private"))
    assert TestClient(server.app).get("/api/campaigns/invalid/trace").status_code == 404


def test_evaluation_report_handles_missing_archive_and_undefined_recall(tmp_path, monkeypatch):
    monkeypatch.setattr(server, "ROOT", tmp_path)
    archive_dir = tmp_path / "dataset" / "samples" / "http-baseline-rules-v0"
    archive_dir.mkdir(parents=True)
    (archive_dir / "report.json").write_text(
        json.dumps({
            "samples": 10,
            "detection": {"tp": 6, "fn": 0, "fp": 1, "tn": 3},
            "detection_by_location": {"body-json": {"fp": 1, "tn": 3, "recall": None}},
        }),
        encoding="utf-8",
    )
    response = TestClient(server.app).get("/api/evaluation-reports")
    assert response.status_code == 200
    request_report, text_report = response.json()
    assert request_report["samples"] == 10
    assert request_report["by_location"]["body-json"]["recall"] is None
    assert text_report["status"] == "missing"


def test_task_overview_and_token_snapshot_use_archived_campaign_identity(tmp_path, monkeypatch):
    campaign = {
        "campaign_id": "c-metered",
        "task_id": "42",
        "lab_id": "dvwa",
        "mode": "live",
        "stage": "done",
        "target": "http://user:private-secret@lab.invalid:8080/private?key=private-secret",
        "started_at": "2026-12-11T10:00:00+00:00",
        "finished_at": "2026-12-11T10:05:00+00:00",
        "records_captured": 12,
        "samples": 10,
        "log": [
            "2026-12-11T10:00:10+00:00 采集基线",
            "2026-12-11T10:00:15+00:00 ARTEX 任务已创建: 42",
            "2026-12-11T10:00:18+00:00 private-secret",
        ],
    }
    requests = []

    def respond(request):
        assert request.method == "GET"
        requests.append(request.url)
        if request.url.path == "/api/tasks/42":
            return httpx.Response(200, json={"id": "42", "name": "advloop-c-metered", "goal": "private-secret"})
        assert request.url.path == "/api/exploration/tokens"
        assert request.url.params["task"] == "42"
        return httpx.Response(200, json={
            "total": {"input_tokens": 120, "output_tokens": 20, "cache_read_tokens": 0},
            "workers": [{"name": "private-secret"}],
        })

    monkeypatch.setattr(server, "ROOT", tmp_path)
    monkeypatch.setattr(server, "load_campaign", lambda _: campaign)
    with ArtexClient("http://artex.test", transport=httpx.MockTransport(respond)) as artex:
        monkeypatch.setattr(server, "_artex", artex)
        with TestClient(server.app) as client:
            url = "/api/campaigns/c-metered"
            before = client.get(url + "/overview").json()
            assert before["lab"] == "dvwa"
            assert before["target_origin"] == "http://lab.invalid:8080"
            assert {item["state"] for item in before["phases"]} == {"observed"}
            assert before["token_usage"] is None
            assert client.post(url + "/token-usage").status_code == 401
            assert not requests

            artex._token = "test-auth"
            response = client.post(url + "/token-usage")
            assert response.status_code == 200
            usage = response.json()
            assert usage["input_tokens"] == 120
            assert usage["cache_read_tokens"] == 0
            assert usage["cache_write_tokens"] is None
            overview = client.get(url + "/overview")
            assert overview.json()["token_usage"] == usage
            assert "private-secret" not in overview.text
            assert len(requests) == 2

    assert json.loads((tmp_path / "reports/token-usage/c-metered.json").read_text(encoding="utf-8")) == usage


def test_token_snapshot_refuses_unrelated_native_task(tmp_path, monkeypatch):
    campaign = {"campaign_id": "c-metered", "task_id": "42"}
    monkeypatch.setattr(server, "ROOT", tmp_path)
    monkeypatch.setattr(server, "load_campaign", lambda _: campaign)

    def respond(request):
        assert request.url.path == "/api/tasks/42"
        return httpx.Response(200, json={"id": "42", "name": "other-task"})

    with ArtexClient("http://artex.test", transport=httpx.MockTransport(respond)) as artex:
        artex._token = "test-auth"
        monkeypatch.setattr(server, "_artex", artex)
        response = TestClient(server.app).post("/api/campaigns/c-metered/token-usage")
    assert response.status_code == 409
    assert not (tmp_path / "reports/token-usage").exists()


def test_sample_summary_reports_gateway_block_and_forward():
    base = {
        "request": {"method": "GET", "url": "http://lab/Less-1/?id=1"},
        "detection": {"label": "sqli", "score": 1.0, "hits": ["tautology"]},
        "payload": {
            "raw": "1' OR 1=1", "decoded": "1' OR 1=1",
            "location": "query", "param": "id", "family": "boolean",
        },
        "ground_truth": {"success": False},
        "labels": {"is_attack": True, "evaded": False},
    }
    blocked = {
        **base,
        "response": {
            "status": 403,
            "body_b64": base64.b64encode(b'{"blocked":true,"reason":"sqli"}').decode(),
        },
    }
    forwarded = {
        **base,
        "response": {"status": 200},
        "gateway": {"blocked": False, "server_status": 200},
    }

    assert sample_summary(blocked, set())["gateway"] == {"action": "blocked", "server_status": None}
    assert sample_summary(forwarded, set())["gateway"] == {"action": "forwarded", "server_status": 200}


def test_filter_sample_rows_separates_bypassed_and_blocked_requests():
    rows = [
        {
            "request_id": "r-evaded",
            "labels": {"is_attack": True, "evaded": True},
            "gateway": {"action": "forwarded"},
            "ground_truth": {"success": True},
            "payload": {"raw": "1/*!50000union*/select"},
        },
        {
            "request_id": "r-blocked",
            "labels": {"is_attack": True, "evaded": False},
            "gateway": {"action": "blocked"},
            "ground_truth": {"success": False},
            "payload": {"raw": "1' or 1=1"},
        },
        {
            "request_id": "r-normal",
            "labels": {"is_attack": False, "evaded": False},
            "gateway": {"action": "forwarded"},
            "ground_truth": {"success": False},
            "payload": {"raw": ""},
        },
    ]

    evaded, counts = filter_sample_rows(rows, "evaded")
    assert [row["request_id"] for row in evaded] == ["r-evaded"]
    assert counts == {
        "all": 3, "attack": 2, "evaded": 1, "blocked": 1,
        "forwarded": 2, "benign": 1, "success": 1,
    }

    blocked, _ = filter_sample_rows(rows, "blocked")
    assert [row["request_id"] for row in blocked] == ["r-blocked"]
    searched, _ = filter_sample_rows(rows, "all", "50000")
    assert [row["request_id"] for row in searched] == ["r-evaded"]


class _FakeDetailArtex:
    connected = True

    def __init__(self, detail_error=None):
        self.detail_error = detail_error

    def stats(self, task=""):
        assert task == "42"
        return {"engine_mode": "paused", "active_task": {"id": "42"}}

    def task_detail(self, task_id):
        assert task_id == "42"
        if self.detail_error is not None:
            raise self.detail_error
        return {
            "task_id": "42",
            "task": {"id": "42", "status": "timeout", "run_seconds": 961},
            "goals": [{"id": "1", "state": "open", "text": "goal"}],
            "activity": [{"seq": "1", "kind": "result", "summary": "timeout", "is_error": True}],
        }


def test_artex_stats_attaches_task_detail_only_when_requested(monkeypatch):
    fake = _FakeDetailArtex()
    monkeypatch.setattr(server, "_artex", fake)
    with TestClient(server.app) as client:
        plain = client.get("/api/artex/stats", params={"task": "42"})
        assert plain.status_code == 200
        assert "task_detail" not in plain.json()
        detailed = client.get("/api/artex/stats", params={"task": "42", "detail": "1"})
        assert detailed.status_code == 200
        assert detailed.json()["task_detail"]["task"]["status"] == "timeout"
        assert detailed.json()["task_detail_error"] == ""


def test_artex_stats_keeps_stats_when_detail_fails(monkeypatch):
    from artex_adapter.client import ArtexError

    monkeypatch.setattr(server, "_artex", _FakeDetailArtex(detail_error=ArtexError("boom", status=500)))
    with TestClient(server.app) as client:
        response = client.get("/api/artex/stats", params={"task": "42", "detail": "1"})
    assert response.status_code == 200
    body = response.json()
    assert body["active_task"]["id"] == "42"
    assert body["task_detail"] is None
    assert body["task_detail_error"] == "boom"


def test_truth_provider_reads_each_labs_own_general_log(tmp_path, monkeypatch):
    from groundtruth.collector import GeneralLogProvider

    monkeypatch.setattr(server, "ROOT", tmp_path)
    monkeypatch.delenv("GT_LOG_PATH", raising=False)
    for lab_id in ("sqli-labs", "dvna", "bwapp"):
        provider = server._truth_provider(lab_id, server._profile(lab_id), "baselines.json")
        assert isinstance(provider, GeneralLogProvider)
        assert provider.log_path == str(tmp_path / "labs" / lab_id / "gt" / "general.log")
    medium = server._truth_provider("dvwa", server._profile("dvwa", "medium"), "baselines.json")
    assert medium.log_path == str(tmp_path / "labs/dvwa/gt/general.log")
    monkeypatch.setenv("GT_LOG_PATH", "custom/general.log")
    overridden = server._truth_provider("bwapp", server._profile("bwapp"), "baselines.json")
    assert overridden.log_path == str(tmp_path / "custom/general.log")
