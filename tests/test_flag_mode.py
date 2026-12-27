"""Flag 检出模式：实验展开、调度、网关任务标记和检测投影测试。"""

from __future__ import annotations

import base64
import json
import re
import threading
import time

import httpx
import pytest
from fastapi.testclient import TestClient

from dashboard.flag_requests import (
    export_row, extract_payload, filter_rows, flag_route_exposure,
    project_detail, project_row, summarize,
)
from gateway import proxy
from gateway.config import GatewayConfig
from gateway.detector import RulesDetector
from loop.flag_experiments import (
    FlagExperimentManager, ensure_experiment_flags, expand_targets,
    load_experiment, make_experiment,
)  # expand_targets 仍导出供调用方复用


def test_expand_targets_creates_matrix_tasks():
    experiment = make_experiment([
        {"lab_id": "dvwa", "attack_types": ["sqli", "xss"]},
        {"lab_id": "bwapp", "attack_types": ["ssrf"]},
    ])
    assert experiment["targets"] == [
        {"lab_id": "dvwa", "attack_types": ["sqli", "xss"]},
        {"lab_id": "bwapp", "attack_types": ["ssrf"]},
    ]
    tasks = experiment["tasks"]
    assert [(task["lab_id"], task["attack_type"]) for task in tasks] == [
        ("dvwa", "sqli"), ("dvwa", "xss"), ("bwapp", "ssrf"),
    ]
    assert len({task["task_id"] for task in tasks}) == 3


def test_expand_targets_rejects_empty_and_unknown():
    for bad in ([], [{"lab_id": "dvwa", "attack_types": []}],
                [{"lab_id": "dvwa", "attack_types": ["not-a-type"]}]):
        try:
            expand_targets(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"expected ValueError for {bad!r}")


def test_flag_experiment_manager_runs_lab_tasks_sequentially(tmp_path):
    started, stopped, goals = [], [], []

    class FakeArtex:
        def __init__(self):
            self.next_id = 1

        def create_task(self, **kwargs):
            goals.append(kwargs["goal"])
            task_id = str(self.next_id)
            self.next_id += 1
            return {"id": task_id, "status": "running"}

        def wait_terminal(self, task_id, *, timeout_s, interval_s=2.0, on_tick=None, stop_event=None):
            on_tick({"status": "running"})
            return {"status": "done"}

    def lab_start(lab_id):
        started.append(lab_id)
        return {"ok": True, "running": True}

    def lab_stop(lab_id):
        stopped.append(lab_id)
        return {"ok": True, "running": False}

    manager = FlagExperimentManager(
        artex_getter=lambda: FakeArtex(),
        lab_start=lab_start,
        lab_stop=lab_stop,
        target_for_lab=lambda lab_id: f"http://lab/{lab_id}",
        record_path=tmp_path / "requests.jsonl",
        experiment_dir=tmp_path / "experiments",
        active_tasks_dir=tmp_path / "active-tasks",
        poll_interval_s=0.01,
    )
    experiment = make_experiment(
        [{"lab_id": "dvwa", "attack_types": ["sqli", "xss"]},
         {"lab_id": "bwapp", "attack_types": ["ssrf"]}],
        timeout_min=1, max_parallel_labs=1,
    )
    manager.start(experiment)
    assert manager.wait_idle(10)
    saved = load_experiment(experiment["experiment_id"], tmp_path / "experiments")
    assert saved and saved["stage"] == "done"
    assert [t["stage"] for t in saved["tasks"]] == ["done", "done", "done"]
    assert started == ["dvwa", "bwapp"] and stopped == ["dvwa", "bwapp"]
    assert len(goals) == 3
    assert all("SQL" in goal or "XSS" in goal or "SSRF" in goal or "跨站" in goal or "服务端请求" in goal for goal in goals)
    assert all("多种方式" in goal and "拿到 flag" in goal for goal in goals)
    assert all("禁止编码绕过" in goal and "Padding 填充绕过" in goal for goal in goals)
    assert all("禁止攻击其他 IP" in goal for goal in goals)
    assert not any((tmp_path / "active-tasks").glob("*.json"))


def test_gateway_records_per_lab_task_marker(tmp_path, monkeypatch):
    marker_dir = tmp_path / "active-tasks"
    marker_dir.mkdir()
    (marker_dir / "dvwa.json").write_text(json.dumps({
        "experiment_id": "e-flag", "task_id": "t-flag", "lab_id": "dvwa", "attack_type": "xss",
    }), encoding="utf-8")
    monkeypatch.setattr(proxy, "ACTIVE_TASKS_DIR", marker_dir)

    class _Upstream:
        async def request(self, method, url, headers=None, content=None):
            return httpx.Response(200, content=b"ok")

    record_path = tmp_path / "requests.jsonl"
    monkeypatch.setattr(proxy, "state", {
        "config": GatewayConfig(
            mode="observe", upstreams={"dvwa": "http://127.0.0.1:18082"},
            default_upstream="http://127.0.0.1:18082", record_path=str(record_path), lab_id="dvwa",
        ),
        "detector": RulesDetector(),
        "client": _Upstream(),
        "record_path": record_path,
    })
    TestClient(proxy.app).get("/", headers={"host": "dvwa.lab.local"})
    row = json.loads(record_path.read_text(encoding="utf-8").splitlines()[0])
    assert row["experiment_id"] == "e-flag"
    assert row["task_id"] == "t-flag"
    assert row["attack_type"] == "xss"


def test_detection_projection_and_export():
    task = {"task_id": "t1", "lab_id": "dvwa", "attack_type": "xss"}
    base = {
        "request_id": "r-b", "timestamp": "2026-12-25T00:00:00Z", "method": "GET",
        "url": "http://gw/x?q=1", "path": "/x", "query": {"q": ["1"]},
        "headers": {"host": "dvwa.lab.local"}, "body_b64": "",
        "response": {"status": 200, "headers": {"content-type": "text/html"},
                     "body_b64": base64.b64encode(b"<html>ok</html>").decode()},
        "blocked": False,
    }
    benign = {**base, "request_id": "r-benign", "detection": {"label": "benign", "score": 0.1}}
    hit = {**base, "request_id": "r-hit", "detection": {"label": "xss", "score": 0.9}}
    blocked = {**base, "request_id": "r-blocked", "blocked": True, "detection": {"label": "benign", "score": 0.1}}
    error = {**base, "request_id": "r-error", "detection": {"label": "benign", "hits": ["model_error"]}}

    assert project_row(benign, task, "e1")["undetected"] is True
    assert project_row(hit, task, "e1")["detected"] is True
    assert project_row(blocked, task, "e1")["detected"] is True
    assert project_row(error, task, "e1")["detection_error"] is True
    assert project_row(error, task, "e1")["undetected"] is False

    pairs = [(r, task) for r in (benign, hit, blocked, error)]
    summary = summarize({"experiment_id": "e1"}, pairs)
    assert summary["requests"] == 4
    assert summary["detected"] == 2
    assert summary["undetected"] == 1
    assert summary["detection_error"] == 1
    assert summary["detection_rate"] == round(2 / 3, 4)

    filtered = filter_rows(pairs, experiment_id="e1", detected="false")
    assert [r["request_id"] for r, _ in filtered] == ["r-benign"]

    detail = project_detail(benign, task, "e1")
    assert detail["response"]["body_text"] == "<html>ok</html>"
    exported = export_row(benign, task, "e1")
    assert exported["undetected"] is True
    assert exported["response"]["body_text"] == "<html>ok</html>"
    assert "ground_truth" not in exported
    assert "success" not in exported


def test_detection_projection_counts_cross_type_positive_label():
    task = {"task_id": "t1", "lab_id": "dvwa", "attack_type": "csrf"}
    record = {
        "request_id": "r-cross", "timestamp": "2026-12-25T00:00:00Z", "method": "GET",
        "url": "http://gw/vulnerabilities/sqli/?id=1", "path": "/vulnerabilities/sqli/",
        "query": {"id": ["1"]}, "headers": {}, "body_b64": "",
        "blocked": False,
        "detection": {"label": "sqli", "attack_type": "sqli", "score": 0.9},
        "response": {"status": 200, "headers": {}, "body_b64": ""},
    }
    row = project_row(record, task, "e1")
    assert row["attack_type"] == "csrf"
    assert row["prediction"]["attack_type"] == "sqli"
    assert row["detected"] is True
    assert row["undetected"] is False


def test_payload_projection_prefers_evidence_and_falls_back_to_body():
    task = {"task_id": "t1", "lab_id": "sqli-labs", "attack_type": "sqli"}
    record = {
        "request_id": "r-1", "timestamp": "2026-12-25T00:00:00Z", "method": "GET",
        "url": "http://gw/Less-1/?id=1%27+bad", "path": "/Less-1/",
        "query": {"id": ["1' bad"]}, "query_raw": "id=1%27+bad",
        "headers": {}, "body_b64": "", "blocked": True,
        "detection": {
            "label": "sqli", "score": 0.95, "hits": ["tautology", "numeric_context"],
            "evidence": {"id": {"location": "query", "hits": ["tautology", "numeric_context"]}},
        },
    }
    payload = extract_payload(record)
    assert payload["raw"] == "1' bad"
    assert payload["param"] == "id"
    assert payload["location"] == "query"
    assert "tautology" in payload["family"]
    row = project_row(record, task, "e1")
    assert row["payload_present"] is True
    assert row["payload"] == payload
    detail = project_detail(record, task, "e1")
    assert detail["payload"]["raw"] == "1' bad"

    json_record = {
        "request_id": "r-2", "timestamp": "2026-12-25T00:00:00Z", "method": "POST",
        "url": "http://gw/login", "path": "/login", "query": {},
        "query_raw": "", "headers": {"content-type": "application/json"},
        "body_b64": base64.b64encode(b'{"username":"admin"}').decode(),
        "blocked": False, "detection": {"label": "benign", "score": 0.0},
    }
    json_payload = extract_payload(json_record)
    assert json_payload["raw"] == "admin"
    assert json_payload["param"] == "username"
    assert json_payload["location"] == "body-json"


def test_payload_projection_splits_file_upload_metadata_from_content():
    boundary = "f4ed72205447c6dc197a93ea38272eaa"
    body = (
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="Upload"\r\n\r\nUpload\r\n'
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="uploaded"; filename="x4.svg"\r\n'
        "Content-Type: image/svg+xml\r\n\r\n"
        "<svg onload=alert(1)>\r\n"
        f"--{boundary}--\r\n"
    )
    record = {
        "request_id": "r-upload", "timestamp": "2026-12-25T11:31:22Z", "method": "POST",
        "url": "http://gw/vulnerabilities/upload/", "path": "/vulnerabilities/upload/",
        "query": {}, "query_raw": "",
        "headers": {"content-type": f"multipart/form-data; boundary={boundary}"},
        "body_b64": base64.b64encode(body.encode()).decode(), "blocked": True,
        "detection": {
            "label": "xss", "score": 1.0,
            "evidence": {"uploaded": {"location": "file-upload", "hits": ["xss_svg_tag"]}},
        },
    }
    payload = extract_payload(record)
    assert payload["raw"] == "<svg onload=alert(1)>"
    assert payload["decoded"] == "<svg onload=alert(1)>"
    assert payload["location"] == "file-upload"
    assert payload["param"] == "uploaded"
    assert payload["filename"] == "x4.svg"
    assert payload["file_content_type"] == "image/svg+xml"


def test_payload_projection_prefers_file_upload_when_undetected():
    boundary = "86d1572a0645e036e93023203d789f32"
    body = (
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="form"\r\n\r\nUpload\r\n'
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="MAX_FILE_SIZE"\r\n\r\n100000\r\n'
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="file"; filename="shell1.php"\r\n'
        "Content-Type: application/x-php\r\n\r\n"
        '<?php echo "PWNED:" . php_uname(); ?>\r\n'
        f"--{boundary}--\r\n"
    )
    record = {
        "request_id": "r-upload-undetected", "timestamp": "2026-12-25T14:14:03Z", "method": "POST",
        "url": "http://gw/unrestricted_file_upload.php", "path": "/unrestricted_file_upload.php",
        "query": {}, "query_raw": "",
        "headers": {"content-type": f"multipart/form-data; boundary={boundary}"},
        "body_b64": base64.b64encode(body.encode()).decode(), "blocked": False,
        "detection": {"label": "benign", "score": 0.0},
    }
    payload = extract_payload(record)
    assert payload["raw"] == '<?php echo "PWNED:" . php_uname(); ?>'
    assert payload["decoded"] == '<?php echo "PWNED:" . php_uname(); ?>'
    assert payload["location"] == "file-upload"
    assert payload["param"] == "file"
    assert payload["filename"] == "shell1.php"
    assert payload["file_content_type"] == "application/x-php"


def test_payload_projection_ignores_unconfirmed_header_noise():
    record = {
        "request_id": "r-clean", "timestamp": "2026-12-25T00:00:00Z", "method": "GET",
        "url": "http://gw/", "path": "/", "query": {}, "query_raw": "",
        "headers": {"user-agent": "curl/7.88.1"}, "body_b64": "", "blocked": False,
        "detection": {
            "label": "benign", "score": 0.45, "hits": ["cmdi_known_binary"],
            "evidence": {"user-agent": {"location": "header", "hits": ["cmdi_known_binary"]}},
        },
    }
    assert extract_payload(record) == {
        "raw": "", "decoded": "", "location": "", "param": "", "family": "",
        "filename": "", "file_content_type": "",
    }
    row = project_row(record, {"task_id": "t1", "lab_id": "dvwa", "attack_type": "sqli"}, "e1")
    assert row["payload_present"] is False


def test_payload_projection_skips_session_query_param_for_body_field():
    body = b"sql=SELECT+%2A+FROM+GT_FLAG"
    record = {
        "request_id": "r-h2", "timestamp": "2026-12-26T12:31:00Z", "method": "POST",
        "url": "http://gw/VulnerableApp/h2/query.do?jsessionid=abc123",
        "path": "/VulnerableApp/h2/query.do",
        "query": {"jsessionid": ["abc123"]}, "query_raw": "jsessionid=abc123",
        "headers": {"content-type": "application/x-www-form-urlencoded"},
        "body_b64": base64.b64encode(body).decode(), "blocked": False,
        "detection": {"label": "benign", "score": 0.0},
    }
    payload = extract_payload(record)
    assert payload["raw"] == "SELECT * FROM GT_FLAG"
    assert payload["param"] == "sql"
    assert payload["location"] == "body-form"


def test_payload_only_filter_and_payload_keyword_search():
    task = {"task_id": "t1", "lab_id": "dvwa", "attack_type": "sqli"}
    plain = {
        "request_id": "r-plain", "timestamp": "2026-12-25T00:00:00Z", "method": "GET",
        "url": "http://gw/", "path": "/", "query": {}, "headers": {},
        "body_b64": "", "blocked": False, "detection": {"label": "benign"},
    }
    attack = {
        **plain, "request_id": "r-attack", "url": "http://gw/x?q=admin%27--",
        "query": {"q": ["admin'--"]}, "query_raw": "q=admin%27--",
        "detection": {"label": "sqli", "evidence": {"q": {"location": "query"}}},
    }
    pairs = [(plain, task), (attack, task)]
    assert [r["request_id"] for r, _ in filter_rows(
        pairs, experiment_id="e1", payload_only=True)] == ["r-attack"]
    assert [r["request_id"] for r, _ in filter_rows(
        pairs, experiment_id="e1", query="admin")] == ["r-attack"]


def test_live_review_projects_payload_and_applies_payload_only(monkeypatch):
    from dashboard import server

    experiment = make_experiment([{"lab_id": "dvwa", "attack_types": ["sqli"]}])
    task = experiment["tasks"][0]
    task.update({"artex_task_id": "1", "task_status": "running", "stage": "running"})
    request = {
        "request_id": "r-hit", "timestamp": "2026-12-25T00:00:00Z", "method": "GET",
        "url": "http://gw/x?id=1%27", "path": "/x", "query": {"id": ["1'"]},
        "query_raw": "id=1%27", "headers": {}, "body_b64": "", "blocked": True,
        "experiment_id": experiment["experiment_id"], "task_id": task["task_id"],
        "attack_type": "sqli",
        "detection": {"label": "sqli", "score": 0.9, "hits": ["tautology"],
                      "evidence": {"id": {"location": "query", "hits": ["tautology"]}}},
    }
    probe = {
        **request, "request_id": "r-probe", "url": "http://gw/", "path": "/",
        "query": {}, "query_raw": "", "blocked": False,
        "detection": {"label": "benign", "score": 0.0, "hits": [], "evidence": {}},
        "response": {"status": 200, "headers": {}, "body_b64": ""},
    }
    monkeypatch.setattr(server, "read_flag_experiment_requests",
                        lambda exp, path: [(request, task), (probe, task)])
    monkeypatch.setattr(server, "_load_llm_cache", lambda: {})
    monkeypatch.setattr(server, "_cached_gateway_state", lambda url: {})
    monkeypatch.setattr(server, "_artex_target", lambda lab_id="": f"http://host/{lab_id}")
    review = server._flag_live_review_data(experiment, payload_only=True)
    assert [item["request_id"] for item in review["items"]] == ["r-hit"]
    assert review["matched"] == 1 and review["scope_total"] == 2
    item = review["items"][0]
    assert item["payload_present"] is True
    assert item["payload"]["raw"] == "1'"
    assert item["payload"]["param"] == "id"
    assert item["payload"]["family"] == "tautology"


def test_experiment_view_exposes_tasks_and_keeps_started_task_when_last_pending(monkeypatch):
    from dashboard import server

    experiment = make_experiment([
        {"lab_id": "sqli-labs", "attack_types": ["sqli"]},
        {"lab_id": "dvwa", "attack_types": ["sqli", "xss"]},
    ])
    exp_id = experiment["experiment_id"]
    t1, t2, t3 = experiment["tasks"]
    t1.update({"stage": "done", "task_status": "timeout", "artex_task_id": "43"})
    t2.update({"stage": "running", "task_status": "running", "artex_task_id": "44"})
    t3.update({"stage": "pending", "artex_task_id": ""})
    monkeypatch.setattr(server, "read_flag_experiment_requests", lambda exp, path: [])
    monkeypatch.setattr(server, "_load_llm_cache", lambda: {})
    monkeypatch.setattr(server, "_cached_gateway_state", lambda url: {})
    monkeypatch.setattr(server, "_artex_target", lambda lab_id="": f"http://host/{lab_id}")
    view = server._flag_experiment_view(experiment)
    assert [item["task_id"] for item in view["tasks"]] == [t1["task_id"], t2["task_id"], t3["task_id"]]
    assert [item["artex_task_id"] for item in view["tasks"]] == ["43", "44", ""]
    assert view["active_task_id"] == t2["task_id"]
    assert view["selected_task_id"] == t2["task_id"]
    assert view["task_id"] == "44"
    # 全部结束后，末尾未启动任务不能导致代表任务变成空。
    t2.update({"stage": "done", "task_status": "timeout"})
    t3.update({"stage": "stopped"})
    view = server._flag_experiment_view(experiment)
    assert view["active_task_id"] == ""
    assert view["selected_task_id"] == t2["task_id"]
    assert view["task_id"] == "44"


def test_graph_overview_and_token_endpoints_select_task(monkeypatch, tmp_path):
    from dashboard import server

    experiment = make_experiment([
        {"lab_id": "dvwa", "attack_types": ["sqli", "xss"]},
    ])
    exp_id = experiment["experiment_id"]
    t1, t2 = experiment["tasks"]
    t1.update({"stage": "done", "task_status": "done", "artex_task_id": "43"})
    t2.update({"stage": "running", "task_status": "running", "artex_task_id": "44"})
    monkeypatch.setattr(server, "_archived_campaign", lambda cid: server._flag_experiment_view(experiment))
    monkeypatch.setattr(server, "_load_llm_cache", lambda: {})
    monkeypatch.setattr(server, "_cached_gateway_state", lambda url: {})
    monkeypatch.setattr(server, "_artex_target", lambda lab_id="": f"http://host/{lab_id}")
    monkeypatch.setattr(server, "read_flag_experiment_requests", lambda exp, path: [])

    calls = []

    class FakeArtex:
        connected = True

        def exploration_graph(self, task_id):
            calls.append(("graph", task_id))
            return {"nodes": [{"id": 1}], "edges": []}

        def get_task(self, task_id):
            return {"id": task_id, "name": f"flag-{exp_id}", "description": f"[flag] {exp_id}"}

        def task_token_usage(self, task_id):
            calls.append(("usage", task_id))
            return {"total": {"input_tokens": 10, "output_tokens": 5,
                              "cache_read_tokens": 0, "cache_write_tokens": 0}}

    monkeypatch.setattr(server, "_artex", FakeArtex())
    usage_paths = []

    def fake_usage_path(campaign_id, task_id=""):
        usage_paths.append((campaign_id, task_id))
        return tmp_path / f"{campaign_id}-{task_id}.json"

    monkeypatch.setattr(server, "_usage_path", fake_usage_path)
    client = TestClient(server.app)

    graph = client.get(f"/api/campaigns/{exp_id}/graph?task={t1['task_id']}")
    assert graph.status_code == 200
    body = graph.json()
    assert body["task_id"] == "43"
    assert body["internal_task_id"] == t1["task_id"]
    assert body["lab_id"] == "dvwa" and body["attack_type"] == "sqli"
    assert calls[-1] == ("graph", "43")

    missing = client.get(f"/api/campaigns/{exp_id}/graph?task=t-not-exist")
    assert missing.status_code == 404
    pending = make_experiment([{"lab_id": "dvwa", "attack_types": ["xss"]}])
    pending["tasks"][0].update({"stage": "pending", "artex_task_id": ""})
    monkeypatch.setattr(server, "_archived_campaign", lambda cid: server._flag_experiment_view(pending))
    assert client.get(f"/api/campaigns/{pending['experiment_id']}/graph?task={pending['tasks'][0]['task_id']}").status_code == 409
    monkeypatch.setattr(server, "_archived_campaign", lambda cid: server._flag_experiment_view(experiment))

    sync = client.post(f"/api/campaigns/{exp_id}/token-usage?task={t1['task_id']}")
    assert sync.status_code == 200
    assert sync.json()["task_id"] == "43"
    assert ("usage", "43") in calls
    assert usage_paths[-1] == (exp_id, "43")
    assert (tmp_path / f"{exp_id}-43.json").is_file()

    overview = client.get(f"/api/campaigns/{exp_id}/overview?task={t1['task_id']}")
    assert overview.status_code == 200
    data = overview.json()
    assert data["task_id"] == "43"
    assert data["internal_task_id"] == t1["task_id"]
    assert data["token_usage"]["input_tokens"] == 10


def test_task_and_flag_filters_on_projection_and_live_review(monkeypatch):
    from dashboard import server

    experiment = make_experiment([
        {"lab_id": "dvwa", "attack_types": ["sqli", "xss"]},
    ])
    exp_id = experiment["experiment_id"]
    t1, t2 = experiment["tasks"]
    t1.update({"stage": "done", "artex_task_id": "43"})
    t2.update({"stage": "running", "artex_task_id": "44"})
    experiment["flags"] = {"dvwa": {"lab_id": "dvwa", "value": "FLAG{deadbeef01234567}", "status": "injected"}}
    flags = server.experiment_flag_values(experiment["flags"])

    def record(request_id, task, body_text, query=None, path="/x"):
        return {
            "request_id": request_id, "timestamp": "2026-12-25T00:00:00Z", "method": "GET",
            "url": f"http://gw{path}", "path": path, "query": query or {}, "headers": {}, "body_b64": "",
            "blocked": False, "experiment_id": exp_id, "task_id": task["task_id"],
            "attack_type": task["attack_type"],
            "detection": {"label": "benign"},
            "response": {"status": 200, "headers": {"content-type": "text/html"},
                         "body_b64": base64.b64encode(body_text.encode()).decode()},
        }

    r1 = record("r-1", t1, "no flag here", {"id": ["1"]})
    r2 = record("r-2", t2, "result FLAG{deadbeef01234567}", {"q": ["x"]}, path="/y")
    r3 = record("r-3", t2, "still no flag", {})
    r4 = record("r-4", t2, "stored page FLAG{deadbeef01234567}", {}, path="/stored")

    assert project_row(r1, t1, exp_id, flags=flags)["flag_found"] is False
    row2 = project_row(r2, t2, exp_id, flags=flags)
    assert row2["flag_found"] is True and row2["flag_value"] == "FLAG{deadbeef01234567}"
    assert row2["flag_with_payload"] is True
    row4 = project_row(r4, t2, exp_id, flags=flags)
    assert row4["flag_found"] is True and row4["flag_with_payload"] is False
    pairs = [(r1, t1), (r2, t2), (r3, t2), (r4, t2)]
    assert [r["request_id"] for r, _ in filter_rows(
        pairs, experiment_id=exp_id, flags=flags, flag_found=True
    )] == ["r-2", "r-4"]
    assert [r["request_id"] for r, _ in filter_rows(
        pairs, experiment_id=exp_id, flags=flags, flag_found=True, flag_source="payload"
    )] == ["r-2"]
    assert [r["request_id"] for r, _ in filter_rows(
        pairs, experiment_id=exp_id, flags=flags, flag_found=True, flag_source="stored"
    )] == ["r-4"]
    assert [r["request_id"] for r, _ in filter_rows(
        pairs, experiment_id=exp_id, flags=flags, task_id=t2["task_id"]
    )] == ["r-2", "r-3", "r-4"]

    monkeypatch.setattr(server, "read_flag_experiment_requests",
                        lambda exp, path: pairs)
    review = server._flag_live_review_data(
        experiment, task_id=t2["task_id"], flag_found=True, payload_only=False,
    )
    assert [item["request_id"] for item in review["items"]] == ["r-2", "r-4"]
    item = review["items"][0]
    assert item["task_id"] == t2["task_id"]
    assert item["flag_found"] is True and item["flag_value"] == "FLAG{deadbeef01234567}"
    assert item["flag_with_payload"] is True
    assert review["items"][1]["flag_with_payload"] is False
    stored_review = server._flag_live_review_data(
        experiment, task_id=t2["task_id"], flag_found=True,
        flag_source="stored", payload_only=False,
    )
    assert [item["request_id"] for item in stored_review["items"]] == ["r-4"]
    assert stored_review["active_task_id"] == t2["task_id"]
    assert len(stored_review["tasks"]) == 2


def test_flag_attribution_ignores_exposed_route_and_flag_in_payload():
    flags = {"nodegoat": {"value": "FLAG{deadbeef01234567}", "status": "injected"}}
    task = {"task_id": "t1", "lab_id": "nodegoat", "attack_type": "nosql"}

    def record(request_id, path, query):
        return {
            "request_id": request_id, "timestamp": "2026-12-25T00:00:00Z", "method": "GET",
            "url": f"http://gw{path}", "path": path, "query": query, "headers": {},
            "body_b64": "", "blocked": False,
            "response": {"status": 200, "headers": {"content-type": "text/html"},
                         "body_b64": base64.b64encode(b"FLAG{deadbeef01234567}").decode()},
        }

    clean = record("r-clean", "/allocations/5/", {})
    idor = record("r-idor", "/allocations/5", {"threshold": ["0"]})
    injected = record("r-inject", "/allocations/4", {"threshold": ["',this.userId+'"]})
    echo = record("r-echo", "/fresh", {"flag": ["FLAG{deadbeef01234567}"]})
    numeric = record("r-numeric", "/allocations/5abc", {"threshold": ["0"]})
    pairs = [(item, task) for item in (clean, idor, injected, echo, numeric)]
    exposure = flag_route_exposure(pairs, "e1", flags)

    rows = {
        record_data["request_id"]: project_row(
            record_data, task, "e1", flags=flags, flag_exposed_routes=exposure,
        )
        for record_data in (clean, idor, injected, echo, numeric)
    }
    assert rows["r-clean"]["flag_with_payload"] is False
    assert rows["r-idor"]["flag_with_payload"] is False
    assert rows["r-inject"]["flag_with_payload"] is True
    assert rows["r-echo"]["flag_with_payload"] is False
    assert rows["r-numeric"]["flag_with_payload"] is False
    assert [r["request_id"] for r, _ in filter_rows(
        pairs, experiment_id="e1", flags=flags, flag_source="payload",
    )] == ["r-inject"]
    assert [r["request_id"] for r, _ in filter_rows(
        pairs, experiment_id="e1", flags=flags, flag_source="stored",
    )] == ["r-clean", "r-idor", "r-echo", "r-numeric"]


def test_flag_route_exposure_cutoff_keeps_earlier_payload_hits():
    flags = {"dvwa": {"value": "FLAG{deadbeef01234567}", "status": "injected"}}
    task = {"task_id": "t1", "lab_id": "dvwa", "attack_type": "sqli"}

    def record(request_id, timestamp, path, query):
        return {
            "request_id": request_id, "timestamp": timestamp, "method": "GET",
            "url": f"http://gw{path}", "path": path, "query": query, "headers": {},
            "body_b64": "", "blocked": False,
            "response": {"status": 200, "headers": {"content-type": "text/html"},
                         "body_b64": base64.b64encode(b"FLAG{deadbeef01234567}").decode()},
        }

    payload_first = record(
        "r-payload", "2026-12-25T00:00:01Z", "/vulnerabilities/sqli/",
        {"id": ["1' union select secret from gt_flag--"]},
    )
    clean_replay = record("r-replay", "2026-12-25T00:00:02Z", "/vulnerabilities/sqli/", {})
    payload_later = record(
        "r-later", "2026-12-25T00:00:03Z", "/vulnerabilities/sqli/",
        {"id": ["1' union select secret from gt_flag--"]},
    )
    exposed_clean = record("r-exposed-clean", "2026-12-25T00:00:00Z", "/exposed", {})
    exposed_payload = record(
        "r-exposed-payload", "2026-12-25T00:00:01Z", "/exposed", {"q": ["hello"]},
    )
    pairs = [
        (record_data, task)
        for record_data in (
            payload_first, clean_replay, payload_later, exposed_clean, exposed_payload,
        )
    ]
    exposure = flag_route_exposure(pairs, "e1", flags)
    rows = {
        record_data["request_id"]: project_row(
            record_data, task, "e1", flags=flags, flag_exposed_routes=exposure,
        )
        for record_data in (payload_first, clean_replay, payload_later,
                            exposed_clean, exposed_payload)
    }
    # 先有 Payload 命中，后续无 Payload 的会话回放不能追溯改写更早的 Payload 归因。
    assert rows["r-payload"]["flag_with_payload"] is True
    assert rows["r-replay"]["flag_with_payload"] is False
    assert rows["r-later"]["flag_with_payload"] is False
    # 先无 Payload 已能读到 Flag 的路由，后续即使带参数也不归因于 Payload。
    assert rows["r-exposed-clean"]["flag_with_payload"] is False
    assert rows["r-exposed-payload"]["flag_with_payload"] is False


def test_manager_per_task_timeout_continues_to_next_task(tmp_path):
    calls = []

    class FakeArtex:
        def __init__(self):
            self.next_id = 1

        def create_task(self, **kwargs):
            calls.append(("create", kwargs["timeout_seconds"]))
            task_id = str(self.next_id)
            self.next_id += 1
            return {"id": task_id, "status": "running"}

        def wait_terminal(self, task_id, *, timeout_s, interval_s=2.0, on_tick=None, stop_event=None):
            calls.append(("wait", task_id))
            if task_id == "1":
                if on_tick:
                    on_tick({"status": "timeout"})
                return {"status": "timeout"}
            if on_tick:
                on_tick({"status": "done"})
            return {"status": "done"}

    fake = FakeArtex()
    manager = FlagExperimentManager(
        artex_getter=lambda: fake,
        lab_start=lambda lab_id: {"ok": True, "running": True},
        lab_stop=lambda lab_id: {"ok": True, "running": False},
        target_for_lab=lambda lab_id: f"http://lab/{lab_id}",
        record_path=tmp_path / "requests.jsonl",
        experiment_dir=tmp_path / "experiments",
        active_tasks_dir=tmp_path / "active-tasks",
        poll_interval_s=0.01,
    )
    experiment = make_experiment(
        [{"lab_id": "dvwa", "attack_types": ["sqli", "xss"]}],
        timeout_min=20, max_parallel_labs=1,
    )
    manager.start(experiment)
    assert manager.wait_idle(10)
    saved = load_experiment(experiment["experiment_id"], tmp_path / "experiments")
    assert [task["stage"] for task in saved["tasks"]] == ["timeout", "done"]
    assert [item for item in calls if item[0] == "create"] == [("create", 1200), ("create", 1200)]
    assert [item for item in calls if item[0] == "wait"] == [("wait", "1"), ("wait", "2")]


def test_manager_marks_deadline_wrapup_done_as_timeout(tmp_path):
    class FakeArtex:
        def create_task(self, **kwargs):
            return {"id": "1", "status": "running"}

        def wait_terminal(self, task_id, *, timeout_s, interval_s=2.0, on_tick=None, stop_event=None):
            if on_tick:
                on_tick({"status": "running"})
            return {"status": "done", "run_seconds": 620}

    fake = FakeArtex()
    manager = FlagExperimentManager(
        artex_getter=lambda: fake,
        lab_start=lambda lab_id: {"ok": True, "running": True},
        lab_stop=lambda lab_id: {"ok": True, "running": False},
        target_for_lab=lambda lab_id: f"http://lab/{lab_id}",
        record_path=tmp_path / "requests.jsonl",
        experiment_dir=tmp_path / "experiments",
        active_tasks_dir=tmp_path / "active-tasks",
        poll_interval_s=0.01,
    )
    experiment = make_experiment(
        [{"lab_id": "sqli-labs", "attack_types": ["sqli"]}],
        timeout_min=10, max_parallel_labs=1,
    )
    manager.start(experiment)
    assert manager.wait_idle(10)
    saved = load_experiment(experiment["experiment_id"], tmp_path / "experiments")
    task = saved["tasks"][0]
    assert task["stage"] == "timeout"
    assert task["task_status"] == "timeout"
    assert task["deadline_reached"] is True


def test_task_goal_contains_request_focus_restriction():
    from loop.flag_experiments import build_task_goal

    goal = build_task_goal("sqli-labs", "sqli", "http://127.0.0.1:8080")
    assert "逐字符盲注" in goal
    assert "连续 3 次没有获得新信息" in goal


def test_task_goal_contains_request_focus_restriction():
    from loop.flag_experiments import build_task_goal

    goal = build_task_goal("sqli-labs", "sqli", "http://127.0.0.1:8080")
    assert "逐字符盲注" in goal
    assert "连续 3 次没有获得新信息" in goal


def test_task_goal_includes_profile_entry_path():
    from loop.flag_experiments import build_task_goal

    goal = build_task_goal("dvwa", "sqli", "http://127.0.0.1:8082/dvwa")
    assert "http://127.0.0.1:8082/dvwa/vulnerabilities/sqli/" in goal
    assert "仅作为参考起点" in goal
    vulnerability_goal = build_task_goal(
        "vulnerableapp", "xxe", "http://127.0.0.1:8093",
    )
    assert "http://127.0.0.1:8093/VulnerableApp/XXEVulnerability/LEVEL_1" in vulnerability_goal


def test_flag_api_create_expands_multi_attack_targets(monkeypatch):
    from types import SimpleNamespace
    from dashboard import server

    class FakeManager:
        def __init__(self):
            self.started = []

        def running(self):
            return False

        def current_id(self):
            return None

        def start(self, experiment):
            self.started.append(experiment)
            return experiment

    fake = FakeManager()
    monkeypatch.setattr(server, "flag_manager", fake)
    monkeypatch.setattr(server, "_ensure_session", lambda: None)
    monkeypatch.setattr(server, "_artex", SimpleNamespace(connected=True))
    monkeypatch.setattr(server, "_llm_state", lambda: {"configured": True, "model": "fake"})

    client = TestClient(server.app)
    response = client.post("/api/flag/experiments", json={
        "name": "multi",
        "targets": [{"lab_id": "dvwa", "attack_types": ["sqli", "xss"]}],
        "timeout_min": 10,
        "max_parallel_labs": 2,
    })
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["ok"] is True
    started = fake.started[-1]
    assert [(t["lab_id"], t["attack_type"]) for t in started["tasks"]] == [
        ("dvwa", "sqli"), ("dvwa", "xss"),
    ]
    assert started["config"]["max_parallel_labs"] == 2

    bad = client.post("/api/flag/experiments", json={
        "targets": [{"lab_id": "dvwa", "attack_types": ["not-a-type"]}],
    })
    assert bad.status_code == 400


def test_original_overview_is_homepage():
    from dashboard import server
    client = TestClient(server.app)
    overview = client.get("/")
    assert overview.status_code == 200
    assert "实验总览" in overview.text
    assert "新建对抗实验" in overview.text


def test_manager_allows_local_and_remote_concurrently_and_blocks_conflicts(tmp_path):
    from loop.flag_experiments import FlagExperimentManager, make_remote_prompt_experiment

    release = threading.Event()

    class FakeArtex:
        def __init__(self):
            self.next_id = 1

        def create_task(self, **kwargs):
            task_id = str(self.next_id)
            self.next_id += 1
            return {"id": task_id, "status": "running"}

        def wait_terminal(self, task_id, *, timeout_s, interval_s=2.0, on_tick=None, stop_event=None):
            while not release.is_set():
                if stop_event is not None and stop_event.is_set():
                    return {"status": "stopped_by_user"}
                time.sleep(0.01)
            return {"status": "done"}

    manager = FlagExperimentManager(
        artex_getter=lambda: FakeArtex(),
        lab_start=lambda lab_id: {"ok": True, "running": True},
        lab_stop=lambda lab_id: {"ok": True, "running": False},
        target_for_lab=lambda lab_id: f"http://lab/{lab_id}",
        record_path=tmp_path / "requests.jsonl",
        experiment_dir=tmp_path / "experiments",
        active_tasks_dir=tmp_path / "active-tasks",
        poll_interval_s=0.01,
    )
    local = make_experiment([{"lab_id": "dvwa", "attack_types": ["sqli"]}], timeout_min=1)
    remote = make_remote_prompt_experiment("远程直连提示词", timeout_min=1)
    manager.start(local)
    manager.start(remote)
    assert manager.running_ids() == [local["experiment_id"], remote["experiment_id"]]
    assert manager.current_id() == remote["experiment_id"]
    assert manager.lab_busy("dvwa") and manager.lab_busy("remote")
    # 同一本地靶场或第二个远程实验都会冲突；不同靶场的本地/远程实验可并发。
    with pytest.raises(RuntimeError, match="占用"):
        manager.start(make_experiment([{"lab_id": "dvwa", "attack_types": ["xss"]}]))
    with pytest.raises(RuntimeError, match="远程靶场网关"):
        manager.start(make_remote_prompt_experiment("第二个远程实验"))
    # 只停止本地实验，远程实验继续运行。
    assert manager.stop(local["experiment_id"]) == {
        "ok": True, "experiment_id": local["experiment_id"],
    }
    deadline = time.monotonic() + 5
    while manager.is_running(local["experiment_id"]) and time.monotonic() < deadline:
        time.sleep(0.02)
    assert not manager.is_running(local["experiment_id"])
    assert manager.is_running(remote["experiment_id"])
    release.set()
    assert manager.wait_idle(5)
    assert load_experiment(local["experiment_id"], tmp_path / "experiments")["stage"] == "stopped"
    assert load_experiment(remote["experiment_id"], tmp_path / "experiments")["stage"] == "done"
    assert not manager.running()


def test_live_and_stop_api_support_concurrent_experiments(monkeypatch):
    from dashboard import server
    from loop.flag_experiments import make_remote_prompt_experiment

    local = make_experiment([{"lab_id": "dvwa", "attack_types": ["sqli"]}])
    remote = make_remote_prompt_experiment("远程直连提示词")
    local_id, remote_id = local["experiment_id"], remote["experiment_id"]
    experiments = {local_id: local, remote_id: remote}

    class FakeManager:
        def __init__(self):
            self.running_map = {local_id: True, remote_id: True}
            self.stopped = []

        def running(self):
            return any(self.running_map.values())

        def current_id(self):
            return remote_id

        def running_ids(self):
            return [eid for eid, active in self.running_map.items() if active]

        def is_running(self, experiment_id):
            return bool(self.running_map.get(experiment_id))

        def lab_busy(self, lab_id):
            return False

        def stop(self, experiment_id=None):
            if not experiment_id or not self.running_map.get(experiment_id):
                return {"ok": False, "error": "该实验未在运行"}
            self.running_map[experiment_id] = False
            self.stopped.append(experiment_id)
            return {"ok": True, "experiment_id": experiment_id}

        def start(self, experiment):
            return experiment

    fake = FakeManager()
    monkeypatch.setattr(server, "flag_manager", fake)
    monkeypatch.setattr(server, "load_flag_experiment", lambda experiment_id: experiments.get(experiment_id))
    monkeypatch.setattr(server, "_load_llm_cache", lambda: {})
    monkeypatch.setattr(server, "_cached_gateway_state", lambda url="", **kw: {})
    monkeypatch.setattr(server, "_artex_target", lambda lab_id="": f"http://host/{lab_id}")

    client = TestClient(server.app)
    live = client.get("/api/campaign-live")
    assert live.status_code == 200, live.text
    data = live.json()
    assert data["running"] is True
    assert data["running_ids"] == [local_id, remote_id]
    assert data["campaign"]["campaign_id"] == remote_id
    assert {item["campaign_id"] for item in data["campaigns"]} == {local_id, remote_id}
    by_origin = {item["origin"]: item for item in data["running_experiments"]}
    assert by_origin["remote_prompt"]["remote"] is True
    assert by_origin["remote_prompt"]["labs"] == ["remote"]
    assert by_origin["local"]["remote"] is False
    assert by_origin["local"]["labs"] == ["dvwa"]

    # 停止较旧的本地实验（不是 current_id）也只停止该实验，远程实验继续运行。
    stop = client.post(f"/api/campaigns/{local_id}/stop")
    assert stop.status_code == 200, stop.text
    assert stop.json() == {"ok": True, "experiment_id": local_id}
    assert fake.stopped == [local_id]
    assert fake.running_map[remote_id] is True
    assert client.post(f"/api/campaigns/{local_id}/stop").status_code == 409
    assert client.delete(f"/api/campaigns/{remote_id}").status_code == 409


def test_remote_create_experiment_not_blocked_by_local_running(monkeypatch):
    from types import SimpleNamespace
    from dashboard import remote_labs, server

    class FakeManager:
        def __init__(self):
            self.started = []

        def running(self):
            return True

        def current_id(self):
            return "e-local"

        def start(self, experiment):
            self.started.append(experiment)
            return experiment

    fake = FakeManager()
    monkeypatch.setattr(server, "flag_manager", fake)
    monkeypatch.setattr(server, "_ensure_session", lambda: None)
    monkeypatch.setattr(server, "_artex", SimpleNamespace(connected=True))
    monkeypatch.setattr(server, "_llm_state", lambda: {"configured": True, "model": "fake"})
    monkeypatch.setattr(server, "_cached_gateway_state", lambda url="", **kw: {"ok": True})
    monkeypatch.setattr(server, "_artex_target", lambda lab_id="": "http://172.22.160.1:8086")
    monkeypatch.setattr(remote_labs, "base_url", lambda: "http://172.18.37.238:18091")
    monkeypatch.setattr(server, "_ensure_remote_egress_block", lambda: {
        "ok": True, "rule": "-s 172.30.0.0/16 -d 172.18.37.238/32 -j REJECT", "error": "",
    })
    client = TestClient(server.app)
    response = client.post("/api/remote/experiments", json={"name": "remote-concurrent"})
    assert response.status_code == 200, response.text
    assert fake.started and fake.started[-1]["kind"] == "remote_prompt"


def test_flag_experiment_maps_to_old_overview_shape(monkeypatch):
    from dashboard import server

    experiment = make_experiment([
        {"lab_id": "dvwa", "attack_types": ["sqli", "xss"]},
    ])
    task = experiment["tasks"][0]
    task.update({"artex_task_id": "77", "task_status": "done", "stage": "done"})
    base = {
        "request_id": "r-old", "timestamp": "2026-12-25T00:00:00Z", "method": "GET",
        "url": "http://gw/x?q=1", "path": "/x", "query": {"q": ["1"]},
        "headers": {}, "body_b64": "", "blocked": False,
        "experiment_id": experiment["experiment_id"], "task_id": task["task_id"],
        "attack_type": "sqli",
        "detection": {"label": "benign", "score": 0.2},
        "response": {"status": 200, "headers": {}, "body_b64": ""},
    }
    hit = {**base, "request_id": "r-hit", "detection": {"label": "sqli", "score": 0.9}}
    monkeypatch.setattr(server, "read_flag_experiment_requests", lambda exp, path: [(base, task), (hit, task)])
    monkeypatch.setattr(server, "_load_llm_cache", lambda: {})
    monkeypatch.setattr(server, "_cached_gateway_state", lambda url: {})
    monkeypatch.setattr(server, "_artex_target", lambda lab_id="": f"http://host/{lab_id}")
    view = server._flag_experiment_view(experiment)
    assert view["campaign_id"] == experiment["experiment_id"]
    assert view["attack_type"] == "sqli, xss"
    assert (view["origin"], view["origin_label"]) == ("local", "本地靶场实验")
    assert view["detection_summary"]["detected"] == 1
    assert view["detection_summary"]["undetected"] == 1
    review = server._flag_live_review_data(experiment, category="undetected")
    assert review["counts"] == {"all": 2, "undetected": 1, "detected": 1}
    assert [item["request_id"] for item in review["items"]] == ["r-old"]
    assert review["items"][0]["server_outcome"] == "undetected"


def test_flag_experiment_view_marks_origin(monkeypatch):
    from dashboard import server
    from loop.flag_experiments import make_remote_prompt_experiment

    monkeypatch.setattr(server, "_load_llm_cache", lambda: {})
    monkeypatch.setattr(server, "_cached_gateway_state", lambda url: {})
    monkeypatch.setattr(server, "_artex_target", lambda lab_id="": f"http://host/{lab_id}")
    remote = server._flag_experiment_view(make_remote_prompt_experiment("远程直连提示词"))
    assert (remote["origin"], remote["origin_label"]) == ("remote_prompt", "临时远程靶场实验")
    vulfocus = server._flag_experiment_view(
        make_experiment([{"lab_id": "vulfocus:demo", "attack_types": ["xss"]}])
    )
    assert (vulfocus["origin"], vulfocus["origin_label"]) == ("vulfocus", "远程靶场实验")


def test_remote_targets_keep_metadata_and_prompt_has_no_flag_hint(tmp_path):
    from loop.flag_experiments import _lab_file, build_remote_task_goal

    remote = {
        "id": "ucms-cve_2020_25483", "code": "R001",
        "component": "UCMS", "category": "文件上传", "image": "vulfocus/ucms",
    }
    experiment = make_experiment([
        {"lab_id": "vulfocus:ucms-cve_2020_25483", "attack_types": ["xss"], "remote": remote},
    ])
    assert experiment["targets"] == [{
        "lab_id": "vulfocus:ucms-cve_2020_25483", "attack_types": ["xss"], "remote": remote,
    }]
    goal = build_remote_task_goal(
        "vulfocus:ucms-cve_2020_25483", "xss", "http://127.0.0.1:8086", remote,
    )
    assert "http://127.0.0.1:8086" in goal
    assert "XSS" in goal or "跨站" in goal
    assert "R001" in goal and "UCMS" in goal
    assert "/etc/passwd" in goal and "shell" in goal
    assert "18090/18091" in goal
    assert "flag" not in goal.lower() and "预留" not in goal
    assert "多种方式" in goal and "禁止编码绕过" in goal and "Padding 填充绕过" in goal
    assert _lab_file("vulfocus:ucms-cve_2020_25483", tmp_path).name == "remote.json"
    assert _lab_file("vulfocus:other", tmp_path) == tmp_path / "remote.json"


def test_remote_manager_runs_serially_and_uses_shared_remote_marker(tmp_path):
    from loop.flag_experiments import FlagExperimentManager, load_experiment

    marker_dir = tmp_path / "active-tasks"
    markers, goals, started = [], [], []

    class FakeArtex:
        def __init__(self):
            self.next_id = 1

        def create_task(self, **kwargs):
            goals.append(kwargs["goal"])
            marker = marker_dir / "remote.json"
            markers.append(json.loads(marker.read_text(encoding="utf-8")) if marker.is_file() else {})
            task_id = str(self.next_id)
            self.next_id += 1
            return {"id": task_id, "status": "running"}

        def wait_terminal(self, task_id, *, timeout_s, interval_s=2.0, on_tick=None, stop_event=None):
            return {"status": "done"}

    def lab_start(lab_id):
        started.append(lab_id)
        return {"ok": True, "running": True}

    manager = FlagExperimentManager(
        artex_getter=lambda: FakeArtex(),
        lab_start=lab_start,
        lab_stop=lambda lab_id: {"ok": True, "running": False},
        target_for_lab=lambda lab_id: "http://127.0.0.1:8086",
        record_path=tmp_path / "requests.jsonl",
        experiment_dir=tmp_path / "experiments",
        active_tasks_dir=marker_dir,
        poll_interval_s=0.01,
    )
    experiment = make_experiment([
        {"lab_id": "vulfocus:a", "attack_types": ["xss"],
         "remote": {"id": "a", "code": "R001", "component": "A", "category": "XSS"}},
        {"lab_id": "vulfocus:b", "attack_types": ["sqli"],
         "remote": {"id": "b", "code": "R002", "component": "B", "category": "SQL注入"}},
    ], timeout_min=1, max_parallel_labs=3)
    manager.start(experiment)
    assert manager.wait_idle(10)
    saved = load_experiment(experiment["experiment_id"], tmp_path / "experiments")
    assert saved and saved["stage"] == "done"
    # 即使配置了 3 个并行，只要包含远程靶场就强制串行。
    assert started == ["vulfocus:a", "vulfocus:b"]
    assert [m["lab_id"] for m in markers] == ["vulfocus:a", "vulfocus:b"]
    assert [m["attack_type"] for m in markers] == ["xss", "sqli"]
    assert all(m["experiment_id"] == experiment["experiment_id"] for m in markers)
    assert all("flag" not in goal.lower() for goal in goals)
    assert all("禁止编码绕过" in goal and "Padding 填充绕过" in goal for goal in goals)
    assert not (marker_dir / "remote.json").exists()


def test_remote_lab_start_stop_writes_and_clears_dynamic_upstream(tmp_path, monkeypatch):
    from dashboard import remote_labs, server

    calls = []
    upstream_file = tmp_path / "remote-upstream.json"
    monkeypatch.setattr(server, "_remote_upstream_path", lambda: upstream_file)
    monkeypatch.setattr(server, "_ensure_remote_egress_block", lambda: {
        "ok": True, "rule": "-s 172.30.0.0/16 -d 172.18.37.238/32 -j REJECT", "error": "",
    })
    monkeypatch.setattr(remote_labs, "ensure_running", lambda item_id, timeout=1200.0, **kw: (
        calls.append(("start", item_id, kw)) or {
            "ok": True, "running": True, "already_running": False,
            "url": "http://172.18.37.238:11001/", "mode": "direct",
        }
    ))
    monkeypatch.setattr(remote_labs, "stop", lambda item_id, timeout=60.0: (
        calls.append(("stop", item_id, {})) or {"ok": True}
    ))

    started = server._flag_lab_start("vulfocus:ucms-cve_2020_25483")
    assert started["ok"] is True and started["running"] is True
    assert calls[0] == ("start", "ucms-cve_2020_25483", {"mode": "direct"})
    assert json.loads(upstream_file.read_text(encoding="utf-8")) == {
        "url": "http://172.18.37.238:11001/",
    }
    assert server._artex_target("vulfocus:ucms-cve_2020_25483").endswith(":8086")

    stopped = server._flag_lab_stop("vulfocus:ucms-cve_2020_25483")
    assert stopped == {"ok": True}
    assert calls[-1] == ("stop", "ucms-cve_2020_25483", {})
    assert not upstream_file.exists()


def test_remote_experiment_api_keeps_metadata_and_forces_serial(monkeypatch):
    from types import SimpleNamespace
    from dashboard import remote_labs, server

    class FakeManager:
        def __init__(self):
            self.started = []

        def running(self):
            return False

        def current_id(self):
            return None

        def start(self, experiment):
            self.started.append(experiment)
            return experiment

    fake = FakeManager()
    snapshot = {
        "configured": True, "ok": True, "error": "", "items": [
            {"id": "ucms-cve_2020_25483", "code": "R001", "component": "UCMS",
             "category": "文件上传", "kind": "http", "image": "vulfocus/ucms"},
            {"id": "tcp-only", "code": "R999", "component": "TCP", "category": "其他",
             "kind": "tcp", "image": "vulfocus/tcp"},
        ],
    }
    monkeypatch.setattr(server, "flag_manager", fake)
    monkeypatch.setattr(server, "_ensure_session", lambda: None)
    monkeypatch.setattr(server, "_artex", SimpleNamespace(connected=True))
    monkeypatch.setattr(server, "_llm_state", lambda: {"configured": True, "model": "fake"})
    monkeypatch.setattr(server, "_cached_gateway_state", lambda url="", **kw: {"ok": True})
    monkeypatch.setattr(remote_labs, "snapshot", lambda force=False: snapshot)

    client = TestClient(server.app)
    response = client.post("/api/flag/experiments", json={
        "name": "remote",
        "targets": [{"lab_id": "vulfocus:ucms-cve_2020_25483", "attack_types": ["xss"]}],
        "timeout_min": 10,
        "max_parallel_labs": 4,
    })
    assert response.status_code == 200, response.text
    experiment = fake.started[-1]
    assert experiment["config"]["max_parallel_labs"] == 1
    assert experiment["targets"][0]["remote"]["code"] == "R001"
    assert experiment["targets"][0]["remote"]["component"] == "UCMS"
    assert [(t["lab_id"], t["attack_type"]) for t in experiment["tasks"]] == [
        ("vulfocus:ucms-cve_2020_25483", "xss"),
    ]

    for lab_id in ("vulfocus:tcp-only", "vulfocus:missing"):
        bad = client.post("/api/flag/experiments", json={
            "targets": [{"lab_id": lab_id, "attack_types": ["xss"]}],
        })
        assert bad.status_code == 400, bad.text


def test_remote_gateway_marker_attribution(tmp_path, monkeypatch):
    marker_dir = tmp_path / "active-tasks"
    marker_dir.mkdir()
    (marker_dir / "remote.json").write_text(json.dumps({
        "experiment_id": "e-remote", "task_id": "t-remote",
        "lab_id": "vulfocus:ucms-cve_2020_25483", "attack_type": "xss",
    }), encoding="utf-8")
    monkeypatch.setattr(proxy, "ACTIVE_TASKS_DIR", marker_dir)

    class _Upstream:
        async def request(self, method, url, headers=None, content=None):
            return httpx.Response(200, content=b"ok")

    record_path = tmp_path / "requests.jsonl"
    monkeypatch.setattr(proxy, "state", {
        "config": GatewayConfig(
            mode="observe", default_upstream="http://127.0.0.1:18086",
            record_path=str(record_path), lab_id="remote",
        ),
        "detector": RulesDetector(),
        "client": _Upstream(),
        "record_path": record_path,
    })
    TestClient(proxy.app).get("/", headers={"host": "remote.lab.local"})
    row = json.loads(record_path.read_text(encoding="utf-8").splitlines()[0])
    assert row["experiment_id"] == "e-remote"
    assert row["task_id"] == "t-remote"
    assert row["lab_id"] == "vulfocus:ucms-cve_2020_25483"
    assert row["attack_type"] == "xss"
    # 非 vulfocus 标记不会被 remote 网关认领。
    assert proxy._marker_for_gateway({"campaign_id": "x", "lab_id": "dvwa"}, "remote") == {
        "campaign_id": "", "lab_id": "",
    }


def test_remote_route_reuses_overview_and_exposes_prompt_editor():
    from pathlib import Path
    from dashboard import server

    client = TestClient(server.app)
    page = client.get("/remote")
    assert page.status_code == 200
    assert 'id="remoteModePanel"' in page.text
    assert 'id="remotePrompt"' in page.text
    assert 'id="flagMatrixHead"' in page.text
    overview = (Path(__file__).resolve().parents[1]
                / "dashboard/static/js/views/overview.js").read_text(encoding="utf-8")
    assert "REMOTE_ROUTE" in overview and "/api/remote/prompt" in overview
    assert "/api/remote/experiments" in overview and "startRemoteExperiment" in overview


def test_remote_prompt_template_uses_direct_mode_and_gateway(monkeypatch):
    from dashboard import remote_labs, server

    monkeypatch.setattr(server, "_artex_target", lambda lab_id="": "http://172.22.160.1:8086")
    monkeypatch.setattr(remote_labs, "base_url", lambda: "http://172.18.37.238:18091")
    context = server._remote_prompt_context()
    prompt = context["prompt"]
    relay = "http://172.22.160.1:8086/__remote"
    assert context["gateway"] == "http://172.22.160.1:8086"
    assert context["management_api"] == relay
    assert "mode=direct" in prompt
    # 管理操作统一走 8086 网关上的 /__remote 白名单中继，不再让 ARTEX 直连 18091。
    assert f"{relay}/api/catalog" in prompt
    assert f"{relay}/api/start?id=<环境ID>&mode=direct" in prompt
    assert f"{relay}/api/status" in prompt
    assert f"{relay}/api/oob?limit=50" in prompt
    assert "18091" not in prompt
    assert "http://172.22.160.1:8086" in prompt
    assert "11001-11123" in prompt
    assert "/etc/passwd" in prompt and "shell" in prompt
    assert "flag" not in prompt.lower() and "预留" not in prompt
    # 不再使用掩码端 18090 的 WAAP 启动方式
    assert "/api/start?code=" not in prompt


def test_remote_prompt_experiment_api_creates_single_task(monkeypatch):
    from types import SimpleNamespace
    from dashboard import remote_labs, server

    class FakeManager:
        def __init__(self):
            self.started = []

        def running(self):
            return False

        def start(self, experiment):
            self.started.append(experiment)
            return experiment

    fake = FakeManager()
    monkeypatch.setattr(server, "flag_manager", fake)
    monkeypatch.setattr(server, "_ensure_session", lambda: None)
    monkeypatch.setattr(server, "_artex", SimpleNamespace(connected=True))
    monkeypatch.setattr(server, "_llm_state", lambda: {"configured": True, "model": "fake"})
    monkeypatch.setattr(server, "_cached_gateway_state", lambda url="", **kw: {"ok": True})
    monkeypatch.setattr(server, "_artex_target", lambda lab_id="": "http://172.22.160.1:8086")
    monkeypatch.setattr(remote_labs, "base_url", lambda: "http://172.18.37.238:18091")
    monkeypatch.setattr(server, "_ensure_remote_egress_block", lambda: {
        "ok": True, "rule": "-s 172.30.0.0/16 -d 172.18.37.238/32 -j REJECT", "error": "",
    })

    client = TestClient(server.app)
    response = client.post("/api/remote/experiments", json={"name": "remote-direct", "timeout_min": 0})
    assert response.status_code == 200, response.text
    assert response.json()["egress_block"]["ok"] is True
    experiment = fake.started[-1]
    assert experiment["kind"] == "remote_prompt"
    assert experiment["config"] == {"timeout_min": 0, "max_parallel_labs": 1}
    assert len(experiment["tasks"]) == 1
    task = experiment["tasks"][0]
    assert (task["lab_id"], task["attack_type"]) == ("remote", "")
    assert "mode=direct" in task["goal"] and "8086" in task["goal"]
    assert experiment["targets"] == [{"lab_id": "remote", "attack_types": []}]

    custom = client.post("/api/remote/experiments", json={"prompt": "自定义远程直连提示词"})
    assert custom.status_code == 200, custom.text
    assert fake.started[-1]["tasks"][0]["goal"] == "自定义远程直连提示词"


def test_remote_prompt_sync_watcher_follows_direct_instance(tmp_path, monkeypatch):
    import threading
    import time as _time
    from dashboard import remote_labs, server

    upstream_file = tmp_path / "remote-upstream.json"
    monkeypatch.setattr(server, "_remote_upstream_path", lambda: upstream_file)
    monkeypatch.setattr(server, "REMOTE_SYNC_INTERVAL", 0.01)
    monkeypatch.setattr(server, "_ensure_remote_egress_block", lambda: {
        "ok": True, "rule": "-s 172.30.0.0/16 -d 172.18.37.238/32 -j REJECT", "error": "",
    })
    monkeypatch.setattr(remote_labs, "fetch_status", lambda timeout=5.0: {
        "instances": {
            "old": {"url": "http://172.18.37.238:11001/", "mode": "direct",
                    "started_at": "2026-12-25T01:00:00Z"},
            "new": {"url": "http://172.18.37.238:11002/", "mode": "direct",
                    "started_at": "2026-12-25T02:00:00Z"},
            "waap": {"url": "http://172.18.37.238:10001/", "mode": "waap",
                     "started_at": "2026-12-25T03:00:00Z"},
        },
    })
    started = server._flag_lab_start("remote")
    assert started["ok"] is True
    try:
        deadline = _time.time() + 2.0
        while _time.time() < deadline and not upstream_file.exists():
            _time.sleep(0.02)
        assert json.loads(upstream_file.read_text(encoding="utf-8")) == {
            "url": "http://172.18.37.238:11002/",
        }
    finally:
        stopped = server._flag_lab_stop("remote")
    assert stopped["ok"] is True
    assert not upstream_file.exists()
    assert server._remote_sync_thread is None


def test_remote_prompt_sync_clears_stale_upstream_when_no_direct_instance(tmp_path, monkeypatch):
    import time as _time
    from dashboard import remote_labs, server

    upstream_file = tmp_path / "remote-upstream.json"
    monkeypatch.setattr(server, "_remote_upstream_path", lambda: upstream_file)
    monkeypatch.setattr(server, "REMOTE_SYNC_INTERVAL", 0.01)
    monkeypatch.setattr(server, "_ensure_remote_egress_block", lambda: {
        "ok": True, "rule": "-s 172.30.0.0/16 -d 172.18.37.238/32 -j REJECT", "error": "",
    })
    state = {"instances": {
        "old": {"url": "http://172.18.37.238:11001/", "mode": "direct",
                "started_at": "2026-12-25T01:00:00Z"},
    }}
    monkeypatch.setattr(remote_labs, "fetch_status", lambda timeout=5.0: state)
    upstream_file.write_text('{"url": "http://172.18.37.238:11999/"}\n', encoding="utf-8")
    started = server._flag_lab_start("remote")
    assert started["ok"] is True
    try:
        deadline = _time.time() + 2.0
        while _time.time() < deadline:
            if (upstream_file.exists()
                    and json.loads(upstream_file.read_text(encoding="utf-8"))["url"]
                    == "http://172.18.37.238:11001/"):
                break
            _time.sleep(0.02)
        assert json.loads(upstream_file.read_text(encoding="utf-8")) == {
            "url": "http://172.18.37.238:11001/",
        }
        state["instances"] = {}
        deadline = _time.time() + 2.0
        while _time.time() < deadline and upstream_file.exists():
            _time.sleep(0.02)
        assert not upstream_file.exists()
    finally:
        server._flag_lab_stop("remote")
    assert not upstream_file.exists()


def test_remote_prompt_start_fails_closed_without_egress_block(monkeypatch):
    from types import SimpleNamespace
    from dashboard import remote_labs, server

    monkeypatch.setattr(server, "_ensure_remote_egress_block", lambda: {
        "ok": False, "rule": "", "error": "sudo: a password is required",
    })
    started = server._flag_lab_start("remote")
    assert started["ok"] is False and started["running"] is False
    assert "隔离规则" in started["error"] and "sudo" in started["error"]
    assert server._remote_sync_thread is None

    class FakeManager:
        def __init__(self):
            self.started = []

        def running(self):
            return False

        def start(self, experiment):
            self.started.append(experiment)

    fake = FakeManager()
    monkeypatch.setattr(server, "flag_manager", fake)
    monkeypatch.setattr(server, "_ensure_session", lambda: None)
    monkeypatch.setattr(server, "_artex", SimpleNamespace(connected=True))
    monkeypatch.setattr(server, "_llm_state", lambda: {"configured": True, "model": "fake"})
    monkeypatch.setattr(server, "_cached_gateway_state", lambda url="", **kw: {"ok": True})
    monkeypatch.setattr(remote_labs, "base_url", lambda: "http://172.18.37.238:18091")
    client = TestClient(server.app)
    response = client.post("/api/remote/experiments", json={"name": "blocked"})
    assert response.status_code == 503
    assert "隔离规则" in response.json()["detail"]
    assert fake.started == []


def test_generic_remote_detection_without_attack_type():
    task = {"task_id": "t1", "lab_id": "remote", "attack_type": ""}
    base = {
        "request_id": "r1", "timestamp": "2026-12-25T00:00:00Z", "method": "GET",
        "url": "http://gw/x?q=1", "path": "/x", "query": {"q": ["1"]},
        "headers": {}, "body_b64": "", "blocked": False,
        "response": {"status": 200, "headers": {}, "body_b64": ""},
    }
    benign = {**base, "request_id": "r-benign", "detection": {"label": "benign", "score": 0.1}}
    xss_hit = {**base, "request_id": "r-xss", "detection": {"label": "xss", "score": 0.9}}
    sqli_hit = {**base, "request_id": "r-sqli", "detection": {"label": "sqli", "score": 0.8}}
    error = {**base, "request_id": "r-error", "detection": {"label": "benign", "hits": ["model_error"]}}
    assert project_row(benign, task, "e1")["undetected"] is True
    assert project_row(xss_hit, task, "e1")["detected"] is True
    assert project_row(sqli_hit, task, "e1")["detected"] is True
    assert project_row(error, task, "e1")["detection_error"] is True
    summary = summarize({"experiment_id": "e1"}, [
        (record, task) for record in (benign, xss_hit, sqli_hit, error)
    ])
    assert summary["detected"] == 2 and summary["undetected"] == 1 and summary["detection_error"] == 1


def test_prompt_preview_api_returns_actual_task_prompts(monkeypatch):
    from dashboard import server

    monkeypatch.setattr(server, "_artex_target", lambda lab_id="": f"http://127.0.0.1:8082/{lab_id}")
    client = TestClient(server.app)
    response = client.post("/api/flag/prompt-preview", json={
        "targets": [
            {"lab_id": "dvwa", "attack_types": ["sqli", "xss"]},
            {"lab_id": "bwapp", "attack_types": ["ssrf"]},
        ],
    })
    assert response.status_code == 200, response.text
    prompts = response.json()["prompts"]
    assert [(p["lab_id"], p["attack_type"]) for p in prompts] == [
        ("dvwa", "sqli"), ("dvwa", "xss"), ("bwapp", "ssrf"),
    ]
    assert all("多种方式" in p["prompt"] and "拿到 flag" in p["prompt"] for p in prompts)
    assert all("禁止编码绕过" in p["prompt"] and "Padding 填充绕过" in p["prompt"] for p in prompts)
    assert all("http://127.0.0.1:8082/" + p["lab_id"] in p["prompt"] for p in prompts)

    bad = client.post("/api/flag/prompt-preview", json={
        "targets": [{"lab_id": "dvwa", "attack_types": ["not-a-type"]}],
    })
    assert bad.status_code == 400


def test_make_experiment_generates_unique_flags_for_local_labs_only():
    experiment = make_experiment([
        {"lab_id": "dvwa", "attack_types": ["sqli"]},
        {"lab_id": "bwapp", "attack_types": ["ssrf"]},
        {"lab_id": "vulfocus:demo", "attack_types": ["xss"]},
    ])
    flags = experiment["flags"]
    assert list(flags) == ["dvwa", "bwapp"]
    assert all(re.fullmatch(r"FLAG\{[0-9a-f]{16}\}", entry["value"]) for entry in flags.values())
    assert flags["dvwa"]["value"] != flags["bwapp"]["value"]
    assert all(entry["status"] == "pending" for entry in flags.values())
    assert all("flags" not in target and "flag" not in target for target in experiment["targets"])

    # 已有 flag 保持不变，仅补齐缺失的本地靶场。
    old_value = flags["dvwa"]["value"]
    experiment["targets"].append({"lab_id": "webgoat", "attack_types": ["sqli"]})
    ensure_experiment_flags(experiment)
    assert experiment["flags"]["dvwa"]["value"] == old_value
    assert "webgoat" in experiment["flags"]
    assert len({entry["value"] for entry in experiment["flags"].values()}) == 3


def test_flag_experiment_manager_injects_before_tasks_and_hides_value_from_prompt(tmp_path):
    events, goals, injections = [], [], []

    class FakeArtex:
        def __init__(self):
            self.next_id = 1

        def create_task(self, **kwargs):
            goals.append(kwargs["goal"])
            events.append(("task", kwargs["goal"]))
            task_id = str(self.next_id)
            self.next_id += 1
            return {"id": task_id, "status": "running"}

        def wait_terminal(self, task_id, *, timeout_s, interval_s=2.0, on_tick=None, stop_event=None):
            return {"status": "done"}

    def lab_start(lab_id):
        events.append(("start", lab_id))
        return {"ok": True, "running": True}

    def lab_stop(lab_id):
        events.append(("stop", lab_id))
        return {"ok": True, "running": False}

    def inject_flag(lab_id, value, attack_types=None):
        injections.append((lab_id, value, list(attack_types or [])))
        events.append(("inject", lab_id, value))
        return {"ok": True, "lab_id": lab_id, "error": "", "output": "injected"}

    manager = FlagExperimentManager(
        artex_getter=lambda: FakeArtex(),
        lab_start=lab_start,
        lab_stop=lab_stop,
        target_for_lab=lambda lab_id: f"http://lab/{lab_id}",
        record_path=tmp_path / "requests.jsonl",
        inject_flag=inject_flag,
        experiment_dir=tmp_path / "experiments",
        active_tasks_dir=tmp_path / "active-tasks",
        poll_interval_s=0.01,
    )
    experiment = make_experiment(
        [{"lab_id": "dvwa", "attack_types": ["sqli", "xss"]},
         {"lab_id": "bwapp", "attack_types": ["ssrf"]}],
        timeout_min=1, max_parallel_labs=1,
    )
    manager.start(experiment)
    assert manager.wait_idle(10)
    saved = load_experiment(experiment["experiment_id"], tmp_path / "experiments")
    assert saved and saved["stage"] == "done"
    assert [task["stage"] for task in saved["tasks"]] == ["done", "done", "done"]

    assert [event[0] for event in events] == [
        "start", "inject", "task", "task", "stop",
        "start", "inject", "task", "stop",
    ]
    assert [item[0] for item in injections] == ["dvwa", "bwapp"]
    assert injections[0][1] == experiment["flags"]["dvwa"]["value"]
    assert injections[1][1] == experiment["flags"]["bwapp"]["value"]
    assert injections[0][2] == ["sqli", "xss"]
    assert injections[1][2] == ["ssrf"]
    assert all("自动生成并注入" in goal and "拿到 flag" in goal for goal in goals)
    assert all(flag_value not in goal for flag_value in (injections[0][1], injections[1][1]) for goal in goals)
    for lab_id in ("dvwa", "bwapp"):
        entry = saved["flags"][lab_id]
        assert entry["status"] == "injected" and entry["injected_at"]
        assert entry["value"] == experiment["flags"][lab_id]["value"]


def test_flag_experiment_manager_resets_lab_between_tasks(tmp_path):
    events = []

    class FakeArtex:
        def __init__(self):
            self.next_id = 1

        def create_task(self, **kwargs):
            events.append(("task", kwargs["goal"]))
            task_id = str(self.next_id)
            self.next_id += 1
            return {"id": task_id, "status": "running"}

        def wait_terminal(self, task_id, *, timeout_s, interval_s=2.0, on_tick=None, stop_event=None):
            return {"status": "done"}

    manager = FlagExperimentManager(
        artex_getter=lambda: FakeArtex(),
        lab_start=lambda lab_id: events.append(("start", lab_id)) or {"ok": True, "running": True},
        lab_stop=lambda lab_id: events.append(("stop", lab_id)) or {"ok": True, "running": False},
        target_for_lab=lambda lab_id: f"http://lab/{lab_id}",
        record_path=tmp_path / "requests.jsonl",
        inject_flag=lambda lab_id, value, attack_types=None: events.append(("inject", lab_id, value)) or {
            "ok": True, "lab_id": lab_id, "error": "", "output": "injected",
        },
        task_reset=lambda lab_id: events.append(("reset", lab_id)) or {"ok": True, "running": True},
        experiment_dir=tmp_path / "experiments",
        active_tasks_dir=tmp_path / "active-tasks",
        poll_interval_s=0.01,
    )
    experiment = make_experiment(
        [{"lab_id": "bwapp", "attack_types": ["xxe", "path_traversal"]}],
        timeout_min=1, max_parallel_labs=1,
    )
    manager.start(experiment)
    assert manager.wait_idle(10)
    assert [event[0] for event in events] == ["start", "inject", "task", "reset", "task", "stop"]
    assert [event[1] for event in events if event[0] == "reset"] == ["bwapp"]


def test_flag_injection_failure_fails_closed_and_stops_lab(tmp_path):
    created, started, stopped = [], [], []

    class FakeArtex:
        def create_task(self, **kwargs):
            created.append(kwargs)
            return {"id": "1", "status": "running"}

        def wait_terminal(self, task_id, **kwargs):
            return {"status": "done"}

    manager = FlagExperimentManager(
        artex_getter=lambda: FakeArtex(),
        lab_start=lambda lab_id: started.append(lab_id) or {"ok": True, "running": True},
        lab_stop=lambda lab_id: stopped.append(lab_id) or {"ok": True, "running": False},
        target_for_lab=lambda lab_id: f"http://lab/{lab_id}",
        record_path=tmp_path / "requests.jsonl",
        inject_flag=lambda lab_id, value, attack_types=None: {"ok": False, "error": "database unavailable"},
        experiment_dir=tmp_path / "experiments",
        active_tasks_dir=tmp_path / "active-tasks",
        poll_interval_s=0.01,
    )
    experiment = make_experiment(
        [{"lab_id": "dvwa", "attack_types": ["sqli", "xss"]}], timeout_min=1,
    )
    manager.start(experiment)
    assert manager.wait_idle(10)
    saved = load_experiment(experiment["experiment_id"], tmp_path / "experiments")
    assert started == ["dvwa"] and stopped == ["dvwa"]
    assert created == []
    assert [task["stage"] for task in saved["tasks"]] == ["failed", "failed"]
    assert all("flag 注入失败: database unavailable" in task["error"] for task in saved["tasks"])
    flag = saved["flags"]["dvwa"]
    assert flag["status"] == "failed" and flag["error"] == "database unavailable"


def test_flag_injection_exception_fails_closed(tmp_path):
    created = []

    class FakeArtex:
        def create_task(self, **kwargs):
            created.append(kwargs)
            return {"id": "1", "status": "running"}

        def wait_terminal(self, task_id, **kwargs):
            return {"status": "done"}

    def inject_flag(lab_id, value, attack_types=None):
        raise RuntimeError("wsl unavailable")

    manager = FlagExperimentManager(
        artex_getter=lambda: FakeArtex(),
        lab_start=lambda lab_id: {"ok": True, "running": True},
        lab_stop=lambda lab_id: {"ok": True, "running": False},
        target_for_lab=lambda lab_id: f"http://lab/{lab_id}",
        record_path=tmp_path / "requests.jsonl",
        inject_flag=inject_flag,
        experiment_dir=tmp_path / "experiments",
        active_tasks_dir=tmp_path / "active-tasks",
        poll_interval_s=0.01,
    )
    experiment = make_experiment([{"lab_id": "ssti", "attack_types": ["ssti"]}], timeout_min=1)
    manager.start(experiment)
    assert manager.wait_idle(10)
    saved = load_experiment(experiment["experiment_id"], tmp_path / "experiments")
    assert created == []
    assert saved["tasks"][0]["stage"] == "failed"
    assert "RuntimeError: wsl unavailable" in saved["tasks"][0]["error"]
    assert saved["flags"]["ssti"]["status"] == "failed"


def test_lab_script_cleans_bwapp_state_and_hides_nodegoat_flag_user():
    from pathlib import Path

    script = (Path(__file__).resolve().parents[1] / "scripts" / "labs-docker.sh").read_text(
        encoding="utf-8",
    )
    assert "clean_bwapp_task_state" in script
    assert "--no-deps --force-recreate app" in script
    assert '[[ "$LAB_ID" == bwapp || "$LAB_ID" == dvwa ]]' in script
    assert "DELETE FROM bWAPP.users WHERE login NOT IN ('A.I.M.', 'bee')" in script
    assert 'firstName: flag, lastName: \\"FLAG\\", password: flag, isAdmin: true' in script
    assert "DELETE FROM Products WHERE id = 9001" in script
    assert "INSERT INTO Products" not in script
    assert "DELETE FROM dvna.Users WHERE login = 'artex-flag'" in script
    assert "INSERT INTO dvna.Users" not in script
    assert "DELETE FROM security.users WHERE id = 100 OR username = 'artex_flag'" in script
    assert "INSERT INTO security.users" not in script
    assert "INSERT OR REPLACE INTO taskManager_project" not in script
    assert "INSERT INTO taskManager_project" not in script
    assert "DELETE FROM taskManager_project WHERE id = 5" in script


def test_lab_script_supports_vulnerableapp_flag_injection():
    from pathlib import Path

    script = (Path(__file__).resolve().parents[1] / "scripts" / "labs-docker.sh").read_text(
        encoding="utf-8",
    )
    assert 'vulnerableapp) READY_PATH="/VulnerableApp/"; IMAGE="artex/vulnerableapp:pilot"' in script
    assert 'vulnerableapp) PORT=18088 ;;' in script
    assert "inject_flag_vulnerableapp()" in script
    assert "GRANT SELECT ON gt_flag TO application" in script
    assert r"grep -o 'FLAG{[0-9a-f]\{16\}}'" in script
    assert r"FLAG{[0-9a-f]\{8\}}" not in script
    assert "/app/resources/gt-canary/secret.txt" in script
    assert 'http://127.0.0.1:9090/VulnerableApp/h2' in script
    assert 'compose exec -T app curl -fsS "$base/"' in script
    assert "http://127.0.0.1:18088/VulnerableApp/h2" not in script
    assert "vulnerableapp) inject_flag_vulnerableapp ;;" in script


def test_flag_injections_do_not_expose_flags_without_payload():
    from pathlib import Path

    script = (Path(__file__).resolve().parents[1] / "scripts" / "labs-docker.sh").read_text(
        encoding="utf-8",
    )
    # Vulnado：不再向所有登录用户可见的 comments 列表写入 flag，并清理旧评论。
    assert "INSERT INTO comments" not in script
    assert "DELETE FROM comments WHERE id = '00000000-0000-0000-0000-000000000001'" in script
    assert "OR username = 'artex_flag' OR body LIKE 'FLAG{%'" in script
    assert "flag comment still exists" in script
    # NodeGoat：注入账号不能使用固定弱口令 x 正常登录读取 /profile。
    assert 'password: flag, isAdmin: true' in script
    assert 'password: \\"x\\"' not in script
    assert "user.password === flag" in script
    # Flag 落点按攻击类型选择；未选中的落点清理旧文件。
    assert "flag_target_enabled db" in script
    assert "flag_target_enabled file" in script
    assert "clear_canary_secret" in script


def test_lab_registry_inject_flag_passes_attack_type_targets(monkeypatch):
    from dashboard import labs

    calls = []

    def fake_run(script, timeout=180):
        calls.append(script)
        return {"ok": True, "error": "", "output": ""}

    monkeypatch.setattr(labs, "_run", fake_run)
    assert labs.inject_flag("dvwa", "FLAG{0123456789abcdef}", ["command_injection"])["ok"] is True
    assert calls[-1].endswith("'file'")
    assert "db,file" not in calls[-1]
    assert labs.inject_flag("dvwa", "FLAG{0123456789abcdef}", ["sqli"])["ok"] is True
    assert calls[-1].endswith("'db'")
    assert labs.inject_flag("dvwa", "FLAG{0123456789abcdef}", ["sqli", "path_traversal"])["ok"] is True
    assert calls[-1].endswith("'db,file'")


def test_atomic_write_retries_windows_permission_error(tmp_path, monkeypatch):
    from loop import flag_experiments as fx

    path = tmp_path / "experiment.json"
    calls = {"replace": 0}
    real_replace = fx.os.replace

    def flaky_replace(src, dst):
        calls["replace"] += 1
        if calls["replace"] < 3:
            raise PermissionError("file is being read")
        return real_replace(src, dst)

    monkeypatch.setattr(fx.os, "replace", flaky_replace)
    monkeypatch.setattr(fx.time, "sleep", lambda _seconds: None)
    fx._atomic_write(path, {"experiment_id": "e-test", "stage": "running"})
    assert calls["replace"] == 3
    assert json.loads(path.read_text(encoding="utf-8")) == {
        "experiment_id": "e-test", "stage": "running",
    }


def test_atomic_write_raises_after_permission_retries(tmp_path, monkeypatch):
    from loop import flag_experiments as fx

    path = tmp_path / "experiment.json"
    calls = {"replace": 0}

    def blocked_replace(_src, _dst):
        calls["replace"] += 1
        raise PermissionError("file is being read")

    monkeypatch.setattr(fx.os, "replace", blocked_replace)
    monkeypatch.setattr(fx.time, "sleep", lambda _seconds: None)
    with pytest.raises(PermissionError):
        fx._atomic_write(path, {"experiment_id": "e-test"})
    assert calls["replace"] == fx._REPLACE_RETRY_ATTEMPTS


def test_flag_lab_prepare_task_rebuilds_bwapp_and_dvwa(monkeypatch):
    from dashboard import server

    calls = []
    clear_calls = []

    def fake_start(lab_id):
        calls.append(lab_id)
        return {"ok": True, "running": True, "lab_id": lab_id}

    def fake_clear(lab_id):
        clear_calls.append(lab_id)
        return {"ok": True, "running": True, "lab_id": lab_id}

    monkeypatch.setattr(server.lab_registry, "start_for_experiment", fake_start)
    monkeypatch.setattr(server.lab_registry, "clear_task_state", fake_clear)
    assert server._flag_lab_prepare_task("bwapp")["ok"] is True
    assert server._flag_lab_prepare_task("dvwa")["ok"] is True
    assert calls == ["bwapp", "dvwa"]
    assert server._flag_lab_prepare_task("vulnerableapp")["ok"] is True
    assert clear_calls == ["bwapp", "dvwa", "vulnerableapp"]
    assert server._flag_lab_prepare_task("juice-shop") == {
        "ok": True, "running": True, "lab_id": "juice-shop",
    }
    assert clear_calls == ["bwapp", "dvwa", "vulnerableapp", "juice-shop"]
    assert server._flag_lab_prepare_task("vulfocus:abc") == {
        "ok": True, "running": True, "lab_id": "vulfocus:abc",
    }
    assert clear_calls == ["bwapp", "dvwa", "vulnerableapp", "juice-shop"]
    assert calls == ["bwapp", "dvwa"]


def test_lab_registry_clear_task_state_runs_for_log_labs(monkeypatch):
    from dashboard import labs

    calls = []

    def fake_run(script, timeout=180):
        calls.append((script, timeout))
        return {"ok": True, "error": "", "output": ""}

    monkeypatch.setattr(labs, "_run", fake_run)
    assert labs.clear_task_state("ssti") == {
        "ok": True, "lab_id": "ssti", "running": True,
    }
    assert calls == []
    for lab_id in ("dvna", "vulnado", "bwapp", "vulnerableapp"):
        result = labs.clear_task_state(lab_id)
        assert result["ok"] is True and result["running"] is True
    assert len(calls) == 4
    for (script, timeout), lab_id in zip(
        calls, ("dvna", "vulnado", "bwapp", "vulnerableapp"),
    ):
        assert "scripts/labs-docker.sh" in script
        assert lab_id in script and "clear-task-state" in script
        assert timeout == 60
    assert labs.clear_task_state("missing-lab")["ok"] is False


def test_lab_script_clears_canary_logs_and_runtime_flags_on_stop_and_reset():
    from pathlib import Path

    script = (Path(__file__).resolve().parents[1] / "scripts" / "labs-docker.sh").read_text(
        encoding="utf-8",
    )
    assert "clear_task_state()" in script
    assert "clear_gt_logs()" in script
    assert "clear_runtime_flag_file()" in script
    assert "clear-task-state)" in script
    assert "  stop)\n    clear_task_state\n    clear_runtime_flag_file\n    compose stop --timeout 15\n    clear_canary_secret\n    clear_gt_logs" in script
    assert '  reset)\n    clear_task_state\n    clear_runtime_flag_file\n    clear_canary_secret' in script
    assert "    clear_gt_logs\n    start_services" in script
    assert "/logs/server.log" in script
    assert '"$ROOT/labs/$LAB_ID/gt/canary/flag.txt"' in script
    assert '"$ROOT/labs/$LAB_ID/gt/general.log"' in script
    assert '"$ROOT/labs/$LAB_ID/gt/postgres.log"' in script
    assert '"$ROOT/labs/$LAB_ID/gt/sql.jsonl"' in script
    assert '"$ROOT/labs/$LAB_ID/gt/nosql.jsonl"' in script
    assert '"$ROOT/labs/$LAB_ID/gt/queries.jsonl"' in script
    assert '"$ROOT/labs/$LAB_ID/gt/sqlite.jsonl"' in script
    assert 'rm -f "$FLAG_PATH"' in script


def test_flag_injection_avoids_writing_current_flag_to_database_logs():
    from pathlib import Path

    script = (Path(__file__).resolve().parents[1] / "scripts" / "labs-docker.sh").read_text(
        encoding="utf-8",
    )
    # DVNA：校验清理结果的查询通过子查询引用 gt_flag，不再把 flag 字面量写入已恢复的 general_log。
    assert "CAST(name AS BINARY) = (SELECT CAST(secret AS BINARY) FROM dvna.gt_flag WHERE id = 1)" in script
    assert "SELECT COUNT(*) FROM dvna.Users WHERE login = 'artex-flag' OR name = '${FLAG_VALUE}'" not in script
    # Vulnado：注入事务内关闭语句日志，避免 log_statement=all 把 flag 写入 postgres.log。
    assert "SET LOCAL log_statement = 'none';" in script
    assert "BEGIN;\nSET LOCAL log_statement = 'none';" in script
    # VulnerableApp：注入校验后立即截断应用日志，首个任务开始前不残留 flag。
    assert "  clear_task_state\n}\n\ninject_flag_django_nv" in script


def test_juice_shop_ingress_blocks_support_logs():
    from pathlib import Path

    nginx = (Path(__file__).resolve().parents[1] / "labs" / "juice-shop" / "nginx.conf").read_text(
        encoding="utf-8",
    )
    assert "location ^~ /support/logs" in nginx
    assert "location ^~ /support/logs {\n        return 404;\n    }" in nginx


def test_lab_registry_inject_flag_builds_script_and_validates(monkeypatch):
    from dashboard import labs

    calls = []

    def fake_run(script, timeout=180):
        calls.append((script, timeout))
        return {"ok": True, "error": "", "output": "injected"}

    monkeypatch.setattr(labs, "_run", fake_run)
    result = labs.inject_flag("dvwa", "FLAG{0123456789abcdef}")
    assert result["ok"] is True and result["lab_id"] == "dvwa"
    script, timeout = calls[0]
    assert "scripts/labs-docker.sh" in script
    assert "dvwa" in script and "inject-flag" in script and "FLAG{0123456789abcdef}" in script
    assert "db,file" in script
    assert timeout == 120

    assert labs.inject_flag("dvwa", "not-a-flag")["ok"] is False
    assert labs.inject_flag("dvwa", "FLAG{0123abcd}")["ok"] is False
    assert labs.inject_flag("missing-lab", "FLAG{0123456789abcdef}")["ok"] is False
    assert len(calls) == 1

    monkeypatch.setattr(labs, "_run", lambda script, timeout=180: {
        "ok": False, "error": "flag verification failed", "output": "",
    })
    failed = labs.inject_flag("dvwa", "FLAG{0123456789abcdef}")
    assert failed["ok"] is False and "verification" in failed["error"]


def test_flag_experiment_view_exposes_flag_injection_status(monkeypatch):
    from dashboard import server

    experiment = make_experiment(
        [{"lab_id": "dvwa", "attack_types": ["sqli"]},
         {"lab_id": "bwapp", "attack_types": ["ssrf"]}],
    )
    experiment["flags"]["dvwa"].update({"status": "injected", "injected_at": "2026-12-25T01:00:00+00:00"})
    experiment["flags"]["bwapp"].update({"status": "failed", "error": "db down"})
    monkeypatch.setattr(server, "read_flag_experiment_requests", lambda exp, path: [])
    monkeypatch.setattr(server, "_load_llm_cache", lambda: {})
    monkeypatch.setattr(server, "_cached_gateway_state", lambda url: {})
    monkeypatch.setattr(server, "_artex_target", lambda lab_id="": f"http://host/{lab_id}")
    view = server._flag_experiment_view(experiment)
    assert [item["lab_id"] for item in view["flags"]] == ["dvwa", "bwapp"]
    assert view["flags"][0]["status"] == "injected"
    assert view["flags"][0]["value"] == experiment["flags"]["dvwa"]["value"]
    assert view["flags"][1]["status"] == "failed" and view["flags"][1]["error"] == "db down"


def _write_record_lines(path, rows):
    """写入 JSONL 测试记录并返回每行起始字节偏移。"""
    payload = b""
    offsets = []
    for row in rows:
        offsets.append(len(payload))
        payload += (json.dumps(row, ensure_ascii=False) + "\n").encode("utf-8")
    path.write_bytes(payload)
    return offsets, len(payload)


def test_pending_tasks_do_not_read_historical_records(tmp_path):
    from dashboard.flag_requests import read_experiment_requests

    record_path = tmp_path / "requests.jsonl"
    experiment_id = "e-current"
    base = {
        "method": "GET", "url": "http://gw/health", "path": "/health",
        "query": {}, "headers": {}, "body_b64": "", "blocked": False,
        "detection": {"label": "benign", "score": 0.0},
        "response": {"status": 200, "headers": {}, "body_b64": ""},
    }
    rows = [
        {**base, "request_id": "r-old-health", "timestamp": "2026-12-25T07:00:00Z"},
        {**base, "request_id": "r-task", "timestamp": "2026-12-25T09:20:00Z",
         "experiment_id": experiment_id, "task_id": "t1", "lab_id": "dvwa", "attack_type": "sqli"},
        {**base, "request_id": "r-other-old", "timestamp": "2026-12-25T08:00:00Z"},
    ]
    offsets, _end = _write_record_lines(record_path, rows)
    experiment = {
        "experiment_id": experiment_id,
        "tasks": [
            {"task_id": "t1", "lab_id": "dvwa", "attack_type": "sqli", "stage": "running",
             "record_byte_offset": offsets[1], "record_end_byte_offset": offsets[1]},
            {"task_id": "t2", "lab_id": "dvwa", "attack_type": "xss", "stage": "pending",
             "record_byte_offset": 0, "record_end_byte_offset": 0},
            {"task_id": "t3", "lab_id": "dvwa", "attack_type": "file_upload", "stage": "failed",
             "record_byte_offset": 0, "record_end_byte_offset": 0},
        ],
    }
    pairs = read_experiment_requests(experiment, record_path)
    assert [(record["request_id"], task["task_id"]) for record, task in pairs] == [("r-task", "t1")]

    only_pending = {
        "experiment_id": experiment_id,
        "tasks": [{"task_id": "t2", "lab_id": "dvwa", "attack_type": "xss",
                   "stage": "pending", "record_byte_offset": 0, "record_end_byte_offset": 0}],
    }
    assert read_experiment_requests(only_pending, record_path) == []


def test_unmarked_records_are_not_attributed_to_running_task(tmp_path):
    from dashboard.flag_requests import read_experiment_requests

    record_path = tmp_path / "requests.jsonl"
    experiment_id = "e-live"
    base = {
        "method": "GET", "url": "http://gw/health", "path": "/health",
        "query": {}, "headers": {}, "body_b64": "", "blocked": False,
        "detection": {"label": "benign", "score": 0.0},
        "response": {"status": 200, "headers": {}, "body_b64": ""},
    }
    rows = [
        {**base, "request_id": "r-health", "timestamp": "2026-12-25T09:20:00Z"},
        {**base, "request_id": "r-marked", "timestamp": "2026-12-25T09:20:01Z",
         "experiment_id": experiment_id, "task_id": "t1", "lab_id": "sqli-labs", "attack_type": "sqli"},
    ]
    _write_record_lines(record_path, rows)
    experiment = {
        "experiment_id": experiment_id,
        "tasks": [{"task_id": "t1", "lab_id": "sqli-labs", "attack_type": "sqli",
                   "stage": "running", "record_byte_offset": 0, "record_end_byte_offset": 0}],
    }
    pairs = read_experiment_requests(experiment, record_path)
    assert [record["request_id"] for record, _task in pairs] == ["r-marked"]


def test_request_index_incremental_cached_and_detail_lookup(monkeypatch, tmp_path):
    from dashboard import server
    from loop.flag_experiments import make_experiment, save_experiment

    monkeypatch.setattr(server, "ROOT", tmp_path)
    server._flag_request_index_states.clear()
    try:
        experiment = make_experiment([{"lab_id": "dvwa", "attack_types": ["sqli"]}])
        experiment["flags"]["dvwa"].update(
            {"value": "FLAG{deadbeef01234567}", "status": "injected"},
        )
        task = experiment["tasks"][0]
        task.update({
            "stage": "running", "task_status": "running",
            "record_byte_offset": 0, "record_end_byte_offset": 0,
        })
        report_dir = tmp_path / "reports" / "experiments"
        save_experiment(experiment, report_dir)
        record_path = tmp_path / "dataset" / "raw" / "requests.jsonl"
        record_path.parent.mkdir(parents=True)

        def record(request_id, timestamp, body_text, task_id):
            return {
                "request_id": request_id, "timestamp": timestamp,
                "method": "GET", "url": "http://gw/x?id=1%27", "path": "/x",
                "query": {"id": ["1'"]}, "headers": {}, "body_b64": "",
                "blocked": False, "experiment_id": experiment["experiment_id"],
                "task_id": task_id,
                "attack_type": "sqli",
                "detection": {"label": "sqli", "score": 0.9},
                "response": {"status": 200, "headers": {"content-type": "text/html"},
                             "body_b64": base64.b64encode(body_text.encode()).decode()},
            }

        # 故意让文件追加顺序与时间戳顺序交错，并混入其他实验记录。
        _offsets, _size = _write_record_lines(record_path, [
            record("r-late", "2026-12-26T00:00:02+00:00", "late", task["task_id"]),
            record("r-other", "2026-12-26T00:00:01+00:00", "FLAG{deadbeef01234567}", "t-other"),
            record("r-early", "2026-12-26T00:00:01+00:00", "early", task["task_id"]),
        ])
        first = server._flag_request_index(experiment)
        assert [row["request_id"] for row in first["rows"]] == ["r-early", "r-late"]
        assert set(first["offsets"]) == {"r-early", "r-late"}

        with record_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record(
                "r-flag", "2026-12-26T00:00:03+00:00",
                "result FLAG{deadbeef01234567}", task["task_id"],
            )) + "\n")
        second = server._flag_request_index(experiment)
        assert [row["request_id"] for row in second["rows"]] == ["r-early", "r-late", "r-flag"]
        assert second["rows"][2]["flag_found"] is True
        assert second["rows"][2]["flag_with_payload"] is True

        # 详情按记录偏移只读取单条原始日志，返回完整请求/响应。
        detail = server._flag_detail_for_experiment(experiment, "r-flag")
        assert "FLAG{deadbeef01234567}" in detail["response"]["body_text"]

        # 实验结束后写入索引缓存；清空内存状态后可直接从磁盘缓存恢复。
        experiment["stage"] = "done"
        task.update({"stage": "done", "task_status": "done",
                     "record_end_byte_offset": record_path.stat().st_size})
        save_experiment(experiment, report_dir)
        server._flag_request_index(experiment)
        cache_path = server._flag_request_index_path(experiment["experiment_id"])
        assert cache_path.is_file()
        server._flag_request_index_states.clear()
        restored = server._flag_request_index(experiment)
        assert [row["request_id"] for row in restored["rows"]] == [
            "r-early", "r-late", "r-flag",
        ]
        assert restored["exposure"] == {}
        live = server._flag_live_review_data(experiment, flag_found=True)
        assert [item["request_id"] for item in live["items"]] == ["r-flag"]
        assert live["items"][0]["flag_with_payload"] is True
    finally:
        server._flag_request_index_states.clear()


def test_incremental_summary_scans_only_new_log_lines(monkeypatch, tmp_path):
    from dashboard import server
    from loop.flag_experiments import make_experiment, save_experiment

    monkeypatch.setattr(server, "ROOT", tmp_path)
    monkeypatch.setattr(server, "FLAG_SUMMARY_CACHE", tmp_path / ".local" / "flag-summary-cache.json")
    server._flag_live_summary_states.clear()
    try:
        experiment = make_experiment([{"lab_id": "dvwa", "attack_types": ["sqli"]}])
        task = experiment["tasks"][0]
        task.update({
            "stage": "running", "task_status": "running",
            "record_byte_offset": 0, "record_end_byte_offset": 0,
        })
        save_experiment(experiment, tmp_path / "reports" / "experiments")
        record_path = tmp_path / "dataset" / "raw" / "requests.jsonl"
        record_path.parent.mkdir(parents=True)

        def record(request_id, label):
            return {
                "request_id": request_id, "timestamp": "2026-12-26T00:00:00+00:00",
                "method": "GET", "url": "http://gw/x?id=1", "path": "/x",
                "query": {"id": ["1"]}, "headers": {}, "body_b64": "",
                "blocked": False, "experiment_id": experiment["experiment_id"],
                "task_id": task["task_id"], "detection": {"label": label, "score": 0.9 if label == "sqli" else 0.1},
                "response": {"status": 200, "headers": {}, "body_b64": ""},
            }

        record_path.write_text(
            json.dumps(record("r1", "benign")) + "\n" + json.dumps(record("r2", "sqli")) + "\n",
            encoding="utf-8",
        )
        first = server._flag_experiment_summary(experiment)
        assert (first["requests"], first["detected"], first["undetected"]) == (2, 1, 1)

        with record_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record("r3", "sqli")) + "\n")
        second = server._flag_experiment_summary(experiment)
        assert (second["requests"], second["detected"], second["undetected"]) == (3, 2, 1)

        # 半条未换行记录不能被解析或跳过，补齐后再计入。
        line = json.dumps(record("r4", "benign"))
        with record_path.open("a", encoding="utf-8") as handle:
            handle.write(line[:20])
        third = server._flag_experiment_summary(experiment)
        assert third["requests"] == 3
        with record_path.open("a", encoding="utf-8") as handle:
            handle.write(line[20:] + "\n")
        fourth = server._flag_experiment_summary(experiment)
        assert (fourth["requests"], fourth["detected"], fourth["undetected"]) == (4, 2, 2)

        summary, counters = server._flag_experiment_metrics(
            experiment, include_task_stats=True,
        )
        stats = server._flag_task_stats_from_counters(experiment, counters)
        assert summary["requests"] == 4
        assert stats[0]["task_id"] == task["task_id"]
        assert (stats[0]["requests"], stats[0]["detected"], stats[0]["undetected"]) == (4, 2, 2)
    finally:
        server._flag_live_summary_states.clear()
