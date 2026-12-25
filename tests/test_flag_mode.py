"""Flag 检出模式：实验展开、调度、网关任务标记和检测投影测试。"""

from __future__ import annotations

import base64
import json
import time

import httpx
from fastapi.testclient import TestClient

from dashboard.flag_requests import (
    export_row, filter_rows, project_detail, project_row, summarize,
)
from gateway import proxy
from gateway.config import GatewayConfig
from gateway.detector import RulesDetector
from loop.flag_experiments import (
    FlagExperimentManager, expand_targets, load_experiment, make_experiment,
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
    assert not any((tmp_path / "active-tasks").glob("*.json"))


def test_gateway_records_per_lab_task_marker(tmp_path, monkeypatch):
    marker_dir = tmp_path / "active-tasks"
    marker_dir.mkdir()
    (marker_dir / "dvwa.json").write_text(json.dumps({
        "experiment_id": "e-flag", "task_id": "t-flag", "lab_id": "dvwa", "attack_type": "xss",
    }), encoding="utf-8")
    monkeypatch.setattr(proxy, "ACTIVE_TASKS_DIR", marker_dir)
    monkeypatch.setattr(proxy, "ACTIVE_CAMPAIGN_FILE", tmp_path / "missing.json")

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


def test_flag_homepage_is_detection_only_page():
    from dashboard import server
    client = TestClient(server.app)
    response = client.get("/")
    assert response.status_code == 200
    assert "Flag 检出评测" in response.text
    assert "旧控制台" in response.text
