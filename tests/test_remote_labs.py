"""测试模块：远程 Vulfocus 靶场接入。

覆盖：
1. lab_id 前缀映射（vulfocus:<环境ID>）；
2. /api/catalog + /api/status 合并快照与未配置降级；
3. ensure_running 复用已运行实例、启动并轮询入口 URL、失败返回；
4. stop 拒绝空 ID 与 all；
5. ResponseOnlyProvider 的报错/延时证据判定；
6. 网关动态上游文件解析与配置环境变量；
7. /api/remote-labs 接口与远程实验启动/清理流程。
"""
from __future__ import annotations

from types import SimpleNamespace

from fastapi import HTTPException
from fastapi.testclient import TestClient
import pytest

from dashboard import remote_labs, server
from gateway.config import GatewayConfig, read_dynamic_upstream
from gateway.proxy import _rewrite_location
from groundtruth.collector import ResponseOnlyProvider


def test_remote_lab_prefix_helpers():
    assert remote_labs.is_remote_lab("vulfocus:demo")
    assert not remote_labs.is_remote_lab("vulfocus:")
    assert not remote_labs.is_remote_lab("sqli-labs")
    assert remote_labs.remote_item_id("vulfocus:demo") == "demo"
    assert remote_labs.remote_item_id("dvwa") == ""
    assert remote_labs.lab_id_for("demo") == "vulfocus:demo"


def test_snapshot_merges_catalog_and_status(monkeypatch):
    monkeypatch.setenv("VULFOCUS_URL", "http://vf.example:18091/")
    monkeypatch.setattr(remote_labs, "fetch_catalog", lambda timeout=8.0: [
        {"id": "a", "index": 1, "component": "A", "category": "SQL注入",
         "kind": "http", "waap_reachable": True},
        {"id": "b", "index": 2, "component": "B", "category": "命令注入",
         "kind": "tcp", "waap_reachable": False},
    ])
    monkeypatch.setattr(remote_labs, "fetch_status", lambda timeout=5.0: {
        "updated_at": "2026-01-01T00:00:00+00:00",
        "max_running": 1,
        "instances": {"a": {"id": "a", "url": "http://vf.example:10001/",
                            "waf_port": 10001, "backend_port": 20000, "started_at": "t"}},
    })
    snap = remote_labs.snapshot()
    assert snap["configured"] is True and snap["ok"] is True
    assert snap["url"] == "http://vf.example:18091"
    assert snap["running"] == ["a"]
    assert snap["updated_at"].startswith("2026-01-01")
    by_id = {item["id"]: item for item in snap["items"]}
    assert by_id["a"]["running"] is True
    assert by_id["a"]["url"] == "http://vf.example:10001/"
    assert by_id["a"]["runnable"] is True
    assert by_id["b"]["running"] is False
    assert by_id["b"]["runnable"] is False


def test_snapshot_unconfigured(monkeypatch):
    monkeypatch.delenv("VULFOCUS_URL", raising=False)
    snap = remote_labs.snapshot()
    assert snap["configured"] is False
    assert snap["ok"] is False
    assert "VULFOCUS_URL" in snap["error"]


def test_ensure_running_reuses_running_and_starts_absent(monkeypatch):
    monkeypatch.setenv("VULFOCUS_URL", "http://vf.example:18091")
    calls = []

    def fake_get_json(url, timeout):
        calls.append((url, timeout))
        return {"ok": True}

    monkeypatch.setattr(remote_labs, "_get_json", fake_get_json)
    statuses = iter([
        {"instances": {"x": {"url": "http://vf.example:10001/"}}},
        {"instances": {}},
        {"instances": {"x": {"url": "http://vf.example:10001/"}}},
    ])
    monkeypatch.setattr(remote_labs, "fetch_status", lambda timeout=5.0: next(statuses))
    reused = remote_labs.ensure_running("x")
    assert reused["ok"] is True and reused["already_running"] is True
    assert calls == []
    started = remote_labs.ensure_running("x")
    assert started["ok"] is True and started["already_running"] is False
    assert started["url"] == "http://vf.example:10001/"
    assert calls[0][0] == "http://vf.example:18091/api/start?id=x"


def test_ensure_running_failure_and_stop_guard(monkeypatch):
    monkeypatch.setenv("VULFOCUS_URL", "http://vf.example:18091")
    monkeypatch.setattr(remote_labs, "fetch_status", lambda timeout=5.0: {"instances": {}})
    monkeypatch.setattr(remote_labs, "_get_json", lambda url, timeout: {"ok": False, "error": "未知环境"})
    assert remote_labs.ensure_running("nope") == {"ok": False, "error": "未知环境"}

    called = []
    monkeypatch.setattr(remote_labs, "_get_json",
                        lambda url, timeout: called.append(url) or {"ok": True})
    assert remote_labs.stop("all")["ok"] is False
    assert remote_labs.stop("")["ok"] is False
    assert called == []
    assert remote_labs.stop("x")["ok"] is True
    assert called[-1].endswith("/api/stop?id=x")


def test_response_only_provider_evidence():
    provider = ResponseOnlyProvider()
    texts = {}
    provider.response_lookup = texts.get
    # 首次请求建立耗时基线；报错响应命中 error_based
    assert provider.verdict("r1", key="k", observed_duration_ms=100).success is False
    texts["r2"] = "You have an error in your SQL syntax near ..."
    error_truth = provider.verdict("r2", key="k", observed_duration_ms=50)
    assert error_truth.success is True
    assert error_truth.evidence == ["error_based"]
    # 2 秒不满足绝对下限；3.1 秒且远超基线 100ms 判定 time_based
    texts["r3"] = "ok"
    assert provider.verdict("r3", key="k", observed_duration_ms=2000).success is False
    assert provider.verdict("r4", key="k", observed_duration_ms=3100).evidence == ["time_based"]
    assert provider.peek_sql("r1") == []
    assert provider.has_baseline("k")
    assert provider.settle() == {}


def test_read_dynamic_upstream(tmp_path):
    missing = tmp_path / "missing.json"
    assert read_dynamic_upstream(str(missing)) == ""
    path = tmp_path / "remote.json"
    path.write_text('{"url":"http://172.18.37.238:10001/"}', encoding="utf-8")
    assert read_dynamic_upstream(str(path)) == "http://172.18.37.238:10001"
    path.write_text('{"url":"javascript:alert(1)"}', encoding="utf-8")
    assert read_dynamic_upstream(str(path)) == ""
    path.write_text("not json", encoding="utf-8")
    assert read_dynamic_upstream(str(path)) == ""


def test_rewrite_location_keeps_client_on_gateway():
    assert _rewrite_location(
        "http://172.18.37.238:10001/unified-console.html",
        "http://172.18.37.238:10001/",
        "172.22.160.1:8086",
    ) == "http://172.22.160.1:8086/unified-console.html"
    # 相对地址与第三方地址保持不变
    assert _rewrite_location("/login", "http://172.18.37.238:10001/", "gw:8086") == "/login"
    assert _rewrite_location(
        "https://other.example/x", "http://172.18.37.238:10001/", "gw:8086"
    ) == "https://other.example/x"


def test_gateway_config_reads_dynamic_upstream_env(monkeypatch, tmp_path):
    monkeypatch.setenv("GATEWAY_DYNAMIC_UPSTREAM_FILE", ".local/remote-upstream.json")
    config = GatewayConfig.from_env(tmp_path)
    assert config.dynamic_upstream_file == ".local/remote-upstream.json"


def test_remote_labs_endpoint(monkeypatch):
    snapshot = {
        "configured": True, "url": "http://vf", "ok": True, "error": "",
        "updated_at": "", "max_running": 1, "instances": {}, "running": [],
        "items": [{"id": "x", "runnable": True}],
    }
    monkeypatch.setattr(server.remote_labs, "snapshot", lambda: snapshot)
    response = TestClient(server.app).get("/api/remote-labs")
    assert response.status_code == 200
    assert response.json()["items"][0]["id"] == "x"


def test_start_campaign_remote_lab_writes_and_clears_upstream(monkeypatch, tmp_path):
    item = {
        "id": "demo-1", "index": 1, "component": "Demo", "category": "SQL注入",
        "image": "img", "kind": "http", "waap_reachable": True, "runnable": True,
    }
    monkeypatch.setattr(server, "ROOT", tmp_path)
    monkeypatch.setattr(server, "_ensure_session", lambda: None)
    monkeypatch.setattr(server, "_artex", SimpleNamespace(connected=True))
    monkeypatch.setattr(server, "_llm_state", lambda: {"configured": True, "provider": "p", "model": "m"})
    monkeypatch.setattr(server, "save_campaign", lambda state: None)
    monkeypatch.setattr(server.remote_labs, "snapshot", lambda: {
        "configured": True, "ok": True, "error": "", "items": [item],
    })
    monkeypatch.setattr(server.remote_labs, "ensure_running", lambda item_id, timeout=1200.0: {
        "ok": True, "running": True, "already_running": False, "url": "http://vf:10001/",
    })
    stopped = []
    monkeypatch.setattr(server.remote_labs, "stop",
                        lambda item_id, timeout=60.0: stopped.append(item_id) or {"ok": True})
    monkeypatch.setattr(server, "_gateway_state", lambda url: {
        "ok": True, "mode": "block", "detector": "rules", "threshold": 0.5,
        "upstreams": {"remote": "http://127.0.0.1:18086"},
    })

    class FakeManager:
        def __init__(self):
            self.factory = None
            self.state = None
            self.stop_event = None

        def running(self):
            return False

        def start(self, factory, state):
            self.factory = factory
            self.state = state

    fake_manager = FakeManager()
    monkeypatch.setattr(server, "manager", fake_manager)
    captured = {}

    class FakeRunner:
        def __init__(self, **kwargs):
            captured["kwargs"] = kwargs

        def run(self, state, *, timeout_min=30, stop_event=None):
            captured["state"] = state
            captured["timeout_min"] = timeout_min
            state.stage = "done"

    monkeypatch.setattr(server, "CampaignRunner", FakeRunner)
    response = TestClient(server.app).post(
        "/api/campaigns", json={"lab_id": "vulfocus:demo-1", "mode": "live", "timeout_min": -3}
    )
    assert response.status_code == 200
    assert fake_manager.state.config["timeout_min"] == 0
    data = response.json()
    assert data["ok"] is True and data["campaign_id"].startswith("c-")
    state = fake_manager.state
    assert state.lab_id == "vulfocus:demo-1"
    assert state.config["remote"]["url"] == "http://vf:10001/"
    assert state.config["gateway"]["dynamic_upstream"] == "http://vf:10001/"
    assert isinstance(captured["kwargs"]["provider"], ResponseOnlyProvider)
    assert captured["kwargs"]["gateway_url"].endswith(":8086")
    upstream_file = tmp_path / ".local" / "remote-upstream.json"
    assert read_dynamic_upstream(str(upstream_file)) == "http://vf:10001"

    # 后台线程收尾：清理动态上游文件并停止远程容器
    fake_manager.factory(state)
    assert captured["timeout_min"] == 0
    assert stopped == ["demo-1"]
    assert not upstream_file.exists()


def test_parse_timeout_min_accepts_unlimited_and_large_values():
    assert server._parse_timeout_min(None) == 30
    assert server._parse_timeout_min("") == 30
    assert server._parse_timeout_min(0) == 0
    assert server._parse_timeout_min(-10) == 0
    assert server._parse_timeout_min(240) == 240
    assert server._parse_timeout_min(100000) == 100000
    with pytest.raises(HTTPException) as exc:
        server._parse_timeout_min("abc")
    assert exc.value.status_code == 400


def test_start_campaign_remote_rejects_simulated(monkeypatch):
    monkeypatch.setattr(server, "manager", SimpleNamespace(running=lambda: False))
    monkeypatch.setattr(server, "_ensure_session", lambda: None)
    response = TestClient(server.app).post(
        "/api/campaigns", json={"lab_id": "vulfocus:demo-1", "mode": "simulated"}
    )
    assert response.status_code == 400
    assert "远程靶场仅支持真实攻击模式" in response.json()["detail"]
