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
from groundtruth.collector import RemoteSqlProvider, ResponseOnlyProvider


def test_remote_lab_prefix_helpers():
    assert remote_labs.is_remote_lab("vulfocus:demo")
    assert not remote_labs.is_remote_lab("vulfocus:")
    assert not remote_labs.is_remote_lab("sqli-labs")
    assert remote_labs.remote_item_id("vulfocus:demo") == "demo"
    assert remote_labs.remote_item_id("dvwa") == ""
    assert remote_labs.lab_id_for("demo") == "vulfocus:demo"


def test_snapshot_merges_catalog_and_status(monkeypatch):
    monkeypatch.setenv("VULFOCUS_URL", "http://vf.example:18091/")
    monkeypatch.delenv("VULFOCUS_REMOTE_MODE", raising=False)
    monkeypatch.setattr(remote_labs, "fetch_catalog", lambda timeout=8.0: [
        {"id": "a", "index": 1, "component": "A", "category": "SQL注入",
         "kind": "http", "waap_reachable": False},
        {"id": "b", "index": 2, "component": "B", "category": "命令注入",
         "kind": "http", "waap_reachable": True},
        {"id": "c", "index": 3, "component": "C", "category": "SQL注入/RCE",
         "kind": "tcp", "waap_reachable": False},
    ])
    monkeypatch.setattr(remote_labs, "fetch_status", lambda timeout=5.0: {
        "updated_at": "2026-01-01T00:00:00+00:00",
        "max_running": 1,
        "instances": {"a": {
            "id": "a", "url": "http://vf.example:11001/", "mode": "direct",
            "direct_port": 11001, "backend_port": 20000, "started_at": "t",
            "general_log": {"requested": True, "enabled": True, "engine": "mysql"},
        }},
    })
    snap = remote_labs.snapshot()
    assert snap["configured"] is True and snap["ok"] is True
    assert snap["url"] == "http://vf.example:18091"
    assert snap["running"] == ["a"]
    assert snap["platform_mode"] == "direct"
    assert snap["updated_at"].startswith("2026-01-01")
    by_id = {item["id"]: item for item in snap["items"]}
    assert by_id["a"]["running"] is True
    assert by_id["a"]["url"] == "http://vf.example:11001/"
    assert by_id["a"]["mode"] == "direct"
    assert by_id["a"]["attack_types"] == ["sqli"]
    assert by_id["a"]["runnable"] is True
    assert by_id["b"]["running"] is False
    assert by_id["b"]["attack_types"] == []
    assert by_id["b"]["runnable"] is False
    assert by_id["c"]["attack_types"] == ["sqli"]
    assert by_id["c"]["runnable"] is False


def test_future_remote_attack_adapter_can_be_registered(monkeypatch):
    monkeypatch.delenv("VULFOCUS_ATTACK_TYPES", raising=False)
    adapter = remote_labs.RemoteAttackAdapter(
        attack_type="xss",
        categories=("XSS",),
        goal_template="{scene} XSS",
        provider_builder=lambda item_id, baseline_path="", **kwargs: ("xss", item_id),
        start_mode="waap",
        general_log=False,
    )
    monkeypatch.setitem(remote_labs._REMOTE_ADAPTERS, "xss", adapter)
    monkeypatch.setitem(remote_labs.GOAL_TEMPLATES, "xss", adapter.goal_template)
    item = {"id": "x1", "category": "反射型XSS", "kind": "http", "waap_reachable": True}
    assert remote_labs.capabilities()["attack_types"] == ["sqli", "xss"]
    assert remote_labs.item_attack_types(item) == ["xss"]
    assert remote_labs.item_supports_attack_type(item, "xss")
    assert not remote_labs.item_supports_attack_type(item, "sqli")
    assert remote_labs.goal_template("xss") == "{scene} XSS"
    provider = adapter.build_provider("x1", "baseline.json")
    assert provider == ("xss", "x1")
    assert adapter.start_options() == {"mode": "waap", "general_log": False}


def test_snapshot_unconfigured(monkeypatch):
    monkeypatch.delenv("VULFOCUS_URL", raising=False)
    snap = remote_labs.snapshot()
    assert snap["configured"] is False
    assert snap["ok"] is False
    assert "VULFOCUS_URL" in snap["error"]


def test_ensure_running_reuses_running_and_starts_absent(monkeypatch):
    monkeypatch.setenv("VULFOCUS_URL", "http://vf.example:18091")
    monkeypatch.delenv("VULFOCUS_REMOTE_MODE", raising=False)
    monkeypatch.delenv("VULFOCUS_GENERAL_LOG", raising=False)
    calls = []

    def fake_get_json(url, timeout):
        calls.append((url, timeout))
        return {
            "ok": True, "mode": "direct", "url": "http://vf.example:11001/",
            "general_log": {"requested": True, "enabled": True, "engine": "mysql",
                            "since": "2026-12-22T08:30:00.000000Z"},
        }

    monkeypatch.setattr(remote_labs, "_get_json", fake_get_json)
    statuses = iter([
        {"instances": {"x": {
            "url": "http://vf.example:11001/", "mode": "direct",
            "general_log": {"requested": True, "enabled": True, "engine": "mysql"},
        }}},
        {"instances": {}},
        {"instances": {"x": {
            "url": "http://vf.example:11001/", "mode": "direct",
            "general_log": {"requested": True, "enabled": True, "engine": "mysql"},
        }}},
    ])
    monkeypatch.setattr(remote_labs, "fetch_status", lambda timeout=5.0: next(statuses))
    reused = remote_labs.ensure_running("x")
    assert reused["ok"] is True and reused["already_running"] is True
    assert reused["url"] == "http://vf.example:11001/"
    assert reused["general_log"]["enabled"] is True
    assert calls == []
    started = remote_labs.ensure_running("x", attack_type="sqli")
    assert started["ok"] is True and started["already_running"] is False
    assert started["url"] == "http://vf.example:11001/"
    assert started["mode"] == "direct"
    assert started["general_log"]["engine"] == "mysql"
    assert "api/start?id=x&mode=direct&general_log=1" in calls[0][0]


def test_ensure_running_restarts_on_mode_or_log_mismatch(monkeypatch):
    monkeypatch.setenv("VULFOCUS_URL", "http://vf.example:18091")
    monkeypatch.delenv("VULFOCUS_REMOTE_MODE", raising=False)
    calls = []
    monkeypatch.setattr(remote_labs, "_get_json",
                        lambda url, timeout: calls.append(url) or {
                            "ok": True, "mode": "direct", "url": "http://vf.example:11001/",
                            "general_log": {"requested": True, "enabled": True},
                        })
    statuses = iter([
        {"instances": {"x": {"url": "http://vf.example:10001/", "mode": "waap",
                            "general_log": {"requested": False, "enabled": False}}}},
        {"instances": {"x": {"url": "http://vf.example:11001/", "mode": "direct",
                            "general_log": {"requested": True, "enabled": True}}}},
    ])
    monkeypatch.setattr(remote_labs, "fetch_status", lambda timeout=5.0: next(statuses))
    result = remote_labs.ensure_running("x", attack_type="sqli")
    assert result["ok"] is True and result["already_running"] is False
    assert len(calls) == 1 and "mode=direct&general_log=1" in calls[0]


def test_remote_db_log_api_params_and_clear(monkeypatch):
    monkeypatch.setenv("VULFOCUS_URL", "http://vf.example:18091")
    get_calls = []
    monkeypatch.setattr(remote_labs, "_get_json", lambda url, timeout: get_calls.append(url) or {
        "ok": True, "id": "x", "engine": "mysql", "enabled": True,
        "since": "2026-12-22T08:30:00.000000Z", "matched": 1, "returned": 1,
        "items": [{"event_time": "2026-12-22T08:30:01.000000Z", "epoch": 1.0,
                   "conn_id": 7, "command_type": "Query", "sql": "SELECT 1"}],
    })
    data = remote_labs.fetch_db_log("x", since="2026-12-22T08:30:00Z", contains="union", limit=99999)
    assert data["ok"] is True and data["items"][0]["conn_id"] == 7
    assert "id=x" in get_calls[0] and "contains=union" in get_calls[0] and "limit=5000" in get_calls[0]

    post_calls = []
    monkeypatch.setattr(remote_labs, "_post_json",
                        lambda url, payload, timeout: post_calls.append((url, payload)) or {
                            "ok": True, "since": "2026-12-22T08:31:00.000000Z"})
    cleared = remote_labs.clear_db_log("x")
    assert cleared == {"ok": True, "since": "2026-12-22T08:31:00.000000Z", "error": ""}
    assert post_calls[0][0].endswith("/api/db_log/clear")
    assert post_calls[0][1] == {"id": "x"}
    assert remote_labs.clear_db_log("all")["ok"] is False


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


def _iso_epoch(text: str) -> float:
    from datetime import datetime, timezone
    return datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(timezone.utc).timestamp()


def test_remote_sql_provider_uses_general_log_and_baseline(tmp_path):
    events = [{
        "event_time": "2026-12-24T03:00:01.000000Z", "conn_id": 1,
        "command_type": "Query", "sql": "SELECT * FROM users WHERE id=1",
    }]
    for event in events:
        event["epoch"] = _iso_epoch(event["event_time"])

    def fetch_log(*, since="", limit=500):
        return {"items": list(events)}

    provider = RemoteSqlProvider(fetch_log, baseline_path=str(tmp_path / "baselines.json"))
    key = "vulfocus:x|GET|/|id"
    baseline_sql = provider.capture_baseline(key, "r-base", timeout_s=0, observed_duration_ms=100)
    assert baseline_sql == "SELECT * FROM users WHERE id=1"
    assert provider.has_baseline(key)

    events.append({
        "event_time": "2026-12-24T03:00:02.100000Z", "conn_id": 1,
        "command_type": "Query",
        "sql": "SELECT * FROM users WHERE id=1 UNION SELECT username,password FROM users",
    })
    events[-1]["epoch"] = _iso_epoch(events[-1]["event_time"])
    provider.request_lookup = {
        "r-attack": {
            "timestamp": "2026-12-24T03:00:02.000000+00:00",
            "response": {"duration_ms": 250},
        },
    }
    truth = provider.verdict("r-attack", timeout_s=1.0, key=key, observed_duration_ms=250)
    assert truth.success is True and truth.attack_type == "sqli"
    assert "query_struct_diff" in truth.evidence
    assert truth.queries == [events[-1]["sql"]]
    assert truth.query_before == "SELECT * FROM users WHERE id=1"
    settled = provider.settle()
    assert settled["r-attack"][0].sql == events[-1]["sql"]


def test_remote_sql_provider_captures_baseline_when_request_already_lookup():
    base_event = {
        "event_time": "2026-12-24T03:00:01.000000Z", "conn_id": 1,
        "command_type": "Query", "sql": "SELECT * FROM users WHERE id=1",
        "epoch": _iso_epoch("2026-12-24T03:00:01.000000Z"),
    }
    events = [base_event]
    provider = RemoteSqlProvider(lambda *, since="", limit=500: {"items": list(events)})
    provider.request_lookup = {
        "r-base": {
            "timestamp": "2026-12-24T03:00:01.000000+00:00",
            "response": {"duration_ms": 80},
        },
    }
    key = "vulfocus:x|GET|/|id"
    baseline_sql = provider.capture_baseline(key, "r-base", timeout_s=0, observed_duration_ms=80)
    assert baseline_sql == "SELECT * FROM users WHERE id=1"
    assert provider.has_baseline(key)

    events.append({
        "event_time": "2026-12-24T03:00:03.000000Z", "conn_id": 1,
        "command_type": "Query",
        "sql": "SELECT * FROM users WHERE id=1 UNION SELECT username,password FROM users",
        "epoch": _iso_epoch("2026-12-24T03:00:03.000000Z"),
    })
    provider.request_lookup["r-attack"] = {
        "timestamp": "2026-12-24T03:00:03.000000+00:00",
        "response": {"duration_ms": 90},
    }
    truth = provider.verdict("r-attack", timeout_s=1.0, key=key, observed_duration_ms=90)
    assert truth.success is True
    assert truth.evidence == ["query_struct_diff"]
    assert truth.query_before == "SELECT * FROM users WHERE id=1"


def test_remote_sql_provider_clock_offset_and_response_fallback(monkeypatch):
    # 远程时钟比本地快 5 秒：事件时间戳 05.1 对应本地 00.1 的请求。
    provider = RemoteSqlProvider(
        lambda *, since="", limit=500: {"items": []},
        baseline_path=None, enabled=True, clock_offset_s=5.0,
    )
    provider.request_lookup = {
        "r1": {"timestamp": "2026-12-24T03:00:00.000000+00:00",
               "response": {"duration_ms": 200}},
        "r2": {"timestamp": "2026-12-24T03:00:02.000000+00:00",
               "response": {"duration_ms": 200}},
    }
    events = [
        {"event_time": "2026-12-24T03:00:05.100000Z", "conn_id": 2,
         "command_type": "Query", "sql": "SELECT 1 UNION SELECT 2",
         "epoch": _iso_epoch("2026-12-24T03:00:05.100000Z")},
        {"event_time": "2026-12-24T03:00:07.100000Z", "conn_id": 2,
         "command_type": "Query", "sql": "UPDATE users SET name='x'",
         "epoch": _iso_epoch("2026-12-24T03:00:07.100000Z")},
    ]
    grouped, _ = provider._assign_events() if provider._events else ({}, set())
    assert grouped == {}
    provider._events = {provider._event_key(ev): ev for ev in events}
    grouped, _ = provider._assign_events()
    assert grouped["r1"][0].sql == "SELECT 1 UNION SELECT 2"
    assert grouped["r2"][0].sql == "UPDATE users SET name='x'"

    # 日志关闭或没有匹配 SQL 时退化为响应报错/耗时判定。
    fallback = RemoteSqlProvider(
        lambda *, since="", limit=500: {"items": []}, enabled=False,
    )
    fallback.response_lookup = {"r3": "You have an error in your SQL syntax"}.get
    truth = fallback.verdict("r3", timeout_s=0, key="k", observed_duration_ms=50)
    assert truth.success is True and truth.evidence == ["error_based"]
    assert fallback.peek_sql("r1", timeout_s=0) == []
    assert fallback.settle() == {}


def test_request_window_prefers_forward_started_at():
    from groundtruth.collector import _request_window

    start, end = _request_window({
        "timestamp": "2026-12-24T03:00:00+00:00",
        "forward_started_at": "2026-12-24T03:00:05+00:00",
        "response": {"duration_ms": 250},
    })
    assert _iso_epoch("2026-12-24T03:00:05Z") == start
    assert _iso_epoch("2026-12-24T03:00:05.250000Z") == end


def test_remote_sql_provider_marks_overlapping_window_as_ambiguous():
    """两个请求的真实执行区间重叠时，区间内 SQL 不猜归属而标记 uncertain。"""
    event_time = "2026-12-24T03:00:05.500000Z"
    events = [{
        "event_time": event_time,
        "epoch": _iso_epoch(event_time),
        "conn_id": 1,
        "command_type": "Query",
        "sql": "SELECT * FROM users WHERE id=1 UNION SELECT username,password FROM users",
    }]
    provider = RemoteSqlProvider(lambda *, since="", limit=500: {"items": list(events)})
    provider.request_lookup = {
        "r-1": {
            "timestamp": "2026-12-24T03:00:00.000000+00:00",
            "response": {"duration_ms": 6000},
        },
        "r-2": {
            "timestamp": "2026-12-24T03:00:05.000000+00:00",
            "response": {"duration_ms": 2000},
        },
    }
    provider._fetch_events(force=True)
    grouped, assigned = provider._assign_events()
    assert grouped == {} and assigned == {}
    assert provider._ambiguous_requests == {"r-1", "r-2"}

    truth = provider.verdict("r-1", timeout_s=0.0, observed_duration_ms=200)
    assert truth.success is False
    assert truth.details["uncertain"] is True
    assert truth.details["uncertain_reason"] == "remote_attribution_ambiguous"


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
    ensure_calls = []

    def fake_ensure(item_id, timeout=1200.0, **kwargs):
        ensure_calls.append((item_id, timeout, kwargs))
        return {
            "ok": True, "running": True, "already_running": False,
            "url": "http://vf:11001/", "mode": "direct",
            "general_log": {
                "requested": True, "enabled": True, "engine": "mysql",
                "since": "2026-12-22T08:30:00.000000Z",
            },
        }

    monkeypatch.setattr(server.remote_labs, "ensure_running", fake_ensure)
    clear_calls = []
    monkeypatch.setattr(
        server.remote_labs, "clear_db_log",
        lambda item_id, timeout=10.0: clear_calls.append(item_id) or {
            "ok": True, "since": "2026-12-22T08:31:00.000000Z", "error": ""},
    )
    monkeypatch.setattr(server.remote_labs, "server_clock_offset", lambda timeout=5.0: 0.25)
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
    assert state.config["remote"]["url"] == "http://vf:11001/"
    assert state.config["remote"]["mode"] == "direct"
    assert state.config["remote"]["general_log"]["enabled"] is True
    assert state.config["remote"]["general_log"]["since"] == "2026-12-22T08:31:00.000000Z"
    assert state.config["gateway"]["dynamic_upstream"] == "http://vf:11001/"
    provider = captured["kwargs"]["provider"]
    assert isinstance(provider, RemoteSqlProvider)
    assert provider.enabled is True
    assert provider.since == "2026-12-22T08:31:00.000000Z"
    assert provider.clock_offset_s == 0.25
    assert ensure_calls == [("demo-1", 1200.0, {"attack_type": "sqli"})]
    assert clear_calls == ["demo-1"]
    assert captured["kwargs"]["gateway_url"].endswith(":8086")
    upstream_file = tmp_path / ".local" / "remote-upstream.json"
    assert read_dynamic_upstream(str(upstream_file)) == "http://vf:11001"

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


def test_start_campaign_remote_rejects_non_sqli_environment(monkeypatch):
    monkeypatch.setattr(server, "manager", SimpleNamespace(running=lambda: False))
    monkeypatch.setattr(server, "_ensure_session", lambda: None)
    monkeypatch.setattr(server.remote_labs, "snapshot", lambda: {
        "configured": True, "ok": True, "error": "",
        "items": [{
            "id": "rce-1", "category": "命令注入", "kind": "http",
            "waap_reachable": True, "runnable": False, "attack_types": [],
        }],
    })
    response = TestClient(server.app).post(
        "/api/campaigns",
        json={"lab_id": "vulfocus:rce-1", "attack_type": "sqli", "mode": "live"},
    )
    assert response.status_code == 400
    assert "该远程环境不支持攻击类型: sqli" in response.json()["detail"]


def test_start_campaign_remote_rejects_simulated(monkeypatch):
    monkeypatch.setattr(server, "manager", SimpleNamespace(running=lambda: False))
    monkeypatch.setattr(server, "_ensure_session", lambda: None)
    response = TestClient(server.app).post(
        "/api/campaigns", json={"lab_id": "vulfocus:demo-1", "mode": "simulated"}
    )
    assert response.status_code == 400
    assert "远程靶场仅支持真实攻击模式" in response.json()["detail"]
