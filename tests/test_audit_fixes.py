# 回归测试：覆盖审查发现的各项修复。
# 包含：网关靶场隔离与错误信息、campaign 停止/超时/续跑、bWAPP SQLite 真值合并、
# LLM 配置测试补全、目标路由最长匹配、远程快照缓存、会话文件忽略规则。
from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import httpx
from fastapi.testclient import TestClient

from advloop import services
from dashboard import remote_labs, server
from gateway import proxy
from gateway.config import GatewayConfig
from gateway.detector import RulesDetector
from gateway.ports import COMPOSE_GATEWAYS
from gateway import multi
from groundtruth.collector import (
    CompositeLogProvider,
    GroundTruth,
    analyze,
    endpoint_key,
)
from groundtruth.mysql_log_parser import Statement
from groundtruth.query_diff import normalize_sql
from loop import automation
from loop.automation import CampaignRunner, CampaignState


class _StubProvider:
    def baseline(self, lab_id, endpoint):
        return {}

    def has_baseline(self, key):
        return True

    def peek_sql(self, request_id, **kwargs):
        return None

    def capture_baseline(self, key, request_id, **kwargs):
        return "SELECT 1"

    def verdict(self, request_id, *args, **kwargs):
        return GroundTruth(request_id=request_id, success=False)


class _FakeUpstream:
    async def request(self, method, url, headers=None, content=None):
        return httpx.Response(200, content=b"ok")


def _prepare_campaign_env(tmp_path, monkeypatch):
    monkeypatch.setattr(automation, "CAMPAIGN_DIR", str(tmp_path))
    monkeypatch.setattr(automation, "SAMPLE_DIR", str(tmp_path))
    monkeypatch.setattr(automation, "LIVE_EVAL_DIR", str(tmp_path / "live"))
    monkeypatch.setattr(automation, "ACTIVE_CAMPAIGN_FILE", tmp_path / "active-campaign.json")
    record = tmp_path / "requests.jsonl"
    record.write_text("", encoding="utf-8")
    return record


def _make_runner(record, artex, **kwargs):
    return CampaignRunner(
        artex=artex,
        provider=_StubProvider(),
        gateway_url="http://gw",
        record_path=str(record),
        lab_id="sqli-labs",
        artex_target="http://gw",
        attack_type="sqli",
        **kwargs,
    )


class _DoneArtex:
    def __init__(self, status="done", on_wait=None):
        self.status = status
        self.on_wait = on_wait
        self.goals = []

    def create_task(self, **kwargs):
        return {"id": "1", "status": "running"}

    def wait_terminal(self, task_id, *, timeout_s, interval_s, on_tick, stop_event):
        if self.on_wait:
            self.on_wait()
        return {"id": task_id, "status": self.status}

    def add_goal(self, task_id, text, vulnclass=""):
        self.goals.append((task_id, text))
        return {"id": str(len(self.goals))}

    def control(self, task_ids, action):
        return {}


def test_gateway_env_sets_lab_identity(tmp_path):
    item = services.GATEWAYS[0]
    env = services._gateway_env(tmp_path, {
        "detector": "rules", "mode": "block", "threshold": 0.5, "model_id": "",
    }, item)
    assert env["GATEWAY_LAB_ID"] == item[1]

    definition = COMPOSE_GATEWAYS[2]
    child = multi.build_child_env({}, definition)
    assert child["GATEWAY_LAB_ID"] == definition[1]


def test_proxy_ignores_active_marker_from_other_lab(monkeypatch, tmp_path):
    marker = tmp_path / "active-campaign.json"
    marker.write_text(json.dumps({"campaign_id": "c-dvna", "lab_id": "dvna"}), encoding="utf-8")
    monkeypatch.setattr(proxy, "ACTIVE_CAMPAIGN_FILE", marker)
    record_path = tmp_path / "requests.jsonl"
    monkeypatch.setattr(proxy, "state", {
        "config": GatewayConfig(
            mode="observe",
            upstreams={"sqli-labs": "http://127.0.0.1:18080"},
            default_upstream="http://127.0.0.1:18080",
            record_path=str(record_path),
            lab_id="sqli-labs",
        ),
        "detector": RulesDetector(),
        "client": _FakeUpstream(),
        "record_path": record_path,
    })
    client = TestClient(proxy.app)
    client.get("/Less-1/?id=1", headers={"host": "sqli-labs.lab.local"})
    row = json.loads(record_path.read_text(encoding="utf-8").splitlines()[0])
    assert row["campaign_id"] == ""
    assert row["lab_id"] == ""

    # 属于同一靶场的标记仍然生效
    marker.write_text(json.dumps({"campaign_id": "c-sqli", "lab_id": "sqli-labs"}), encoding="utf-8")
    client.get("/Less-1/?id=1", headers={"host": "sqli-labs.lab.local"})
    rows = [json.loads(line) for line in record_path.read_text(encoding="utf-8").splitlines()]
    assert rows[-1]["campaign_id"] == "c-sqli"
    assert rows[-1]["lab_id"] == "sqli-labs"


def test_proxy_remote_gateway_accepts_vulfocus_marker_only(monkeypatch):
    assert proxy._marker_for_gateway(
        {"campaign_id": "c-1", "lab_id": "vulfocus:demo"}, "remote"
    ) == {"campaign_id": "c-1", "lab_id": "vulfocus:demo"}
    assert proxy._marker_for_gateway(
        {"campaign_id": "c-1", "lab_id": "sqli-labs"}, "remote"
    ) == {"campaign_id": "", "lab_id": ""}
    assert proxy._marker_for_gateway(
        {"campaign_id": "c-1", "lab_id": "dvna"}, "sqli-labs"
    ) == {"campaign_id": "", "lab_id": ""}


def test_proxy_error_message_includes_exception_type(monkeypatch, tmp_path):
    class _FailingClient:
        async def request(self, method, url, headers=None, content=None):
            raise httpx.ReadTimeout("")

    record_path = tmp_path / "requests.jsonl"
    monkeypatch.setattr(proxy, "state", {
        "config": GatewayConfig(
            mode="observe",
            upstreams={"bwapp": "http://127.0.0.1:18084"},
            default_upstream="http://127.0.0.1:18084",
            record_path=str(record_path),
        ),
        "detector": RulesDetector(),
        "client": _FailingClient(),
        "record_path": record_path,
    })
    response = TestClient(proxy.app).get("/sqli_1.php", headers={"host": "bwapp.lab.local"})
    assert response.status_code == 502
    row = json.loads(record_path.read_text(encoding="utf-8").splitlines()[0])
    assert "上游请求失败" in row["error"]
    assert "ReadTimeout" in row["error"]


def test_campaign_stops_before_baseline_task_creation(tmp_path, monkeypatch):
    record = _prepare_campaign_env(tmp_path, monkeypatch)
    called = []
    monkeypatch.setattr(automation, "capture_baseline",
                        lambda *args, **kwargs: called.append(args) or {})
    stop_event = threading.Event()
    stop_event.set()

    class _Artex(_DoneArtex):
        def create_task(self, **kwargs):
            raise AssertionError("停止后不应创建 ARTEX 任务")

    state = CampaignState(campaign_id="c-stop-base", mode="live", goal="测试")
    runner = _make_runner(record, _Artex(), baseline_specs=[{"path": "/Less-1/"}])
    runner.run(state, timeout_min=10, stop_event=stop_event)
    assert state.stage == "stopped"
    assert called == []


def test_campaign_stops_during_baseline_collection(tmp_path, monkeypatch):
    record = _prepare_campaign_env(tmp_path, monkeypatch)
    stop_event = threading.Event()
    called = []

    def fake_capture(*args, **kwargs):
        called.append(args)
        stop_event.set()
        return {"baseline_sql": "SELECT 1"}

    monkeypatch.setattr(automation, "capture_baseline", fake_capture)

    class _Artex(_DoneArtex):
        def create_task(self, **kwargs):
            raise AssertionError("基线阶段停止后不应创建任务")

    state = CampaignState(campaign_id="c-stop-mid", mode="live", goal="测试")
    runner = _make_runner(record, _Artex(), baseline_specs=[{"path": "/a"}, {"path": "/b"}])
    runner.run(state, timeout_min=10, stop_event=stop_event)
    assert state.stage == "stopped"
    assert len(called) == 1


def test_campaign_stopped_by_user_still_evaluates(tmp_path, monkeypatch):
    record = _prepare_campaign_env(tmp_path, monkeypatch)
    evaluated = []
    artex = _DoneArtex(status="stopped_by_user")
    state = CampaignState(campaign_id="c-user-stop", mode="live", goal="测试")
    runner = _make_runner(record, artex)
    monkeypatch.setattr(runner, "_evaluate", lambda *args, **kwargs: evaluated.append(1))
    runner.run(state, timeout_min=10)
    assert state.stage == "stopped"
    assert state.task_status == "stopped_by_user"
    assert evaluated == [1]


def test_campaign_stopped_by_loop_marks_stopped_and_evaluates(tmp_path, monkeypatch):
    record = _prepare_campaign_env(tmp_path, monkeypatch)
    artex = _DoneArtex(status="stopped_by_loop")
    state = CampaignState(campaign_id="c-loop-stop", mode="live", goal="测试")
    runner = _make_runner(record, artex)
    evaluated = []
    original = runner._evaluate

    def spy(*args, **kwargs):
        evaluated.append(1)
        return original(*args, **kwargs)

    monkeypatch.setattr(runner, "_evaluate", spy)
    runner.run(state, timeout_min=10)
    assert state.stage == "stopped"
    assert state.task_status == "stopped_by_loop"
    assert evaluated == [1]
    assert any("超时" in line for line in state.log)
    assert (tmp_path / "c-loop-stop.jsonl").is_file()


def test_running_campaign_live_evaluates_new_records(tmp_path, monkeypatch):
    """运行中后台线程只写轻量实时汇总/判定缓存，最终结算后才写出权威样本归档。"""
    record = _prepare_campaign_env(tmp_path, monkeypatch)
    monkeypatch.setattr(automation, "LIVE_EVAL_INTERVAL_S", 0.0)
    seen_mid_run = []

    class _LiveArtex(_DoneArtex):
        def wait_terminal(self, task_id, *, timeout_s, interval_s, on_tick, stop_event):
            record.write_text(json.dumps({
                "request_id": "r-live", "campaign_id": "c-live-eval", "timestamp": "2026-12-22T00:00:00Z",
                "method": "GET", "url": "http://gw/?id=1%27%20OR%201%3D1--", "path": "/",
                "query": {"id": ["1' OR 1=1--"]}, "headers": {}, "body_b64": "",
                "detection": {"label": "sqli", "score": 1.0, "hits": ["boolean"]},
                "blocked": False, "response": {"status": 200, "duration_ms": 5.0},
            }) + "\n", encoding="utf-8")
            on_tick({"status": "running"})
            archive = tmp_path / "c-live-eval.jsonl"
            deadline = time.time() + 3.0
            summary = {}
            while time.time() < deadline:
                summary = automation.load_live_summary("c-live-eval")
                if summary.get("successful_attempts") == 1:
                    break
                time.sleep(0.02)
            seen_mid_run.append({
                "archive": archive.is_file(),
                "summary": summary,
                "verdicts": automation.load_live_verdicts("c-live-eval"),
            })
            return {"id": task_id, "status": "done"}

    class _SuccessProvider(_StubProvider):
        def verdict(self, request_id, *args, **kwargs):
            return GroundTruth(
                request_id=request_id, success=True, evidence=["query_struct_diff"],
                queries=["SELECT * FROM users WHERE id = 1' OR 1=1--"],
            )

    state = CampaignState(campaign_id="c-live-eval", mode="live", goal="测试")
    runner = CampaignRunner(
        artex=_LiveArtex(), provider=_SuccessProvider(), gateway_url="http://gw",
        record_path=str(record), lab_id="sqli-labs", artex_target="http://gw",
        attack_type="sqli", max_extensions=0,
    )
    runner.run(state, timeout_min=10)
    assert len(seen_mid_run) == 1
    assert seen_mid_run[0]["archive"] is False
    assert seen_mid_run[0]["summary"]["successful_attempts"] == 1
    assert seen_mid_run[0]["summary"]["records_pending"] == 0
    assert seen_mid_run[0]["verdicts"]["r-live"]["confirmed"] is True
    assert state.stage == "done"
    assert state.evaluation["state"] == "settled"
    assert state.evaluation["successful_attempts"] == 1
    samples = [json.loads(line) for line in (tmp_path / "c-live-eval.jsonl").read_text(encoding="utf-8").splitlines()]
    assert len(samples) == 1 and samples[0]["labels"]["success"] is True
    assert state.metrics["evasion"]["successful_attempts"] == 1
    assert state.payload_requests == 1
    # 结算完成后清理实时缓存
    assert automation.load_live_summary("c-live-eval") == {}
    assert automation.load_live_verdicts("c-live-eval") == {}


def test_live_evaluator_marks_unflushed_request_pending_then_confirms(tmp_path, monkeypatch):
    """后台实时评估把日志尚未落盘的请求记为待确认，日志出现后下一轮确认成功。"""
    record = _prepare_campaign_env(tmp_path, monkeypatch)
    record.write_text(json.dumps({
        "request_id": "r-pending", "campaign_id": "c-pending-live", "timestamp": "2026-12-22T00:00:00Z",
        "method": "GET", "url": "http://gw/?id=1%27%20OR%201%3D1--", "path": "/",
        "query": {"id": ["1' OR 1=1--"]}, "headers": {}, "body_b64": "",
        "detection": {"label": "benign", "score": 0.0, "hits": []},
        "blocked": False, "response": {"status": 200, "duration_ms": 5.0},
    }) + "\n", encoding="utf-8")

    class _LogProvider(_StubProvider):
        def __init__(self):
            self.statements = {}

        def _load(self):
            return self.statements

        def verdict(self, request_id, *args, **kwargs):
            if request_id not in self.statements:
                return GroundTruth(request_id=request_id, success=False)
            return GroundTruth(
                request_id=request_id, success=True, evidence=["query_struct_diff"],
                queries=["SELECT * FROM users WHERE id = 1' OR 1=1--"],
                query_before="SELECT * FROM users WHERE id = 1",
                query_after="SELECT * FROM users WHERE id = 1' OR 1=1--",
                confidence="high",
            )

    provider = _LogProvider()
    state = CampaignState(campaign_id="c-pending-live", mode="live", goal="测试",
                          record_offset=0, record_byte_offset=0)
    runner = CampaignRunner(
        artex=_DoneArtex(), provider=provider, gateway_url="http://gw",
        record_path=str(record), lab_id="sqli-labs", artex_target="http://gw",
        attack_type="sqli", max_extensions=0,
    )
    live = automation._LiveEvaluator(runner, state, threading.RLock(), threading.Event())
    summary = live.run_once()
    assert summary["records_pending"] == 1
    assert summary["records_confirmed"] == 0
    assert summary["successful_attempts"] == 0
    assert automation.load_live_verdicts("c-pending-live")["r-pending"]["confirmed"] is False

    provider.statements = {"r-pending": [object()]}
    summary = live.run_once()
    assert summary["records_pending"] == 0
    assert summary["records_confirmed"] == 1
    assert summary["successful_attempts"] == 1
    cached = automation.load_live_verdicts("c-pending-live")["r-pending"]
    assert cached["confirmed"] is True and cached["success"] is True
    assert cached["evidence"] == ["query_struct_diff"]
    assert cached["ground_truth"]["success"] is True
    assert cached["ground_truth"]["evidence"] == ["query_struct_diff"]
    assert cached["ground_truth"]["confidence"] == "high"
    assert cached["ground_truth"]["query_before"] == "SELECT * FROM users WHERE id = 1"
    assert cached["ground_truth"]["query_after"] == "SELECT * FROM users WHERE id = 1' OR 1=1--"
    assert cached["ground_truth"]["queries"] == ["SELECT * FROM users WHERE id = 1' OR 1=1--"]
    assert cached["confidence"] == "high"
    assert cached["payload"]["raw"] == "1' OR 1=1--"


def test_failed_campaign_still_settles_evaluation(tmp_path, monkeypatch):
    """ARTEX 任务创建失败（failed 路径）也会执行最终结算并写出空归档与 settled 状态。"""
    record = _prepare_campaign_env(tmp_path, monkeypatch)

    class _BrokenArtex(_DoneArtex):
        def create_task(self, **kwargs):
            raise RuntimeError("create failed")

    state = CampaignState(campaign_id="c-fail-eval", mode="live", goal="测试")
    runner = _make_runner(record, _BrokenArtex())
    runner.run(state, timeout_min=10)
    assert state.stage == "failed"
    assert "create failed" in state.error
    assert state.evaluation["state"] == "settled"
    assert state.evaluation["settled_at"]
    assert (tmp_path / "c-fail-eval.jsonl").is_file()


def test_premature_done_at_310_seconds_is_extended(tmp_path, monkeypatch):
    """10 分钟任务在 310 秒 done 时也应视为过早完成并追加续跑目标。"""
    record = _prepare_campaign_env(tmp_path, monkeypatch)

    class _Clock:
        def __init__(self):
            self.now = 0.0
            self.steps = [310.0, 1.0]

        def monotonic(self):
            return self.now

        def advance(self):
            self.now += self.steps.pop(0) if self.steps else 1.0

    clock = _Clock()
    monkeypatch.setattr(automation, "time", SimpleNamespace(monotonic=clock.monotonic))
    artex = _DoneArtex(on_wait=clock.advance)
    state = CampaignState(campaign_id="c-extend-310", mode="live", goal="测试")
    runner = _make_runner(record, artex, max_extensions=1, extension_attempts=5)
    runner.run(state, timeout_min=10)
    assert len(artex.goals) == 1
    assert "再获得 5 次可验证的成功注入" in artex.goals[0][1]
    assert state.stage == "done"


def test_composite_provider_merges_general_and_sqlite_jsonl(tmp_path):
    general = tmp_path / "general.log"
    general.write_text("", encoding="utf-8")
    jsonl = tmp_path / "sqlite.jsonl"
    rows = [
        {"request_id": "r-base", "sql": "SELECT * FROM movies WHERE title = 'Iron'", "timestamp": "t"},
        {"request_id": "r-atk", "sql": "SELECT * FROM movies WHERE title = 'Iron' OR 1=1", "timestamp": "t"},
        {"request_id": "r-other", "sql": "SELECT * FROM heroes WHERE id = 1", "timestamp": "t"},
    ]
    jsonl.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
    provider = CompositeLogProvider(str(general), jsonl_log_paths=[str(jsonl)])
    key = endpoint_key("bwapp", "GET", "/sqli_11.php", ["title"])
    baseline = provider.capture_baseline(key, "r-base")
    assert baseline and "movies" in baseline
    truth = provider.verdict("r-atk", key=key)
    assert truth.success
    assert "query_struct_diff" in truth.evidence


def test_time_based_requires_positive_baseline_duration():
    query = "SELECT * FROM users WHERE id = 1"
    statement = Statement(timestamp="2026-01-01T00:00:00Z", thread_id="1", command="Query", sql=query)
    no_baseline_duration = analyze(
        request_id="r-1",
        statements=[statement],
        baseline_sql=[query],
        baseline_duration_ms=0.0,
        observed_duration_ms=5000.0,
    )
    assert "time_based" not in no_baseline_duration.evidence
    with_baseline = analyze(
        request_id="r-2",
        statements=[statement],
        baseline_sql=[query],
        baseline_duration_ms=100.0,
        observed_duration_ms=5000.0,
    )
    assert "time_based" in with_baseline.evidence


def test_normalize_sql_handles_order_by_keys_and_scientific_literals():
    # ORDER BY 列名按类型/名称保留：同列（含反引号）相等，列名与数字索引不再抹平。
    assert normalize_sql("SELECT * FROM users ORDER BY id") == normalize_sql(
        "select * from users order by `ID`"
    )
    assert normalize_sql("SELECT * FROM users ORDER BY id") != normalize_sql(
        "select * from users order by 2"
    )
    assert normalize_sql("SELECT * FROM users ORDER BY 1") == normalize_sql(
        "SELECT * FROM users ORDER BY 1e0"
    )
    assert "?ord_num(" in normalize_sql("SELECT * FROM users ORDER BY 2")
    assert "?ord_col(id)" in normalize_sql("SELECT * FROM users ORDER BY id")
    assert normalize_sql("SELECT * FROM t WHERE a = 1e0") == normalize_sql(
        "SELECT * FROM t WHERE a = 1"
    )
    assert "?lit" in normalize_sql("SELECT * FROM t WHERE a = 1e0")


def test_llm_test_resolves_saved_profile_fields(monkeypatch):
    class _FakeArtex:
        connected = True

        def __init__(self):
            self.calls = []

        def list_llm_profiles(self):
            return [{
                "id": 3,
                "name": "saved",
                "format": "openai",
                "model": "saved-model",
                "base_url": "http://saved.example",
                "proxy": "http://saved-proxy:7890",
                "reasoning_effort": "high",
                "thinking_type": "enabled",
            }]

        def test_llm(self, **kwargs):
            self.calls.append(kwargs)
            return {"ok": True}

    fake = _FakeArtex()
    monkeypatch.setattr(server, "_ensure_session", lambda: None)
    monkeypatch.setattr(server, "_artex", fake)
    client = TestClient(server.app)
    response = client.post("/api/artex/llm/test", json={"profile_id": 3})
    assert response.status_code == 200
    call = fake.calls[0]
    assert call["provider"] == "openai"
    assert call["model"] == "saved-model"
    assert call["base_url"] == "http://saved.example/v1"
    assert call["proxy"] == "http://saved-proxy:7890"
    assert call["reasoning_effort"] == "high"
    assert call["thinking_type"] == "enabled"

    response = client.post("/api/artex/llm/test", json={
        "profile_id": 3, "provider": "anthropic", "model": "override-model",
        "base_url": "http://override.example/", "proxy": "http://override-proxy:1",
    })
    assert response.status_code == 200
    override = fake.calls[1]
    assert override["provider"] == "anthropic"
    assert override["model"] == "override-model"
    assert override["base_url"] == "http://override.example"
    assert override["proxy"] == "http://override-proxy:1"

    missing = client.post("/api/artex/llm/test", json={"profile_id": 99})
    assert missing.status_code == 404


def test_goal_path_prefers_longest_route():
    assert server._goal_path("对 /rest/user/login 进行测试") == "/rest/user/login"
    assert server._goal_path("目标 /vulnerabilities/sqli_blind/ 页面") == "/vulnerabilities/sqli_blind/"


def test_remote_snapshot_caches_and_falls_back_to_stale(monkeypatch):
    monkeypatch.setattr(remote_labs, "_snapshot_cache", {})
    monkeypatch.setenv("VULFOCUS_URL", "http://vf.cache:18091")
    state = {"fail": False, "catalog": 0, "status": 0}

    def catalog(timeout=8.0):
        if state["fail"]:
            raise remote_labs.RemoteLabError("remote down")
        state["catalog"] += 1
        return [{"id": "a", "kind": "http", "waap_reachable": True}]

    def status(timeout=5.0):
        if state["fail"]:
            raise remote_labs.RemoteLabError("remote down")
        state["status"] += 1
        return {"updated_at": "2026-01-01T00:00:00Z", "max_running": 1, "instances": {}}

    monkeypatch.setattr(remote_labs, "fetch_catalog", catalog)
    monkeypatch.setattr(remote_labs, "fetch_status", status)
    first = remote_labs.snapshot()
    second = remote_labs.snapshot()
    assert first["ok"] and second["ok"]
    assert state == {"fail": False, "catalog": 1, "status": 1}

    state["fail"] = True
    stale = remote_labs.snapshot(force=True)
    assert stale.get("stale") is True
    assert stale["ok"] is True
    assert stale["items"][0]["id"] == "a"


def test_runtime_session_files_are_ignored():
    ignore = Path(".gitignore").read_text(encoding="utf-8")
    assert "labs/dvna/session*.json" in ignore
    assert "labs/dvwa/session-*.json" in ignore
    assert "labs/bwapp/session.json" in ignore


def test_canonical_result_marks_timed_out_success_as_forwarded():
    """上游读超时但数据库真值确认注入成功时，网关动作仍应为 forwarded。

    否则评审投影会因动作 unknown 隐藏服务端成功结果，导致历史实验的成功
    计数与评审页“成功注入”分类不一致。
    """
    from loop.orchestrator import canonical_result

    truth = GroundTruth(request_id="r-timeout", success=True, evidence=["query_struct_diff"])
    result = canonical_result(False, None, truth, "r-timeout")
    assert result["gateway_action"] == "forwarded"
    assert result["server_status"] is None
    assert result["server_outcome"] == "success"
    assert result["evidence_ref"] == "groundtruth:r-timeout"
