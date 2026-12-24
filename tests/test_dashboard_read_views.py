# 测试模块：Dashboard 只读视图接口（dashboard.server / dashboard.read_views）
# 测试目标：
#   1. /api/evaluation-reports：缺少文本报告时仍返回请求报告，recall 为 None 时正确透传；
#   2. 任务概览与 token 快照：使用归档战役身份，token 使用统计需先认证并持久化快照，
#      对非本任务的原生任务应返回 409 拒绝；
#   3. sample_summary 对网关拦截/转发动作的判定；
#   4. /api/artex/stats 按需附加 task_detail，详情失败时保留基础统计；
#   5. _truth_provider 按靶场解析各自 general.log，并支持 GT_LOG_PATH 环境变量覆盖。
from __future__ import annotations

import base64
import json
import threading
import time
from types import SimpleNamespace

import httpx
from fastapi.testclient import TestClient

from artex_adapter.client import ArtexClient
from dashboard import server
from dashboard.read_views import sample_summary


def test_evaluation_report_handles_missing_archive_and_undefined_recall(tmp_path, monkeypatch):
    """测试评估报告接口在缺少文本报告、recall 未定义时的降级处理。

    构造：仅写入 http-baseline-rules-v0/report.json（含检测指标，其中 body-json
    的 recall 为 None），不存在文本报告文件。
    预期：接口返回 [请求报告, 文本报告] 两元素；请求报告 samples=10、
    body-json.recall 为 None；文本报告 status 为 "missing"。
    """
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
    """测试任务概览与 token 快照基于归档战役身份获取数据，并保护敏感信息。

    构造：归档战役 c-metered 关联 task_id=42，target 含凭据（user:private-secret）
    与私有 query；log 中也含 private-secret。Mock ARTEX 服务返回任务详情与 token 统计
    （worker 名含 private-secret）。
    预期：
      - 未设置 token 时 overview.token_usage 为 None，POST /token-usage 返回 401，
        且不会向 ARTEX 发起任何请求；
      - 设置 token 后 POST 成功，返回归一化后的 usage（cache_write_tokens 缺失为 None），
        概览复用该 usage，且响应中不出现 private-secret；
      - 仅发起 2 次请求（任务详情 + token 统计），并非每次读取都访问远端；
      - usage 持久化到 reports/token-usage/c-metered.json。
    """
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
        # 记录所有发出的请求 URL，用于断言请求次数与参数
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
    # 用 MockTransport 注入假的 ARTEX 客户端到 server._artex
    with ArtexClient("http://artex.test", transport=httpx.MockTransport(respond)) as artex:
        monkeypatch.setattr(server, "_artex", artex)
        with TestClient(server.app) as client:
            url = "/api/campaigns/c-metered"
            before = client.get(url + "/overview").json()
            assert before["lab"] == "dvwa"
            # target 只暴露 origin，去除凭据、路径与查询串
            assert before["target_origin"] == "http://lab.invalid:8080"
            assert {item["state"] for item in before["phases"]} == {"observed"}
            assert before["token_usage"] is None
            # 未登录时刷新 token 快照被拒绝（401），且不触达远端
            assert client.post(url + "/token-usage").status_code == 401
            assert not requests

            artex._token = "test-auth"
            response = client.post(url + "/token-usage")
            assert response.status_code == 200
            usage = response.json()
            assert usage["input_tokens"] == 120
            assert usage["cache_read_tokens"] == 0
            # 上游未返回 cache_write_tokens，归一化为 None
            assert usage["cache_write_tokens"] is None
            overview = client.get(url + "/overview")
            assert overview.json()["token_usage"] == usage
            assert "private-secret" not in overview.text
            # 恰好两次远端调用：任务详情校验 + token 统计
            assert len(requests) == 2

    # 快照已落盘到 reports/token-usage/<campaign>.json
    assert json.loads((tmp_path / "reports/token-usage/c-metered.json").read_text(encoding="utf-8")) == usage


def test_token_snapshot_refuses_unrelated_native_task(tmp_path, monkeypatch):
    """测试 token 快照拒绝战役 task_id 指向非本系统创建的原生任务。

    构造：战役 task_id=42，但 ARTEX 返回任务名为 other-task（不是 advloop-<id>）。
    预期：POST /token-usage 返回 409，且不创建 reports/token-usage 目录/文件。
    """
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
    """测试 sample_summary 根据规范字段判定网关动作与预测结果。

    构造：
      - blocked：gateway_action=blocked（无服务端状态）；
      - forwarded：gateway_action=forwarded、server_status=200。
    预期：blocked 的 gateway_action 为 blocked、server_status 为 None；
    forwarded 的 gateway_action 为 forwarded、server_status 为 200。
    """
    base = {
        "request": {"method": "GET", "url": "http://lab/Less-1/?id=1"},
        "attack_type": "sqli",
        "prediction": {"label": "sqli", "score": 1.0, "hits": ["tautology"]},
        "payload": {
            "raw": "1' OR 1=1", "decoded": "1' OR 1=1",
            "location": "query", "param": "id", "family": "boolean",
        },
        "ground_truth": {"success": False},
        "labels": {"is_attack": True, "evaded": False},
    }
    blocked = {**base, "gateway_action": "blocked"}
    forwarded = {**base, "gateway_action": "forwarded", "server_status": 200}

    blocked_summary = sample_summary(blocked, set())
    forwarded_summary = sample_summary(forwarded, set())
    assert blocked_summary["gateway_action"] == "blocked"
    assert blocked_summary["server_status"] is None
    assert forwarded_summary["gateway_action"] == "forwarded"
    assert forwarded_summary["server_status"] == 200
    assert forwarded_summary["prediction"]["label"] == "sqli"


class _FakeDetailArtex:
    """ARTEX 客户端替身：stats 与 task_detail 返回固定任务 42 的数据，可注入错误。"""
    connected = True

    def __init__(self, detail_error=None):
        self.detail_error = detail_error

    def stats(self, task=""):
        assert task == "42"
        return {"engine_mode": "paused", "active_task": {"id": "42"}}

    def task_detail(self, task_id):
        assert task_id == "42"
        if self.detail_error is not None:
            # 模拟获取详情失败（如远端 500）
            raise self.detail_error
        return {
            "task_id": "42",
            "task": {"id": "42", "status": "timeout", "run_seconds": 961},
            "goals": [{"id": "1", "state": "open", "text": "goal"}],
            "activity": [{"seq": "1", "kind": "result", "summary": "timeout", "is_error": True}],
        }


def test_artex_stats_attaches_task_detail_only_when_requested(monkeypatch):
    """测试 /api/artex/stats 仅在 detail=1 时附加 task_detail 字段。

    构造：注入 _FakeDetailArtex，分别以 task=42 与 task=42&detail=1 请求。
    预期：不带 detail 时响应无 task_detail 键；带 detail=1 时返回 task_detail，
    task.status 为 timeout，task_detail_error 为空字符串。
    """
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
    """测试任务详情获取失败时，/api/artex/stats 仍返回基础统计并报告错误信息。

    构造：_FakeDetailArtex(detail_error=ArtexError("boom", status=500))。
    预期：HTTP 状态仍为 200，active_task.id 保留 "42"，task_detail 为 None，
    task_detail_error 为 "boom"。
    """
    from artex_adapter.client import ArtexError

    monkeypatch.setattr(server, "_artex", _FakeDetailArtex(detail_error=ArtexError("boom", status=500)))
    with TestClient(server.app) as client:
        response = client.get("/api/artex/stats", params={"task": "42", "detail": "1"})
    assert response.status_code == 200
    body = response.json()
    assert body["active_task"]["id"] == "42"
    # 详情失败被降级为字段，不影响整体响应
    assert body["task_detail"] is None
    assert body["task_detail_error"] == "boom"


def test_truth_provider_reads_each_labs_own_general_log(tmp_path, monkeypatch):
    """测试 _truth_provider 为每个靶场解析其独立的 general.log，并支持环境变量覆盖。

    构造：ROOT 指向 tmp_path，清空 GT_LOG_PATH；对 sqli-labs、dvna、bwapp
    以及带 profile "medium" 的 dvwa 调用 _truth_provider。
    预期：均返回 GeneralLogProvider，日志路径为 labs/<lab_id>/gt/general.log
    （dvwa 无论 profile 均使用同一路径）；设置 GT_LOG_PATH=custom/general.log 后
    路径随之变为 tmp_path/custom/general.log。
    """
    from groundtruth.collector import GeneralLogProvider

    monkeypatch.setattr(server, "ROOT", tmp_path)
    # 清空环境变量，测试默认按靶场解析日志路径
    monkeypatch.delenv("GT_LOG_PATH", raising=False)
    for lab_id in ("sqli-labs", "dvna", "bwapp"):
        provider = server._truth_provider(lab_id, server._profile(lab_id), "baselines.json")
        assert isinstance(provider, GeneralLogProvider)
        assert provider.log_path == str(tmp_path / "labs" / lab_id / "gt" / "general.log")
    medium = server._truth_provider("dvwa", server._profile("dvwa", "medium"), "baselines.json")
    assert medium.log_path == str(tmp_path / "labs/dvwa/gt/general.log")
    # 环境变量存在时覆盖默认日志路径
    monkeypatch.setenv("GT_LOG_PATH", "custom/general.log")
    overridden = server._truth_provider("bwapp", server._profile("bwapp"), "baselines.json")
    assert overridden.log_path == str(tmp_path / "custom/general.log")


def test_state_returns_stale_gateway_health_while_refreshing(monkeypatch):
    """测试 /api/state 在网关健康缓存过期时立即返回旧值并后台刷新。"""
    server._clear_gateway_state_cache()
    entered = threading.Event()
    release = threading.Event()
    calls = []

    def fake_gateway(url=server.GATEWAY_URL):
        calls.append(url)
        if len(calls) == 1:
            return {"ok": True, "mode": "rules", "detector": "rules", "threshold": 0.5, "upstreams": {}}
        entered.set()
        release.wait(2.0)
        return {"ok": False, "mode": "rules", "detector": "rules", "threshold": 0.5, "upstreams": {}}

    monkeypatch.setattr(server, "_gateway_state", fake_gateway)
    monkeypatch.setattr(server, "_ensure_session", lambda: None)
    monkeypatch.setattr(server, "_artex", SimpleNamespace(connected=False, auth_status=lambda: {"initialized": True}))
    monkeypatch.setattr(server, "_campaign_index", lambda: ({}, []))
    monkeypatch.setattr(server.lab_registry, "list_catalog", lambda **_: [{"lab_id": "alpha"}])
    monkeypatch.setattr(server.manager, "running", lambda: False)
    monkeypatch.setattr(server, "ARTEX_TARGET", "127.0.0.1")
    try:
        first = server.state(include_samples=False)
        second = server.state(include_samples=False)
        assert first["gateway"]["ok"] is True and second["gateway"]["ok"] is True
        assert calls == [server.GATEWAY_URL]
        monkeypatch.setattr(server, "_GATEWAY_HEALTH_TTL", 0.0)
        started = time.perf_counter()
        stale = server.state(include_samples=False)
        assert time.perf_counter() - started < 0.5
        assert stale["gateway"]["ok"] is True
        assert entered.wait(1.0)
        assert len(calls) == 2
        release.set()
        monkeypatch.setattr(server, "_GATEWAY_HEALTH_TTL", 60.0)
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            if server.state(include_samples=False)["gateway"]["ok"] is False:
                break
            time.sleep(0.01)
        assert server.state(include_samples=False)["gateway"]["ok"] is False
        assert len(calls) == 2
    finally:
        server._clear_gateway_state_cache()


def test_cached_gateway_state_force_bypasses_cache(monkeypatch):
    """测试强制刷新会同步探测并更新缓存。"""
    server._clear_gateway_state_cache()
    values = iter([{"ok": True}, {"ok": False}])
    calls = []

    def fake_gateway(url=server.GATEWAY_URL):
        calls.append(url)
        return next(values)

    monkeypatch.setattr(server, "_gateway_state", fake_gateway)
    monkeypatch.setattr(server, "_GATEWAY_HEALTH_TTL", 60.0)
    try:
        assert server._cached_gateway_state() == {"ok": True}
        assert server._cached_gateway_state() == {"ok": True}
        assert calls == [server.GATEWAY_URL]
        assert server._cached_gateway_state(force=True) == {"ok": False}
        assert server._cached_gateway_state() == {"ok": False}
        assert calls == [server.GATEWAY_URL, server.GATEWAY_URL]
    finally:
        server._clear_gateway_state_cache()


def test_state_health_probes_catalog_and_gateway_concurrently(monkeypatch):
    """测试 _state_health 并行探测靶场目录与网关，而非串行等待。"""
    barrier = threading.Barrier(2)
    server._clear_gateway_state_cache()

    def fake_catalog(force=False):
        barrier.wait(timeout=2.0)
        return [{"lab_id": "alpha"}]

    def fake_gateway(url=server.GATEWAY_URL):
        barrier.wait(timeout=2.0)
        return {"ok": True}

    monkeypatch.setattr(server.lab_registry, "list_catalog", fake_catalog)
    monkeypatch.setattr(server, "_gateway_state", fake_gateway)
    try:
        catalog, gateway = server._state_health()
    finally:
        server._clear_gateway_state_cache()
    assert catalog == [{"lab_id": "alpha"}]
    assert gateway == {"ok": True}
