# 测试模块：Dashboard 只读视图接口（dashboard.server / dashboard.read_views）
# 测试目标：
#   1. /api/campaigns/{cid}/trace：合并样本归档与原始请求记录，生成 trace 列表，
#      保留 payload 摘要，同时脱敏 URL query、cookie、原始响应体等敏感内容；
#   2. /api/evaluation-reports：缺少文本报告时仍返回请求报告，recall 为 None 时正确透传；
#   3. 任务概览与 token 快照：使用归档战役身份，token 使用统计需先认证并持久化快照，
#      对非本任务的原生任务应返回 409 拒绝；
#   4. sample_summary 对网关拦截/转发动作的判定；
#   5. filter_sample_rows 对 evaded/blocked/all + 搜索词等筛选与计数；
#   6. /api/artex/stats 按需附加 task_detail，详情失败时保留基础统计；
#   7. _truth_provider 按靶场解析各自 general.log，并支持 GT_LOG_PATH 环境变量覆盖。
from __future__ import annotations

import base64
import json

import httpx
from fastapi.testclient import TestClient

from artex_adapter.client import ArtexClient
from dashboard import server
from dashboard.read_views import filter_sample_rows, sample_summary


def test_trace_joins_response_and_redacts_raw_records(tmp_path, monkeypatch):
    """测试 trace 接口合并归档样本与原始请求记录，并完整脱敏敏感字段。

    构造：
      - 归档样本包含 forwarded/blocked/missing 三条记录，请求 URL 带 token=query-secret、
        headers 带 cookie=session-secret，检测命中为 private；
      - 原始请求记录中 forwarded 带私有查询/请求体/响应体，blocked 标记 blocked=True，
        missing 属于其他战役 c-other（不应出现在结果中）；
      - 通过 monkeypatch 隔离 ROOT、load_campaign 与 GATEWAY_RECORD 路径。
    预期：
      - forwarded 合并出 gateway_action=forwarded、server_status=200、route、labels 与
        payload_summary（位置含 query 与 body-json、参数 q、规则命中等）；
      - blocked 的 gateway_action=blocked、route="/"、server_status=None；
      - 归档中缺失的请求 gateway_action=unknown、route=None；
      - route 过滤返回所有路由（含 unavailable）且只包含 blocked 行；
      - 响应文本含 payload 但不含任何 secret 字样；缺失战役返回 404。
    """
    campaign = {"campaign_id": "c-test", "task_id": "task-example", "task_status": "done"}
    # 隔离根目录与战役加载，指定原始记录文件名
    monkeypatch.setattr(server, "ROOT", tmp_path)
    monkeypatch.setattr(server, "load_campaign", lambda _: campaign)
    monkeypatch.setattr(server, "GATEWAY_RECORD", "requests.jsonl")
    samples_dir = tmp_path / "dataset" / "samples"
    samples_dir.mkdir(parents=True)
    # 三个 request_id 对应不同路径，覆盖转发、拦截、归档缺失场景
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
    # payload 摘要整合了样本载荷位置与原始请求体推断出的 body-json 位置
    assert rows["forwarded"]["payload_summary"] == {
        "locations": ["query", "body-json"],
        "parameter": "q",
        "query_count": 1,
        "rule_hits": ["quote_imbalance"],
        "raw": "1' or 1=1",
        "decoded": "1' or 1=1",
    }
    # 被拦截请求只有样本信息，无服务端状态
    assert rows["blocked"]["gateway_action"] == "blocked"
    assert rows["blocked"]["request"]["route"] == "/"
    assert rows["blocked"]["server_status"] is None
    # 归档中未出现 / 不属于本战役的请求降级为 unknown
    assert rows["missing"]["gateway_action"] == "unknown"
    assert rows["missing"]["request"]["route"] is None
    # 按 route="/" 过滤：路由清单包含所有已知路由及 unavailable 占位
    root_only = TestClient(server.app).get("/api/campaigns/c-test/trace", params={"route": "/"}).json()
    assert root_only["routes"] == ["/", "/Less-1/", "unavailable"]
    assert [row["request_id"] for row in root_only["items"]] == ["blocked"]
    # payload 内容可见，但 URL token、cookie、原始体等敏感字样不得泄漏
    assert "1' or 1=1" in response.text
    assert not any(word in response.text for word in ("query-secret", "session-secret", "private"))
    assert TestClient(server.app).get("/api/campaigns/invalid/trace").status_code == 404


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
    """测试 sample_summary 根据响应状态与 gateway 字段判定网关动作。

    构造：
      - blocked：response.status=403，body 为 {"blocked":true,...}；
      - forwarded：response.status=200，gateway.blocked=False、server_status=200。
    预期：blocked 的 gateway 为 {"action": "blocked", "server_status": None}；
    forwarded 的 gateway 为 {"action": "forwarded", "server_status": 200}。
    """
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

    # 网关注入的 blocked 响应体应被识别为拦截动作
    assert sample_summary(blocked, set())["gateway"] == {"action": "blocked", "server_status": None}
    assert sample_summary(forwarded, set())["gateway"] == {"action": "forwarded", "server_status": 200}


def test_filter_sample_rows_separates_bypassed_and_blocked_requests():
    """测试 filter_sample_rows 的类别过滤、计数统计与搜索功能。

    构造：三条样本——逃逸（attack+evaded+success+forwarded，payload 含 /*!50000union*/）、
    被拦截（blocked）、正常请求（benign）。
    预期：
      - 过滤 "evaded" 只返回 r-evaded；计数 all=3、attack=2、evaded=1、blocked=1、
        forwarded=2、benign=1、success=1；
      - 过滤 "blocked" 只返回 r-blocked；
      - 搜索 "50000" 命中 r-evaded 的 payload。
    """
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
    # 关键字搜索会匹配 payload 原始内容
    searched, _ = filter_sample_rows(rows, "all", "50000")
    assert [row["request_id"] for row in searched] == ["r-evaded"]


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
