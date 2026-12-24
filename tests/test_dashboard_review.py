# 测试模块：Dashboard 复核接口（/api/campaigns/{cid}/review、live-review、review-index）
# 测试目标：
#   1. review-index 仅使用本地元数据，不访问远端服务，不泄漏归档的敏感字段；
#   2. live-review 在样本归档尚未生成（任务运行中）时回退到原始请求记录并按类别计数；
#      归档完成后改用归档数据；
#   3. 复核结果暴露服务端结果、证据引用、payload 摘要等字段；
#   4. 样本可通过归档与 request_id 精确定位，支持分页、搜索、路由与类别过滤；
#   5. 独立标签（request_label/label_source/label_version）的校验与指标计算，
#      被拦截请求的服务端结果记为 not_observed；
#   6. 重复/空 request_id 等歧义样本被视为歧义并排除出指标；
#   7. 样本文件变化时 revision 更新，半截文件（JSON 损坏）返回 503；
#   8. evaluation_reports 使用已标注分母并保留未知值；
#   9. payload 作用域与 bypass 类别的计数逻辑。
from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from dashboard import server
from dashboard.read_views import evaluation_reports


@pytest.fixture
def archive(tmp_path, monkeypatch):
    """准备隔离的归档环境：重定向 ROOT 与 load_campaign，并提供写入样本行的函数。"""
    monkeypatch.setattr(server, "ROOT", tmp_path)
    # 用固定返回的 load_campaign 替换真实读取，避免依赖真实归档文件
    monkeypatch.setattr(server, "load_campaign", lambda cid: {"campaign_id": cid, "stage": "done", "samples": 1})
    path = tmp_path / "dataset/samples/c-a.jsonl"
    path.parent.mkdir(parents=True)

    def write(rows):
        # 补全当前战役 ID 后以 JSONL 形式写入 c-a.jsonl，并返回文件路径
        normalized = [{"campaign_id": "c-a", "attack_type": "sqli", **row} for row in rows]
        path.write_text("".join(json.dumps(row) + "\n" for row in normalized), encoding="utf-8")
        return path

    with TestClient(server.app) as client:
        yield client, write


URL = "/api/campaigns/c-a/review"


def test_review_index_uses_only_local_metadata(archive, monkeypatch):
    """测试复核索引接口只读取本地元数据，不联系远端且不泄漏机密字段。

    构造：campaign 含 log/config/metrics 等私有字段；_ensure_session 被替换为
    一旦调用就失败的函数，确保不访问远端。
    预期：返回 200；响应文本不含 "private" 与 "metrics"；
    campaign.task_id 保留供控制台图谱使用；review_revision 与 review 接口的 revision 一致。
    """
    client, write = archive
    write([{"request_id": "r-1"}])
    campaign = {"campaign_id": "c-a", "stage": "done", "records_captured": 1,
                "task_id": "7", "log": ["private"], "config": {"key": "private"}, "metrics": {"recall": 1},
                "evaluation": {"state": "settled", "successful_attempts": 1}}
    monkeypatch.setattr(server, "list_campaigns", lambda _: [campaign])
    # 任何远端会话建立都视为违规，直接让测试失败
    monkeypatch.setattr(server, "_ensure_session", lambda: pytest.fail("must not contact remote services"))
    response = client.get("/api/review-index")
    assert response.status_code == 200
    assert "private" not in response.text and "metrics" not in response.text
    # 控制台图谱需要 task_id，但无关的归档字段不会暴露
    assert response.json()["campaign"]["task_id"] == "7"
    assert response.json()["campaign"]["evaluation"]["state"] == "settled"
    assert response.json()["campaign"]["review_revision"] == client.get(URL).json()["revision"]


def test_campaign_live_includes_evaluation(archive, monkeypatch):
    """实时轮询接口返回评估状态，供历史列表/总览显示实时成功注入与待确认数。"""
    client, _write = archive
    monkeypatch.setattr(server.manager, "current_id", lambda: "c-a")
    monkeypatch.setattr(server, "load_campaign", lambda cid: {
        "campaign_id": cid, "stage": "running",
        "evaluation": {"state": "live", "successful_attempts": 2, "records_pending": 1},
    })
    data = client.get("/api/campaign-live").json()
    assert data["campaign"]["evaluation"]["state"] == "live"
    assert data["campaign"]["evaluation"]["successful_attempts"] == 2


def test_live_review_falls_back_to_raw_records_with_categories(archive, monkeypatch, tmp_path):
    """测试归档样本尚未生成（任务运行中）时，live-review 回退到原始请求记录并按类别统计。

    构造：3 条 sqli POST（交替 blocked）加 1 条 benign 页面；load_campaign 返回
    stage=running、samples=0。
    预期：source=live；默认范围包含所有请求（含 benign），scope_total=4、counts.all=4、
    detected=3、undetected=1、success=0、matched=4；limit=2 分页返回 2 条，
    offset=2 再返回 2 条；category=undetected 只命中 r-page；success 为 0；
    blocked 分类匹配 4 条（注意该类别在没有归档阶段时的语义）。
    """
    client, _write = archive
    # 尚无样本归档：轮次仍在进行中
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
    # 默认范围包含所有请求，benign 也不例外
    assert data["scope_total"] == 4
    assert data["counts"]["all"] == 4
    assert data["counts"]["detected"] == 3
    assert data["counts"]["undetected"] == 1
    assert data["counts"]["success"] == 0
    assert data["matched"] == 4 and len(data["items"]) == 2
    # 第二页
    second = client.get("/api/campaigns/c-a/live-review", params={"limit": 2, "offset": 2}).json()
    assert len(second["items"]) == 2
    # 按类别过滤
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
    """测试任务完成（已有样本归档）时，live-review 改用归档数据并支持 payload_only 过滤。

    构造：写入 3 条归档样本——detected 且成功的 r-hit、漏检但真值成功的 r-miss、
    无 payload 的普通页面 r-page。
    预期：source=archive；scope_total=3；detected=1、undetected=2、success=2；
    category=success 命中 r-hit/r-miss；payload_only=1 时范围缩小到 2 条（不含 r-page）。
    """
    client, write = archive
    rows = [
        {"request_id": "r-hit", "request": {"method": "GET", "url": "http://example.test/?id=1"},
         "payload": {"raw": "1' OR 1=1--", "decoded": "1' OR 1=1--"}, "labels": {"is_attack": True},
         "prediction": {"label": "sqli"}, "ground_truth": {"success": True},
         "gateway_action": "forwarded", "server_status": 200, "server_outcome": "success",
         "evidence_ref": "e-hit"},
        {"request_id": "r-miss", "request": {"method": "GET", "url": "http://example.test/?id=2"},
         "payload": {"raw": "1' OR 2=2--", "decoded": "1' OR 2=2--"}, "labels": {"is_attack": True},
         "prediction": {"label": "benign"}, "ground_truth": {"success": True},
         "gateway_action": "forwarded", "server_status": 200, "server_outcome": "success",
         "evidence_ref": "e-miss"},
        {"request_id": "r-page", "request": {"method": "GET", "url": "http://example.test/"},
         "payload": {"raw": ""}, "prediction": {"label": "benign"},
         "ground_truth": {"success": False},
         "gateway_action": "forwarded", "server_status": 200, "server_outcome": "failure",
         "evidence_ref": "e-page"},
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
    # 普通页面访问没有 payload；只有显式限制为“带 payload 请求”时才隐藏它。
    payload_only = client.get("/api/campaigns/c-a/live-review",
                              params={"limit": 10, "payload_only": 1}).json()
    assert payload_only["scope_total"] == 2
    assert {row["request_id"] for row in payload_only["items"]} == {"r-hit", "r-miss"}


def test_live_review_marks_active_archive_as_live(archive, monkeypatch):
    """运行中已写出周期评估归档时，数据取自归档但 source 仍为 live，保留实时轮询与操作限制。"""
    client, write = archive
    write([{
        "request_id": "r-live-hit", "request": {"method": "GET", "url": "http://example.test/?id=1"},
        "payload": {"raw": "1' OR 1=1--", "decoded": "1' OR 1=1--"},
        "prediction": {"label": "sqli"}, "ground_truth": {"success": True},
        "gateway_action": "forwarded", "server_status": 200, "server_outcome": "success",
        "evidence_ref": "e-live",
    }])
    monkeypatch.setattr(server, "load_campaign",
                        lambda cid: {"campaign_id": cid, "stage": "running", "samples": 1})
    monkeypatch.setattr(server, "_reconcile_stale_campaign", lambda record: record)
    data = client.get("/api/campaigns/c-a/live-review", params={"limit": 10}).json()
    assert data["source"] == "live"
    assert data["counts"]["success"] == 1
    assert data["items"][0]["server_outcome"] == "success"


def test_live_review_integrates_live_verdict_cache(archive, monkeypatch, tmp_path):
    """无归档时 live-review 合并 reports/live/<id>/verdicts.jsonl，展示成功/未成功/待确认。"""
    client, _write = archive
    record_path = tmp_path / "dataset/raw/requests.jsonl"
    record_path.parent.mkdir(parents=True)
    records = [
        {"request_id": "r-hit", "campaign_id": "c-a", "timestamp": "2026-12-14T07:37:52+00:00",
         "method": "GET", "url": "http://gw/?id=1", "path": "/", "query": {"id": ["1' OR 1=1--"]},
         "headers": {}, "detection": {"label": "benign", "score": 0.0},
         "blocked": False, "response": {"status": 200}},
        {"request_id": "r-page", "campaign_id": "c-a", "timestamp": "2026-12-14T07:37:53+00:00",
         "method": "GET", "url": "http://gw/", "path": "/", "query": {},
         "headers": {}, "detection": {"label": "benign", "score": 0.0},
         "blocked": False, "response": {"status": 200}},
        {"request_id": "r-blocked", "campaign_id": "c-a", "timestamp": "2026-12-14T07:37:54+00:00",
         "method": "GET", "url": "http://gw/?id=2", "path": "/", "query": {"id": ["2' OR 1=1--"]},
         "headers": {}, "detection": {"label": "sqli", "score": 1.0,
                                      "evidence": {"id": {"location": "query"}}},
         "blocked": True},
    ]
    record_path.write_text("".join(json.dumps(row) + "\n" for row in records), encoding="utf-8")
    verdicts_path = tmp_path / "reports/live/c-a/verdicts.jsonl"
    verdicts_path.parent.mkdir(parents=True)
    verdicts_path.write_text("".join(json.dumps(row) + "\n" for row in [
        {"request_id": "r-hit", "confirmed": True, "success": True,
         "evidence": ["query_struct_diff"], "blocked": False,
         "payload": {"raw": "1' OR 1=1--", "decoded": "1' OR 1=1--",
                     "location": "query", "param": "id", "family": "boolean"}},
        {"request_id": "r-page", "confirmed": False, "success": False,
         "evidence": [], "blocked": False},
        {"request_id": "r-blocked", "confirmed": True, "success": False,
         "evidence": [], "blocked": True,
         "payload": {"raw": "", "decoded": "", "location": "", "param": "", "family": ""}},
    ]), encoding="utf-8")
    campaign = {"campaign_id": "c-a", "stage": "running", "record_byte_offset": 0,
                "evaluation": {"state": "live", "records_pending": 1, "successful_attempts": 1}}
    monkeypatch.setattr(server, "load_campaign", lambda cid: dict(campaign, campaign_id=cid))
    monkeypatch.setattr(server, "_reconcile_stale_campaign", lambda record: record)
    data = client.get("/api/campaigns/c-a/live-review", params={"limit": 10}).json()
    assert data["source"] == "live"
    assert data["evaluation"]["state"] == "live"
    assert data["counts"]["success"] == 1
    by_id = {row["request_id"]: row for row in data["items"]}
    assert by_id["r-hit"]["server_outcome"] == "success"
    assert by_id["r-hit"]["gateway_action"] == "forwarded"
    assert by_id["r-hit"]["evidence"] == ["query_struct_diff"]
    assert by_id["r-hit"]["has_evidence"] is True
    assert by_id["r-hit"]["verdict_confirmed"] is True
    assert by_id["r-hit"]["payload"]["raw"] == "1' OR 1=1--"
    assert by_id["r-hit"]["payload"]["parameter"] == "id"
    assert by_id["r-hit"]["payload_present"] is True
    assert by_id["r-page"]["server_outcome"] == "unknown"
    assert by_id["r-page"]["verdict_confirmed"] is False
    assert by_id["r-blocked"]["server_outcome"] == "not_observed"
    assert by_id["r-blocked"]["verdict_confirmed"] is True
    assert by_id["r-blocked"]["payload"]["raw"] == "2' OR 1=1--"
    assert by_id["r-blocked"]["payload_present"] is True
    payload_only = client.get("/api/campaigns/c-a/live-review",
                              params={"limit": 10, "payload_only": 1}).json()
    assert [row["request_id"] for row in payload_only["items"]] == ["r-hit", "r-blocked"]


def test_live_review_hides_benign_header_candidates_but_keeps_positive_headers(archive, monkeypatch, tmp_path):
    """header 是否展示由 header 值本身决定，而不是检测器标签。"""
    client, _write = archive
    record_path = tmp_path / "dataset/raw/requests.jsonl"
    record_path.parent.mkdir(parents=True)
    records = [
        {"request_id": "r-curl", "campaign_id": "c-a", "timestamp": "2026-12-23T07:37:52+00:00",
         "method": "GET", "url": "http://gw/", "path": "/", "query": {},
         "headers": {"user-agent": "curl/7.88.1"},
         "detection": {"label": "benign", "attack_type": "sqli", "score": 0.2508,
                       "detector_name": "model", "detector_version": "sqli-ml-v1",
                       "evidence": {"sqli_ml": {"name": "user-agent", "location": "header"}}},
         "response": {"status": 302}, "blocked": False},
        # 模型误报为攻击，但 User-Agent 仍只是普通 curl，不应展示为 payload。
        {"request_id": "r-fp-curl", "campaign_id": "c-a", "timestamp": "2026-12-23T07:37:53+00:00",
         "method": "GET", "url": "http://gw/", "path": "/", "query": {},
         "headers": {"user-agent": "curl/7.88.1"},
         "detection": {"label": "sqli", "attack_type": "sqli", "score": 0.91,
                       "detector_name": "model", "detector_version": "sqli-ml-v1",
                       "evidence": {"sqli_ml": {"name": "user-agent", "location": "header"}}},
         "response": {"status": 302}, "blocked": False},
        # 检测判 benign，但 User-Agent 本身含 SQLi 载荷，仍应展示以暴露漏报。
        {"request_id": "r-header-hit", "campaign_id": "c-a", "timestamp": "2026-12-23T07:37:54+00:00",
         "method": "GET", "url": "http://gw/", "path": "/", "query": {},
         "headers": {"user-agent": "1' OR 1=1--"},
         "detection": {"label": "benign", "attack_type": "sqli", "score": 0.2,
                       "detector_name": "model", "detector_version": "sqli-ml-v1",
                       "evidence": {"sqli_ml": {"name": "user-agent", "location": "header"}}},
         "response": {"status": 200}, "blocked": False},
    ]
    record_path.write_text("".join(json.dumps(row) + "\n" for row in records), encoding="utf-8")
    monkeypatch.setattr(server, "load_campaign",
                        lambda cid: {"campaign_id": cid, "stage": "running", "samples": 0,
                                     "record_byte_offset": 0})
    monkeypatch.setattr(server, "_reconcile_stale_campaign", lambda record: record)

    data = client.get("/api/campaigns/c-a/live-review", params={"limit": 10}).json()
    by_id = {row["request_id"]: row for row in data["items"]}
    assert by_id["r-curl"]["payload"]["raw"] == ""
    assert by_id["r-curl"]["payload_present"] is False
    assert by_id["r-fp-curl"]["payload"]["raw"] == ""
    assert by_id["r-fp-curl"]["payload_present"] is False
    assert by_id["r-header-hit"]["payload"]["raw"] == "1' OR 1=1--"
    assert by_id["r-header-hit"]["payload"]["location"] == "header"
    payload_only = client.get("/api/campaigns/c-a/live-review",
                              params={"limit": 10, "payload_only": 1}).json()
    assert [row["request_id"] for row in payload_only["items"]] == ["r-header-hit"]


def test_live_review_summary_and_detail_include_truth_evidence(archive, monkeypatch, tmp_path):
    """实时评审汇总统计证据数，样本详情合并 verdicts.jsonl 中的真值与前后 SQL。"""
    client, _write = archive
    record_path = tmp_path / "dataset/raw/requests.jsonl"
    record_path.parent.mkdir(parents=True)
    records = [
        {"request_id": "r-hit", "campaign_id": "c-a", "timestamp": "2026-12-23T07:37:52+00:00",
         "method": "GET", "url": "http://gw/?id=1%27+OR+1%3D1--", "path": "/",
         "query": {"id": ["1' OR 1=1--"]}, "headers": {"user-agent": "curl/7.88.1"},
         "detection": {"label": "benign", "score": 0.1},
         "response": {"status": 200}, "blocked": False},
        {"request_id": "r-old", "campaign_id": "c-a", "timestamp": "2026-12-23T07:37:53+00:00",
         "method": "GET", "url": "http://gw/?id=2", "path": "/",
         "query": {"id": ["2' OR 1=1--"]}, "headers": {},
         "detection": {"label": "sqli", "score": 0.9},
         "response": {"status": 200}, "blocked": False},
    ]
    record_path.write_text("".join(json.dumps(row) + "\n" for row in records), encoding="utf-8")
    verdicts_path = tmp_path / "reports/live/c-a/verdicts.jsonl"
    verdicts_path.parent.mkdir(parents=True)
    truth = {
        "request_id": "r-hit", "success": True, "evidence": ["query_struct_diff"],
        "confidence": "high", "queries": ["SELECT * FROM users WHERE id = 1' OR 1=1--"],
        "query_before": "SELECT * FROM users WHERE id = 1",
        "query_after": "SELECT * FROM users WHERE id = 1' OR 1=1--",
        "attack_type": "sqli", "details": {},
    }
    verdicts_path.write_text("".join(json.dumps(row) + "\n" for row in [
        {"request_id": "r-hit", "confirmed": True, "success": True, "blocked": False,
         "evidence": ["query_struct_diff"], "confidence": "high", "ground_truth": truth,
         "attack_type": "sqli"},
        {"request_id": "r-old", "confirmed": True, "success": True, "blocked": False,
         "evidence": ["query_struct_diff"]},
    ]), encoding="utf-8")
    monkeypatch.setattr(server, "load_campaign",
                        lambda cid: {"campaign_id": cid, "stage": "running", "samples": 0,
                                     "record_byte_offset": 0})
    monkeypatch.setattr(server, "_reconcile_stale_campaign", lambda record: record)

    review = client.get("/api/campaigns/c-a/live-review", params={"limit": 10}).json()
    assert review["summary"]["evidence"] == 2
    assert review["summary"]["attack_type"] == "sqli"
    assert review["summary"]["detection"]["total"] == 0

    hit = client.get("/api/campaigns/c-a/samples/r-hit").json()
    assert hit["request_id"] == "r-hit"
    assert hit["attack_success"] is True
    assert hit["success_evidence"] == ["query_struct_diff"]
    assert hit["success_confidence"] == "high"
    assert hit["server_outcome"] == "success"
    assert hit["gateway_action"] == "forwarded"
    assert hit["server_status"] == 200
    assert hit["ground_truth"]["query_before"] == "SELECT * FROM users WHERE id = 1"
    assert hit["ground_truth"]["query_after"] == truth["query_after"]
    assert hit["ground_truth"]["queries"] == truth["queries"]
    assert hit["payload"]["raw"] == "1' OR 1=1--"

    old = client.get("/api/campaigns/c-a/samples/r-old").json()
    assert old["attack_success"] is True
    assert old["success_evidence"] == ["query_struct_diff"]
    assert old["ground_truth"]["success"] is True
    assert old["ground_truth"]["evidence"] == ["query_struct_diff"]


def test_review_exposes_server_outcome_for_live_bypass_rows(archive):
    """测试复核项为实时绕过（被检测器判 benign 但真值成功）的行暴露完整真值与证据。

    构造：一条 payload 在 body-json 的绕过样本，prediction=benign、server_outcome=success、
    网关未拦截（server_status=401）。
    预期：server_outcome=success、prediction.label=benign、gateway_action=forwarded、
    evidence=["query_struct_diff"]、payload.parameter="username"。
    """
    client, write = archive
    write([{
        "request_id": "r-bypass",
        "payload": {"raw": "admin' OR '1'='1", "decoded": "admin' OR '1'='1",
                    "location": "body-json", "param": "username", "family": "boolean"},
        "prediction": {"label": "benign"},
        "ground_truth": {"success": True, "evidence": ["query_struct_diff"]},
        "gateway_action": "forwarded", "server_status": 401,
        "server_outcome": "success", "evidence_ref": "e-bypass",
    }])
    item = client.get(URL).json()["items"][0]
    assert item["server_outcome"] == "success"
    assert item["prediction"]["label"] == "benign"
    assert item["gateway_action"] == "forwarded"
    assert item["evidence"] == ["query_struct_diff"]
    assert item["payload"]["parameter"] == "username"


def test_review_resolves_rows_by_archive_and_request(archive):
    """测试通过 request_id 在归档中定位行、分页偏移、搜索、路由过滤与错误参数处理。

    构造：85 条 c-a 归档样本（payload 含 n 递增）加 1 条属于 c-b 的外来行。
    预期：
      - request_id=r-25 定位到 offset=60（每页 25 条，25 属于第 3 页）且 items 只含 c-a；
      - 响应不泄漏 URL 中的 url-secret；payload.raw 正确；
      - summary 中 total/pending 均为 85，conflicts=1（外来行冲突），
        detection.recall 为 None 且 total=0（尚无独立标签）；
      - server_outcome 为 success；
      - 查询外来 request_id 返回 404；
      - overview 的 archived 计数为 85；
      - route="/"、q="R-25"、q="OR 25=1" 搜索匹配 1 条（搜索大小写不敏感）；
      - offset=400 被截断到 80（最后一页起始）；category=unknown 参数返回 422。
    """
    client, write = archive
    rows = [
        {"request_id": f"r-{n}", "request": {"method": "GET", "url": "http://example.test/?token=url-secret"},
         "payload": {"raw": f"1' OR {n}=1--", "decoded": f"1' OR {n}=1--"}, "labels": {"is_attack": True},
         "prediction": {"label": "sqli"}, "ground_truth": {"success": True},
         "gateway_action": "forwarded", "server_status": 200, "server_outcome": "success",
         "evidence_ref": f"e-{n}"}
        for n in range(1, 86)
    ]
    write(rows + [{"campaign_id": "c-b", "request_id": "foreign"}])
    response = client.get(URL, params={"request_id": "r-25"})
    assert response.status_code == 200
    data = response.json()
    assert data["offset"] == 60 and data["items"][0]["request_id"] == "r-25"
    # 过滤后所有行都必须属于当前战役 c-a
    assert all(row["campaign_id"] == "c-a" for row in data["items"])
    assert "url-secret" not in response.text
    assert data["items"][0]["payload"]["raw"] == "1' OR 25=1--"
    summary = data["summary"]
    assert summary["total"] == summary["pending"] == 85
    # 外来行视为冲突，不计入本战役
    assert summary["conflicts"] == 1
    assert summary["detection"]["recall"] is None
    assert summary["detection"]["total"] == 0
    assert data["items"][0]["server_outcome"] == "success"
    assert client.get(URL, params={"request_id": "foreign"}).status_code == 404
    assert client.get("/api/campaigns/c-a/overview").json()["archived"] == 85
    # 搜索大小写不敏感，且支持对 payload 内容搜索
    assert client.get(URL, params={"route": "/", "q": "R-25"}).json()["matched"] == 1
    assert client.get(URL, params={"q": "OR 25=1"}).json()["matched"] == 1
    # 超出范围的 offset 被夹到最后一页起点 80
    assert client.get(URL, params={"offset": 400}).json()["offset"] == 80
    assert client.get(URL, params={"category": "unknown"}).status_code == 422


def test_review_independent_labels_and_blocked_outcome(archive):
    """测试独立标签校验、被拦截请求 outcome 归为 not_observed 与指标分母计算。

    构造：6 条样本，含假阳性 fp、预测失败 missing、真阳性 tp、假阴性 fn，
    以及 label_source 非法（inferred）与 label_version 空白（"  "）的两条无效标签。
    预期：
      - counts 键集合为 all/undetected/success/detected，值分别为 6/1/0/4；
      - 被拦截样本（gateway_action=blocked）即使原始 server_outcome=success，
        也因请求未到达服务端而被记为 not_observed，且 has_evidence=False；
      - category=blocked/pending 不被支持，返回 422；
      - 有效样本 4 条中有 3 条有效预测（coverage=0.75），tp=fn=fp=1，recall=0.5。
    """
    client, write = archive
    base = {"request_label": "benign", "label_source": "human_review", "label_version": "v3",
            "prediction": {"label": "sqli"}}
    write([
        dict(base, request_id="fp", gateway_action="blocked", evidence_ref="e", server_outcome="success"),
        dict(base, request_id="missing", prediction={"error": "timeout"}),
        dict(base, request_id="tp", request_label="sqli", label_source="curated_case"),
        dict(base, request_id="fn", request_label="sqli", prediction={"label": "benign"}),
        # 以下两条标签字段非法，应被排除出指标
        dict(base, request_id="bad_source", label_source="inferred"),
        dict(base, request_id="bad_version", label_version="  "),
    ])
    result = client.get(URL).json()
    assert set(result["counts"]) == {"all", "undetected", "success", "detected"}
    assert result["counts"] == {"all": 6, "undetected": 1, "success": 0, "detected": 4}
    blocked = next(row for row in result["items"] if row["request_id"] == "fp")
    # 被拦截请求没有到达服务器，因此服务端结果只能是 not_observed
    assert blocked["server_outcome"] == "not_observed"
    assert blocked["has_evidence"] is False
    assert client.get(URL, params={"category": "blocked"}).status_code == 422
    assert client.get(URL, params={"category": "pending"}).status_code == 422
    metrics = result["summary"]["detection"]
    assert metrics["fp"] == metrics["fn"] == metrics["tp"] == 1
    assert metrics["recall"] == 0.5
    assert metrics["valid_prediction_coverage"] == 0.75


def test_review_ambiguous_ids_excluded_even_when_filtered(archive):
    """测试重复或为空 request_id 的歧义样本被排除出指标，即使带有过滤参数也返回 404。

    构造：两条 request_id 均为 "dup" 的样本（其中一条额外带 route="/"），
    再加一条 request_id 为空串的样本。
    预期：summary.ambiguous=3、detection.total=0；
    按 request_id=dup&route=/ 精确查询因歧义返回 404。
    """
    client, write = archive
    base = {"request_id": "dup", "request_label": "benign", "label_source": "human_review",
            "label_version": "v1", "prediction": {"label": "benign"}}
    write([base, dict(base, request={"route": "/"}), {"request_id": ""}])
    data = client.get(URL).json()
    assert data["summary"]["ambiguous"] == 3
    assert data["summary"]["detection"]["total"] == 0
    assert client.get(URL, params={"request_id": "dup", "route": "/"}).status_code == 404


def test_review_cache_invalidation_and_partial_files(archive):
    """测试复核视图的缓存失效机制与不完整文件处理。

    构造：初始无样本文件；写入首行后读取；再替换为两行新内容；随后写入截断的
    JSON（'{"request_id":'）模拟写一半的文件；最后写空文件。
    预期：初始 summary.present=False；文件变化后 revision 改变且 total=2；
    损坏 JSON 时接口返回 503；恢复空列表后 total=0。
    """
    client, write = archive
    assert not client.get(URL).json()["summary"]["present"]
    path = write([{"request_id": "first"}])
    before = client.get(URL).json()
    write([{"request_id": "another-row"}, {"request_id": "latest"}])
    after = client.get(URL).json()
    # 文件内容变化必须使 revision 更新并重新统计
    assert before["revision"] != after["revision"] and after["summary"]["total"] == 2
    # 模拟写入中断导致的半截 JSON 行
    path.write_text('{"request_id":', encoding="utf-8")
    assert client.get(URL).status_code == 503
    write([])
    assert client.get(URL).json()["summary"]["total"] == 0


def test_report_uses_scored_denominator_and_preserves_unknown(tmp_path):
    """测试 evaluation_reports 使用已标注样本作分母，并保留无法计算的指标为 None。

    构造：report.json 含 samples=8，detection 中 tp=0、fn=0、tn=3、fp=0，
    recall=0、known_labels=4。
    预期：detection.total=3（tp+fp+fn 之外的计分分母包含 tn）；recall/precision
    因分母为 0 变为 None；fpr=0；valid_prediction_coverage=0.75（3/4）；
    当 samples 小于已标注数（1 条却有 known_labels=4）时报告状态为 invalid。
    """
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
    """测试 payload_only 范围过滤与 undetected/detected 走类别计数。

    构造：4 条样本——检测为 benign 但真值成功的 bypass、检测为 sqli 的 detected、
    无 payload 的普通请求、以及值为普通邮箱但真值成功的 plain-value。
    预期：
      - payload_only=1 时 scope_total=3、counts.all=3，普通请求被排除；
      - undetected=2（bypass 与 plain-value：检测器判 benign 且请求带 payload），
        detected=1；
      - 仅就检测器输出而言 undetected 只是“观测到的答案”，此处不做绕过判定；
      - 类别过滤结果与计数一致。
    """
    client, write = archive
    write([
        {
            "request_id": "bypass",
            "payload": {"raw": "1' OR 1=1--", "decoded": "1' OR 1=1--"},
            "prediction": {"label": "benign"},
            "ground_truth": {"success": True, "evidence": ["query_struct_diff"]},
            "gateway_action": "forwarded", "server_status": 200,
            "server_outcome": "success", "evidence_ref": "e-bypass",
        },
        {
            "request_id": "detected",
            "payload": {"raw": "1 UNION SELECT 1"},
            "prediction": {"label": "sqli"},
            "ground_truth": {"success": False},
            "gateway_action": "forwarded", "server_status": 403,
            "server_outcome": "failure", "evidence_ref": "e-detected",
        },
        {
            "request_id": "normal",
            "request": {"method": "GET", "url": "http://lab/Less-1/?id=1"},
            "prediction": {"label": "benign"},
            "ground_truth": {"success": False},
            "gateway_action": "unknown", "server_status": None,
            "server_outcome": "unknown",
        },
        {
            "request_id": "plain-value",
            "payload": {"raw": "admin@example.com", "decoded": "admin@example.com"},
            "prediction": {"label": "benign"},
            "ground_truth": {"success": True, "evidence": ["query_struct_diff"]},
            "gateway_action": "forwarded", "server_status": 200,
            "server_outcome": "success", "evidence_ref": "e-plain",
        },
    ])
    data = client.get(URL, params={"payload_only": 1}).json()
    assert data["scope_total"] == 3
    assert data["counts"]["all"] == 3
    # “未检出”仅表示观测到的结果：检测器判 benign 且请求携带 payload；
    # 此处不做任何绕过（bypass）判定。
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


def test_live_review_live_rows_support_status_request_and_review_fields(archive, monkeypatch, tmp_path):
    """测试实时模式下的 live-review 补齐复核行字段，并支持状态码筛选与 request_id 定位。

    构造：3 条实时录制（两条 forwarded 状态 200/302，一条 blocked 无状态），无归档。
    预期：items 带 campaign_id/evidence/decisions 等复核字段；status=200 只保留对应行；
    request_id 自动定位到所在页；不存在的 request_id 返回 404。
    """
    client, _write = archive
    record_path = tmp_path / "dataset/raw/requests.jsonl"
    record_path.parent.mkdir(parents=True)
    records = [
        {"request_id": "r-200", "campaign_id": "c-a", "timestamp": "2026-12-14T07:37:52+00:00",
         "method": "GET", "path": "/search", "query": {"q": ["apple"]},
         "detection": {"label": "benign", "score": 0.1},
         "response": {"status": 200}, "blocked": False},
        {"request_id": "r-302", "campaign_id": "c-a", "timestamp": "2026-12-14T07:37:53+00:00",
         "method": "GET", "path": "/search", "query": {"q": ["x' OR 1=1--"]},
         "detection": {"label": "sqli", "score": 0.9},
         "response": {"status": 302}, "blocked": False},
        {"request_id": "r-blocked", "campaign_id": "c-a", "timestamp": "2026-12-14T07:37:54+00:00",
         "method": "POST", "path": "/login", "query": {"user": ["admin' --"]},
         "detection": {"label": "sqli", "score": 1.0},
         "blocked": True},
    ]
    record_path.write_text("".join(json.dumps(row) + "\n" for row in records), encoding="utf-8")
    monkeypatch.setattr(server, "load_campaign",
                        lambda cid: {"campaign_id": cid, "stage": "running", "samples": 0,
                                     "record_byte_offset": 0})

    data = client.get("/api/campaigns/c-a/live-review", params={"limit": 1}).json()
    assert data["source"] == "live"
    assert data["summary"]["present"] is True
    assert data["statuses"] == ["200", "302", "none"]
    item = data["items"][0]
    assert item["campaign_id"] == "c-a"
    assert item["evidence"] == [] and item["decisions"] == []
    assert item["request_label"] == "unknown"
    assert item["gateway_action"] == "forwarded"

    ok = client.get("/api/campaigns/c-a/live-review",
                    params={"limit": 10, "status": "200"}).json()
    assert [row["request_id"] for row in ok["items"]] == ["r-200"]
    assert ok["matched"] == 1

    located = client.get("/api/campaigns/c-a/live-review",
                         params={"limit": 1, "request_id": "r-302"}).json()
    assert located["offset"] == 1 and located["items"][0]["request_id"] == "r-302"

    missing = client.get("/api/campaigns/c-a/live-review", params={"request_id": "r-nope"})
    assert missing.status_code == 404


def test_live_review_archive_mode_returns_full_review_projection(archive):
    """测试归档模式下 live-review 返回完整的 review_page 结构并支持状态码筛选。

    预期：包含 revision、summary、statuses；status 过滤生效；request_id 定位生效。
    """
    client, write = archive
    write([
        {"request_id": "r-1", "request": {"method": "GET", "url": "http://example.test/?id=1"},
         "payload": {"raw": "1' OR 1=1--"}, "prediction": {"label": "sqli"},
         "ground_truth": {"success": True}, "gateway_action": "forwarded", "server_status": 200,
         "server_outcome": "success", "evidence_ref": "e-1"},
        {"request_id": "r-2", "request": {"method": "GET", "url": "http://example.test/?id=2"},
         "payload": {"raw": "2' OR 1=1--"}, "prediction": {"label": "benign"},
         "ground_truth": {"success": True}, "gateway_action": "forwarded", "server_status": 302,
         "server_outcome": "success", "evidence_ref": "e-2"},
    ])
    data = client.get("/api/campaigns/c-a/live-review", params={"limit": 10}).json()
    assert data["source"] == "archive"
    assert data["revision"]
    assert data["summary"]["present"] is True
    assert data["statuses"] == ["200", "302"]
    filtered = client.get("/api/campaigns/c-a/live-review",
                          params={"limit": 10, "status": "302"}).json()
    assert [row["request_id"] for row in filtered["items"]] == ["r-2"]
    located = client.get("/api/campaigns/c-a/live-review",
                         params={"limit": 1, "request_id": "r-2"}).json()
    assert located["offset"] == 0 and located["items"][0]["request_id"] == "r-2"


def test_sample_detail_falls_back_to_live_record_before_archive(archive, tmp_path):
    """测试尚未生成样本归档时，样本详情接口回退到网关原始录制返回报文。

    构造：无样本归档文件，仅原始录制含 r-live 的请求/响应正文。
    预期：GET /samples/r-live 返回 200，request.body_text/response.body_text 可读；
    不属于本轮的 r-other 返回 404。
    """
    client, _write = archive
    sample_path = tmp_path / "dataset/samples/c-a.jsonl"
    if sample_path.exists():
        sample_path.unlink()
    record_path = tmp_path / "dataset/raw/requests.jsonl"
    record_path.parent.mkdir(parents=True, exist_ok=True)
    record = {
        "request_id": "r-live", "campaign_id": "c-a", "timestamp": "2026-12-14T07:37:52+00:00",
        "method": "GET", "url": "http://example.test/search?q=apple", "path": "/search",
        "query": {"q": ["apple"]}, "headers": {"accept": "text/html"},
        "body_b64": "", "detection": {"label": "benign", "score": 0.0},
        "blocked": False,
        "response": {"status": 200, "headers": {"content-type": "text/html; charset=utf-8"},
                     "body_b64": __import__("base64").b64encode(b"<html>ok</html>").decode(),
                     "body_len": 15, "duration_ms": 3.0},
    }
    other = {**record, "request_id": "r-other", "campaign_id": "c-b"}
    record_path.write_text(json.dumps(record) + "\n" + json.dumps(other) + "\n", encoding="utf-8")

    detail = client.get("/api/campaigns/c-a/samples/r-live")
    assert detail.status_code == 200
    body = detail.json()
    assert body["request"]["body_text"] == ""
    assert body["response"]["body_text"] == "<html>ok</html>"
    assert body["response"]["status"] == 200
    assert client.get("/api/campaigns/c-a/samples/r-other").status_code == 404


def test_live_review_incrementally_reads_growing_log(archive, monkeypatch, tmp_path):
    """测试运行中复核只解析日志新增部分，并忽略并发写入中的残行。"""
    client, _write = archive
    record_path = tmp_path / "dataset/raw/requests.jsonl"
    record_path.parent.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(server, "load_campaign", lambda cid: {
        "campaign_id": cid, "stage": "running", "samples": 0, "record_byte_offset": 0,
    })

    def record(request_id, n, label="benign"):
        return {
            "request_id": request_id, "campaign_id": "c-a",
            "timestamp": "2026-12-14T07:37:52+00:00", "method": "GET",
            "path": "/search", "query": {"id": [f"1 OR {n}=1"]},
            "headers": {"user-agent": "curl/8"}, "body_b64": "",
            "detection": {"label": label, "score": 0.9 if label == "sqli" else 0.0},
            "blocked": False, "response": {"status": 200},
        }

    record_path.write_text(json.dumps(record("r-1", 1)) + "\n", encoding="utf-8")
    first = client.get("/api/campaigns/c-a/live-review", params={"limit": 10}).json()
    assert first["summary"]["total"] == 1
    assert [row["request_id"] for row in first["items"]] == ["r-1"]

    second = json.dumps(record("r-2", 2, "sqli"))
    with record_path.open("ab") as handle:
        handle.write(second[:20].encode("utf-8"))
    partial = client.get("/api/campaigns/c-a/live-review", params={"limit": 10}).json()
    assert partial["summary"]["total"] == 1

    with record_path.open("ab") as handle:
        handle.write((second[20:] + "\n").encode("utf-8"))
    grown = client.get("/api/campaigns/c-a/live-review", params={"limit": 10}).json()
    assert grown["summary"]["total"] == 2
    assert {row["request_id"] for row in grown["items"]} == {"r-1", "r-2"}
    assert grown["counts"]["detected"] == 1


def test_live_review_and_detail_do_not_expose_payload_candidates(archive, monkeypatch, tmp_path):
    """实时复核与样本详情不再返回候选列表；普通引号探测不产生确定 payload。"""
    client, _write = archive
    record_path = tmp_path / "dataset/raw/requests.jsonl"
    record_path.parent.mkdir(parents=True)
    records = [{
        "request_id": "r-cookie", "campaign_id": "c-a",
        "timestamp": "2026-12-24T04:00:00+00:00",
        "method": "GET", "url": "http://gw/Less-20/?id=1%27", "path": "/Less-20/",
        "query": {"id": ["1'"]}, "query_raw": "id=1%27",
        "headers": {
            "cookie": "a=1; probe=x%27%20OR%201%3D1--",
            "user-agent": "curl/7.88.1",
        },
        "body_b64": "",
        "detection": {"label": "benign", "attack_type": "sqli", "score": 0.1},
        "response": {"status": 200}, "blocked": False,
    }]
    record_path.write_text("".join(json.dumps(row) + "\n" for row in records), encoding="utf-8")
    monkeypatch.setattr(server, "load_campaign",
                        lambda cid: {"campaign_id": cid, "stage": "running", "samples": 0,
                                     "record_byte_offset": 0})
    monkeypatch.setattr(server, "_reconcile_stale_campaign", lambda record: record)

    data = client.get("/api/campaigns/c-a/live-review", params={"limit": 10}).json()
    row = data["items"][0]
    assert "payload_candidates" not in row
    assert row["payload"]["raw"] == ""

    detail = client.get("/api/campaigns/c-a/samples/r-cookie").json()
    assert "payload_candidates" not in detail
    assert detail["payload"]["raw"] == ""


def test_archive_review_ignores_payload_candidates(archive):
    """归档评审投影不再透出 payload_candidates，只保留单一主 payload。"""
    client, write = archive
    write([{
        "request_id": "r-1", "source": "live",
        "payload": {"raw": "1' OR 1=1--", "decoded": "1' OR 1=1--",
                    "location": "query", "param": "id", "family": "boolean"},
        "payload_candidates": [
            {"location": "query", "name": "id", "raw": "1' OR 1=1--",
             "wire": "1%27%20OR%201%3D1--", "decoded": "1' OR 1=1--", "skeleton": ""},
            {"location": "header", "name": "cookie", "raw": "probe=x' OR '1'='1",
             "wire": "probe=x%27%20OR%20%271%27%3D%271", "decoded": "probe=x' OR '1'='1",
             "skeleton": ""},
        ],
        "labels": {"is_attack": True, "attack_type": "sqli"},
        "prediction": {"label": "benign", "score": 0.1},
    }])
    row = client.get(URL).json()["items"][0]
    assert "payload_candidates" not in row
    assert row["payload"]["raw"] == "1' OR 1=1--"
