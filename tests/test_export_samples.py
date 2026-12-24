# 测试模块：样本导出与样本详情（dashboard.export / /api/campaigns/{cid}/export、samples/{id}）
# 测试目标：
#   1. export_samples 输出统一 schema，补充 request/response 文本消息与 attack_success/证据；
#      被拦截请求没有响应消息（response 为 None）；
#   2. 导出顺序遵循传入的 request_ids 顺序；
#   3. sample_detail 返回单个样本及消息文本，不存在的 id 返回 None；
#   4. /export 接口与复核列表使用一致的 category/payload_only/q 过滤，NDJSON 附件头与
#      x-export-count 计数正确；
#   5. review 与 export 支持按响应状态码（含 "none"）过滤；
#   6. /samples/{request_id} 接口返回请求/响应文本与真值前后 SQL，阻塞样本 response 为 None，
#      不存在返回 404。
from __future__ import annotations

import base64
import json

import pytest
from fastapi.testclient import TestClient

from dashboard import export
from dashboard import server


def _b64(text: str) -> str:
    # 把 UTF-8 文本编码为 Base64 字符串，供构造 body_b64 字段
    return base64.b64encode(text.encode("utf-8")).decode()


def _sample(request_id: str, *, attack: bool, success: bool, blocked: bool = False,
            detected: bool = False, payload: bool = True) -> dict:
    """构造一条归档样本的辅助函数，可按需控制攻击/成功/拦截/检出/载荷等维度。

    参数：
      attack：是否为攻击请求（labels.is_attack）；
      success：真值注入是否成功（决定 ground_truth 证据与 query_after/queries）；
      blocked：网关是否拦截（决定 server_status 为 None 还是 401/500）；
      detected：检测器是否判为 sqli（否则 benign）；
      payload：是否带 payload 字段（False 时设为空字典，模拟普通请求）。
    """
    sample = {
        "sample_id": "s-" + request_id,
        "request_id": request_id,
        "campaign_id": "c-test",
        "lab": "vulnado",
        "source": "live",
        "attack_type": "sqli",
        "request": {"method": "POST", "url": "http://lab/login", "headers": {"content-type": "application/json"}},
        # 拦截时无 server_status；未拦截时成功返回 401、失败返回 500
        "gateway_action": "blocked" if blocked else "forwarded",
        "server_status": None if blocked else (401 if success else 500),
        "server_outcome": "not_observed" if blocked else ("success" if success else "failure"),
        "evidence_ref": None if blocked else "groundtruth:" + request_id,
        "payload": {"raw": "admin' OR '1'='1", "decoded": "admin' OR '1'='1",
                    "location": "body-json", "param": "username", "family": "boolean"},
        "prediction": {"label": "sqli" if detected else "benign", "score": 0.9 if detected else 0.0},
        "ground_truth": {"success": success, "evidence": ["query_struct_diff"] if success else [],
                         "confidence": "high" if success else "low",
                         "query_before": "select * from users where username = '123' limit 1",
                         "query_after": "select * from users where username = 'admin' OR '1'='1' limit 1" if success else
                                        "select * from users where username = 'nobody' limit 1",
                         "queries": ["select * from users where username = 'admin' OR '1'='1' limit 1"] if success else []},
        "labels": {"is_attack": attack, "attack_type": "sqli", "family": "boolean",
                   "success": success, "evaded": attack and success},
    }
    if not payload:
        # 普通请求没有可提取的 payload
        sample["payload"] = {}
    return sample


def _record(request_id: str, *, blocked: bool = False) -> dict:
    """构造一条原始请求记录；blocked=True 时不含 response 字段。"""
    record = {
        "request_id": request_id,
        "campaign_id": "c-test",
        "timestamp": "2026-12-15T06:24:08+00:00",
        "method": "POST",
        "url": "http://lab/login",
        "path": "/login",
        "query": {},
        "headers": {"content-type": "application/json", "host": "lab"},
        "body_b64": _b64('{"username":"admin\' OR \'1\'=\'1","password":"x"}'),
        "blocked": blocked,
    }
    if not blocked:
        # 未被拦截的请求带有服务端响应信息
        record["response"] = {
            "status": 401,
            "headers": {"content-type": "application/json"},
            "body_b64": _b64('{"error":"Unauthorized"}'),
            "body_len": 24,
            "duration_ms": 4.2,
        }
    return record


def _write(tmp_path, rows):
    # 同时写入样本文件（samples.jsonl）与原始请求记录（requests.jsonl），并返回两者路径
    samples = tmp_path / "samples.jsonl"
    records = tmp_path / "requests.jsonl"
    samples.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    # 按样本的 blocked 标记生成对应的原始请求记录
    records.write_text(
        "".join(json.dumps(_record(row["request_id"], blocked=row["gateway_action"] == "blocked")) + "\n"
                for row in rows),
        encoding="utf-8",
    )
    return samples, records


def test_export_samples_includes_messages_and_success_flag(tmp_path):
    """测试 export_samples 输出请求/响应消息文本、成功标记与载荷信息。

    构造：一条成功注入样本和一条被拦截的失败样本，配套原始请求记录。
    预期：导出顺序不变；首行 schema 为 EXPORT_SCHEMA、lab_id 正确、
    attack_success=True、success_evidence=["query_struct_diff"]；
    request 含 method/path 且 body_text 含注入载荷；response 状态 401、
    body_text 含 Unauthorized、duration_ms=4.2；payload.family=boolean；
    被拦截样本 attack_success=False、证据为空、response 为 None（因为未收到响应消息）。
    """
    samples, records = _write(tmp_path, [
        _sample("r-success", attack=True, success=True),
        _sample("r-failed", attack=True, success=False, blocked=True),
    ])
    rows = export.export_samples(samples, records, "c-test", lab_id="vulnado")

    assert [row["request_id"] for row in rows] == ["r-success", "r-failed"]
    first = rows[0]
    assert first["schema"] == export.EXPORT_SCHEMA
    assert first["lab_id"] == "vulnado"
    assert first["attack_success"] is True
    assert first["success_evidence"] == ["query_struct_diff"]
    assert first["request"]["method"] == "POST"
    assert first["request"]["path"] == "/login"
    assert "admin' OR '1'='1" in first["request"]["body_text"]
    assert first["response"]["status"] == 401
    assert "Unauthorized" in first["response"]["body_text"]
    assert first["response"]["duration_ms"] == 4.2
    assert first["payload"]["family"] == "boolean"

    failed = rows[1]
    assert failed["attack_success"] is False
    assert failed["success_evidence"] == []
    # 被拦截的请求从未获得响应消息
    assert failed["response"] is None


def test_export_samples_follows_request_id_order(tmp_path):
    """测试导出结果按传入的 request_ids 顺序排列，而非归档原始顺序。

    构造：归档顺序为 r-1、r-2，传入 request_ids=["r-2", "r-1"]。
    预期：导出顺序变为 r-2、r-1。
    """
    samples, records = _write(tmp_path, [
        _sample("r-1", attack=True, success=True),
        _sample("r-2", attack=False, success=False),
    ])
    rows = export.export_samples(samples, records, "c-test", request_ids=["r-2", "r-1"])
    assert [row["request_id"] for row in rows] == ["r-2", "r-1"]


def test_sample_detail_returns_one_sample_with_messages(tmp_path):
    """测试 sample_detail 返回单个样本详情（含请求/响应消息文本）。

    构造：成功与失败两条样本（对应原始记录）。
    预期：r-success 详情包含 attack_success=True、request.body_text 非空、
    response.status=401；查询不存在的 id 返回 None。
    """
    samples, records = _write(tmp_path, [
        _sample("r-success", attack=True, success=True),
        _sample("r-failed", attack=True, success=False, blocked=True),
    ])
    detail = export.sample_detail(samples, records, "c-test", "r-success", lab_id="vulnado")
    assert detail["request_id"] == "r-success"
    assert detail["attack_success"] is True
    assert detail["request"]["body_text"]
    assert detail["response"]["status"] == 401
    assert export.sample_detail(samples, records, "c-test", "missing") is None


@pytest.fixture
def archive(tmp_path, monkeypatch):
    """准备隔离的导出接口测试环境：创建 sample/record 目录并写入三条预置样本。"""
    monkeypatch.setattr(server, "ROOT", tmp_path)
    # 固定返回已完成战役元数据，target lab 为 vulnado
    monkeypatch.setattr(server, "load_campaign", lambda cid: {"campaign_id": cid, "lab_id": "vulnado",
                                                              "stage": "done", "config": {"lab_id": "vulnado"}})
    samples_dir = tmp_path / "dataset/samples"
    records_dir = tmp_path / "dataset/raw"
    samples_dir.mkdir(parents=True)
    records_dir.mkdir(parents=True)
    # 三条样本：成功攻击、被拦截且被检出的失败攻击、普通无 payload 请求
    rows = [
        _sample("r-success", attack=True, success=True),
        _sample("r-failed", attack=True, success=False, blocked=True, detected=True),
        _sample("r-normal", attack=False, success=False, payload=False),
    ]
    (samples_dir / "c-test.jsonl").write_text(
        "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8",
    )
    (records_dir / "requests.jsonl").write_text(
        "".join(json.dumps(_record(row["request_id"], blocked=row["gateway_action"] == "blocked")) + "\n"
                for row in rows),
        encoding="utf-8",
    )
    with TestClient(server.app) as client:
        yield client


def test_export_endpoint_matches_review_filters(archive):
    """测试导出接口的过滤条件与复核列表一致，且返回 NDJSON 附件与计数头。

    构造：预置三条样本（见 archive fixture）。
    预期：
      - 默认导出返回 application/x-ndjson、content-disposition 含 attachment、
        x-export-count=3，三行均可解析且含 attack_success/request/response；
      - category 过滤：detected=1、undetected=2、success=1；
      - payload_only=true 时排除普通请求，仅 2 条；
      - q 搜索 r-failed 时导出 1 条。
    """
    client = archive
    response = client.get("/api/campaigns/c-test/export")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/x-ndjson")
    assert "attachment" in response.headers["content-disposition"]
    assert response.headers["x-export-count"] == "3"
    exported = [json.loads(line) for line in response.text.splitlines() if line.strip()]
    assert {row["request_id"] for row in exported} == {"r-success", "r-failed", "r-normal"}
    assert all("attack_success" in row and "request" in row and "response" in row for row in exported)

    assert client.get("/api/campaigns/c-test/export",
                      params={"category": "detected"}).headers["x-export-count"] == "1"
    assert client.get("/api/campaigns/c-test/export",
                      params={"category": "undetected"}).headers["x-export-count"] == "2"
    assert client.get("/api/campaigns/c-test/export",
                      params={"category": "success"}).headers["x-export-count"] == "1"
    # “全部”加“仅含 Payload”会排除无 payload 的普通请求。
    payload_only = client.get("/api/campaigns/c-test/export", params={"payload_only": "true"})
    assert payload_only.headers["x-export-count"] == "2"
    assert {json.loads(line)["request_id"] for line in payload_only.text.splitlines()
            if line.strip()} == {"r-success", "r-failed"}
    # 搜索同样应用于导出，和列表接口保持一致。
    searched = client.get("/api/campaigns/c-test/export",
                          params={"category": "all", "q": "r-failed"})
    assert searched.headers["x-export-count"] == "1"


def test_review_and_export_filter_by_response_status(archive):
    """测试复核与导出接口支持按响应状态码过滤，包括表示无响应的 "none"。

    构造：预置样本响应状态为 401（r-success）、无响应（r-failed 被拦截）、500（r-normal）。
    预期：
      - review status=401 时 statuses 列表为 ["401", "500", "none"]，items 仅 r-success，
        matched=1；
      - status=none 时仅 r-failed；
      - status=401 与 category=detected 组合：matched=0（计数 all 仍为该过滤后的 1）；
      - status=999 非法值 matched=0；
      - export 对该两种状态同样只导出对应 1 条。
    """
    client = archive
    data = client.get("/api/campaigns/c-test/review", params={"status": "401"}).json()
    assert data["statuses"] == ["401", "500", "none"]
    assert [row["request_id"] for row in data["items"]] == ["r-success"]
    assert data["matched"] == 1

    blocked = client.get("/api/campaigns/c-test/review", params={"status": "none"}).json()
    assert [row["request_id"] for row in blocked["items"]] == ["r-failed"]

    # 状态过滤与其他复核过滤条件、计数组合生效
    combined = client.get("/api/campaigns/c-test/review",
                          params={"status": "401", "category": "detected"}).json()
    assert combined["matched"] == 0 and combined["counts"]["all"] == 1

    invalid = client.get("/api/campaigns/c-test/review", params={"status": "999"}).json()
    assert invalid["matched"] == 0

    exported = client.get("/api/campaigns/c-test/export", params={"status": "401"})
    assert exported.headers["x-export-count"] == "1"
    assert json.loads(exported.text.strip())["request_id"] == "r-success"
    none_export = client.get("/api/campaigns/c-test/export", params={"status": "none"})
    assert none_export.headers["x-export-count"] == "1"
    assert json.loads(none_export.text.strip())["request_id"] == "r-failed"


def test_sample_detail_endpoint(archive):
    """测试单个样本详情接口返回请求/响应文本与真值前后 SQL。

    构造：预置样本（见 archive fixture）。
    预期：r-success 返回 200，含 attack_success=True、请求体含注入载荷、
    响应状态 401 且 body_text 含 Unauthorized、ground_truth 的 query_before/query_after
    正确；r-failed（被拦截）返回 200 且 response 为 None；不存在 id 返回 404。
    """
    client = archive
    response = client.get("/api/campaigns/c-test/samples/r-success")
    assert response.status_code == 200
    data = response.json()
    assert data["request_id"] == "r-success"
    assert data["attack_success"] is True
    assert "admin' OR '1'='1" in data["request"]["body_text"]
    assert data["response"]["status"] == 401
    assert "Unauthorized" in data["response"]["body_text"]
    assert data["ground_truth"]["query_before"] == "select * from users where username = '123' limit 1"
    assert "OR '1'='1'" in data["ground_truth"]["query_after"]

    blocked = client.get("/api/campaigns/c-test/samples/r-failed")
    assert blocked.status_code == 200
    assert blocked.json()["response"] is None
    assert client.get("/api/campaigns/c-test/samples/r-nope").status_code == 404


def test_sample_detail_index_handles_append_and_in_place_rewrite(tmp_path):
    """测试 JSONL 偏移索引能读取追加行，并在文件被原地重写后自动失效。"""
    samples, records = _write(tmp_path, [
        _sample("r-1", attack=True, success=True),
        _sample("r-2", attack=True, success=False),
    ])
    assert export.sample_detail(samples, records, "c-test", "r-2")["request_id"] == "r-2"

    with samples.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(_sample("r-3", attack=True, success=True)) + "\n")
    with records.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(_record("r-3")) + "\n")
    assert export.sample_detail(samples, records, "c-test", "r-3")["request_id"] == "r-3"

    # 相同路径/相同长度的原地重写（inode 与大小不变）也必须被尾部字节校验识别。
    samples.write_text("".join(
        json.dumps(_sample(rid, attack=True, success=True)) + "\n" for rid in ("r-a", "r-b")
    ), encoding="utf-8")
    records.write_text("".join(
        json.dumps(_record(rid)) + "\n" for rid in ("r-a", "r-b")
    ), encoding="utf-8")
    assert export.sample_detail(samples, records, "c-test", "r-b")["request_id"] == "r-b"


def test_live_sample_detail_reuses_record_index_and_matches_campaign(tmp_path):
    """测试实时详情按 (campaign, request_id) 索引定位，并能读取后续追加的记录。"""
    records = tmp_path / "requests.jsonl"
    first = {**_record("r-live-1"), "campaign_id": "c-live"}
    records.write_text(json.dumps(first) + "\n", encoding="utf-8")
    detail = export.live_sample_detail(records, "c-live", "r-live-1")
    assert detail is not None and detail["request"]["path"] == "/login"
    assert export.live_sample_detail(records, "c-other", "r-live-1") is None
    second = {**_record("r-live-2", blocked=True), "campaign_id": "c-live"}
    with records.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(second) + "\n")
    detail = export.live_sample_detail(records, "c-live", "r-live-2")
    assert detail is not None and detail["response"] is None


def test_export_and_detail_rebuild_payload_candidates_with_wire(tmp_path):
    """导出与样本详情从原始记录重建全部候选，保留 cookie/header 与 wire 原始编码。"""
    sample = _sample("r-enc", attack=True, success=True)
    samples = tmp_path / "samples.jsonl"
    records = tmp_path / "requests.jsonl"
    samples.write_text(json.dumps(sample) + "\n", encoding="utf-8")
    record = {
        "request_id": "r-enc", "campaign_id": "c-test",
        "timestamp": "2026-12-24T04:00:00+00:00",
        "method": "GET", "url": "http://lab/Less-20/?id=1%27", "path": "/Less-20/",
        "query": {"id": ["1'"]}, "query_raw": "id=1%27",
        "headers": {
            "cookie": "a=1; probe=x%27%20OR%201%3D1--",
            "user-agent": "x' OR '1'='1",
        },
        "body_b64": "",
    }
    records.write_text(json.dumps(record) + "\n", encoding="utf-8")

    rows = export.export_samples(samples, records, "c-test")
    candidates = rows[0]["payload_candidates"]
    by_key = {(item["location"], item["name"], item["wire"]): item for item in candidates}
    assert by_key[("query", "id", "1%27")]["decoded"] == "1'"
    assert by_key[("header", "cookie", " probe=x%27%20OR%201%3D1--")]["decoded"] == " probe=x' OR 1=1--"
    assert ("header", "user-agent", "x' OR '1'='1") in by_key

    detail = export.sample_detail(samples, records, "c-test", "r-enc", lab_id="vulnado")
    assert detail["payload_candidates"] == candidates
