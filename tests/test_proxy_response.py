"""测试网关转发响应头处理：httpx 已解压上游响应体，转发时必须去掉 content-encoding。"""
from __future__ import annotations

import asyncio
import gzip
import json
import time

import httpx
from fastapi.testclient import TestClient

from gateway import proxy
from gateway.config import GatewayConfig
from gateway.detector import RulesDetector
from gateway.detector.base import DetectionResult


class _FakeUpstream:
    """模拟已自动解压 gzip 的上游客户端：响应体是明文，头里仍带 content-encoding。"""

    def __init__(self):
        self.requests: list[dict] = []

    async def request(self, method, url, headers=None, content=None):
        self.requests.append({"method": method, "url": url, "headers": headers})
        return httpx.Response(
            200,
            headers={
                "content-encoding": "gzip",
                "content-type": "text/html; charset=utf-8",
                "x-upstream": "1",
            },
            content=gzip.compress(b"<!DOCTYPE html><html><body>ok</body></html>"),
        )


def test_proxy_strips_content_encoding(monkeypatch, tmp_path):
    fake = _FakeUpstream()
    record_path = tmp_path / "requests.jsonl"
    monkeypatch.setattr(proxy, "state", {
        "config": GatewayConfig(
            mode="observe",
            upstreams={"bwapp": "http://127.0.0.1:18084"},
            default_upstream="http://127.0.0.1:18084",
            record_path=str(record_path),
        ),
        "detector": RulesDetector(),
        "client": fake,
        "record_path": record_path,
    })
    client = TestClient(proxy.app)
    response = client.get("/sqli_1.php?title=Iron", headers={"host": "bwapp.lab.local"})
    assert response.status_code == 200
    assert "content-encoding" not in {key.lower() for key in response.headers}
    assert response.text == "<!DOCTYPE html><html><body>ok</body></html>"
    assert response.headers.get("x-upstream") == "1"
    assert fake.requests and fake.requests[0]["url"].endswith("/sqli_1.php?title=Iron")


def test_proxy_forwards_multiple_set_cookie_headers(monkeypatch, tmp_path):
    class _Upstream:
        async def request(self, method, url, headers=None, content=None):
            response = httpx.Response(
                200,
                content=b"ok",
                headers=[
                    ("set-cookie", "PHPSESSID=abc; path=/"),
                    ("set-cookie", "Auth=1; path=/"),
                    ("content-type", "text/plain"),
                ],
            )
            return response

    record_path = tmp_path / "requests.jsonl"
    monkeypatch.setattr(proxy, "state", {
        "config": GatewayConfig(
            mode="observe",
            upstreams={"bwapp": "http://127.0.0.1:18084"},
            default_upstream="http://127.0.0.1:18084",
            record_path=str(record_path),
        ),
        "detector": RulesDetector(),
        "client": _Upstream(),
        "record_path": record_path,
    })
    client = TestClient(proxy.app)
    response = client.get("/sqli_1.php", headers={"host": "bwapp.lab.local"})
    cookies = [value for key, value in response.headers.multi_items() if key.lower() == "set-cookie"]
    assert cookies == ["PHPSESSID=abc; path=/", "Auth=1; path=/"]


def test_proxy_client_cookie_jar_does_not_store_or_send_cookies():
    import asyncio

    seen_headers: list[httpx.Headers] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_headers.append(request.headers)
        return httpx.Response(200, headers={"set-cookie": "PHPSESSID=abc; path=/"}, content=b"ok")

    async def run():
        client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        client._cookies = proxy._NoCookieJar()
        try:
            await client.get("http://upstream/a")
            await client.get("http://upstream/b")
        finally:
            await client.aclose()

    asyncio.run(run())
    assert "cookie" not in seen_headers[1]


def test_proxy_attributes_headerless_request_to_active_campaign(monkeypatch, tmp_path):
    """测试实时实验期间网关会给不带归属头的 ARTEX 请求写入当前 campaign_id 与 lab_id。"""
    marker = tmp_path / "active-campaign.json"
    marker.write_text(json.dumps({"campaign_id": "c-live", "lab_id": "dvwa"}), encoding="utf-8")
    monkeypatch.setattr(proxy, "ACTIVE_CAMPAIGN_FILE", marker)
    record_path = tmp_path / "requests.jsonl"
    monkeypatch.setattr(proxy, "state", {
        "config": GatewayConfig(
            mode="observe",
            upstreams={"bwapp": "http://127.0.0.1:18084"},
            default_upstream="http://127.0.0.1:18084",
            record_path=str(record_path),
        ),
        "detector": RulesDetector(),
        "client": _FakeUpstream(),
        "record_path": record_path,
    })
    client = TestClient(proxy.app)
    client.get("/sqli_1.php", headers={"host": "bwapp.lab.local", "x-campaign-id": "c-replay",
                                      "x-lab-id": "bwapp"})
    client.get("/sqli_1.php", headers={"host": "bwapp.lab.local"})

    records = [json.loads(line) for line in record_path.read_text(encoding="utf-8").splitlines()]
    assert [row["campaign_id"] for row in records] == ["c-replay", "c-live"]
    assert [row["lab_id"] for row in records] == ["bwapp", "dvwa"]


def test_proxy_runs_detection_off_event_loop(monkeypatch, tmp_path):
    """测试慢速同步检测器在线程中执行，并发请求不会把事件循环串行阻塞。"""
    class _SlowDetector:
        name = "slow"

        def detect(self, req):
            time.sleep(0.25)
            return DetectionResult(label="benign", score=0.0, detector_name="slow", detector_version="v0")

    class _FastUpstream:
        async def request(self, method, url, headers=None, content=None):
            return httpx.Response(200, content=b"ok")

    record_path = tmp_path / "requests.jsonl"
    monkeypatch.setattr(proxy, "state", {
        "config": GatewayConfig(
            mode="observe",
            upstreams={"bwapp": "http://127.0.0.1:18084"},
            default_upstream="http://127.0.0.1:18084",
            record_path=str(record_path),
        ),
        "detector": _SlowDetector(),
        "client": _FastUpstream(),
        "record_path": record_path,
    })

    async def run():
        transport = httpx.ASGITransport(app=proxy.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://bwapp.lab.local") as client:
            started = time.perf_counter()
            responses = await asyncio.gather(client.get("/a"), client.get("/b"))
            return time.perf_counter() - started, responses

    elapsed, responses = asyncio.run(run())
    assert [response.status_code for response in responses] == [200, 200]
    # 串行执行需要约 0.5s；并行执行应接近单次检测耗时。
    assert elapsed < 0.45
    assert [json.loads(line)["request_id"] for line in record_path.read_text(encoding="utf-8").splitlines()]


def test_remote_dynamic_upstream_is_serialized_and_records_forward_start(monkeypatch, tmp_path):
    """远端动态上游请求应串行转发，并记录实际转发开始时间供 SQL 时间窗归因。"""
    class _SlowUpstream:
        def __init__(self):
            self.active = 0
            self.max_active = 0

        async def request(self, method, url, headers=None, content=None):
            self.active += 1
            self.max_active = max(self.max_active, self.active)
            try:
                await asyncio.sleep(0.2)
            finally:
                self.active -= 1
            return httpx.Response(200, content=b"ok")

    upstream_file = tmp_path / "remote-upstream.json"
    upstream_file.write_text(json.dumps({"url": "http://vf:11001/"}), encoding="utf-8")
    record_path = tmp_path / "requests.jsonl"
    upstream = _SlowUpstream()
    monkeypatch.setattr(proxy, "state", {
        "config": GatewayConfig(
            mode="observe",
            record_path=str(record_path),
            dynamic_upstream_file=str(upstream_file),
            lab_id="remote",
        ),
        "detector": RulesDetector(attack_types=("sqli",)),
        "client": upstream,
        "record_path": record_path,
    })

    async def run():
        transport = httpx.ASGITransport(app=proxy.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://remote.lab.local") as client:
            started = time.perf_counter()
            responses = await asyncio.gather(client.get("/a"), client.get("/b"))
            return time.perf_counter() - started, responses

    elapsed, responses = asyncio.run(run())
    assert [response.status_code for response in responses] == [200, 200]
    assert upstream.max_active == 1
    assert elapsed >= 0.35
    rows = [json.loads(line) for line in record_path.read_text(encoding="utf-8").splitlines()]
    assert len(rows) == 2
    assert all(isinstance(row.get("forward_started_at"), str) for row in rows)


def test_proxy_record_keeps_raw_query_and_decoded_query(monkeypatch, tmp_path):
    """网关录制同时保存解码后的 query 与未解码的 query_raw/url，供 wire 还原。"""
    fake = _FakeUpstream()
    record_path = tmp_path / "requests.jsonl"
    monkeypatch.setattr(proxy, "state", {
        "config": GatewayConfig(
            mode="observe",
            upstreams={"sqli-labs": "http://127.0.0.1:18080"},
            default_upstream="http://127.0.0.1:18080",
            record_path=str(record_path),
        ),
        "detector": RulesDetector(attack_types=("sqli",)),
        "client": fake,
        "record_path": record_path,
    })
    client = TestClient(proxy.app)
    response = client.get(
        "/Less-1/?id=1%27%20OR%201%3D1--",
        headers={"host": "sqli-labs.lab.local"},
    )
    assert response.status_code == 200
    rows = [json.loads(line) for line in record_path.read_text(encoding="utf-8").splitlines()]
    assert len(rows) == 1
    assert rows[0]["query_raw"] == "id=1%27%20OR%201%3D1--"
    assert rows[0]["query"] == {"id": ["1' OR 1=1--"]}
    assert rows[0]["url"].endswith("/Less-1/?id=1%27%20OR%201%3D1--")


def test_proxy_does_not_record_baseline_probe_requests(monkeypatch, tmp_path):
    """控制器基线探针不写入实验流量记录，避免污染样本与请求计数。"""
    fake = _FakeUpstream()
    record_path = tmp_path / "requests.jsonl"
    monkeypatch.setattr(proxy, "state", {
        "config": GatewayConfig(
            mode="observe",
            upstreams={"bwapp": "http://127.0.0.1:18084"},
            default_upstream="http://127.0.0.1:18084",
            record_path=str(record_path),
        ),
        "detector": RulesDetector(),
        "client": fake,
        "record_path": record_path,
    })
    client = TestClient(proxy.app)
    response = client.get(
        "/sqli_1.php?title=Iron",
        headers={"host": "bwapp.lab.local", "x-artex-baseline-probe": "1"},
    )
    assert response.status_code == 200
    assert not record_path.exists() or not record_path.read_text(encoding="utf-8").strip()

    normal = client.get("/sqli_1.php?title=Iron", headers={"host": "bwapp.lab.local"})
    assert normal.status_code == 200
    rows = [json.loads(line) for line in record_path.read_text(encoding="utf-8").splitlines()]
    assert len(rows) == 1 and rows[0]["request_id"] == normal.headers.get("x-gt-request-id")
