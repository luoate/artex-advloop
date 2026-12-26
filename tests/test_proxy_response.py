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


def test_proxy_requests_gzip_deflate_from_upstream(monkeypatch, tmp_path):
    fake = _FakeUpstream()
    record_path = tmp_path / "requests.jsonl"
    monkeypatch.setattr(proxy, "state", {
        "config": GatewayConfig(
            mode="observe",
            upstreams={"juice-shop": "http://127.0.0.1:18083"},
            default_upstream="http://127.0.0.1:18083",
            record_path=str(record_path),
        ),
        "detector": RulesDetector(),
        "client": fake,
        "record_path": record_path,
    })
    TestClient(proxy.app).get("/rest/products/search?q=apple", headers={"host": "juice-shop.lab.local"})
    assert fake.requests
    assert fake.requests[0]["headers"]["accept-encoding"] == "gzip, deflate"


def test_proxy_blocks_cross_type_attack_for_active_task(monkeypatch, tmp_path):
    marker_dir = tmp_path / "active-tasks"
    marker_dir.mkdir()
    (marker_dir / "dvwa.json").write_text(json.dumps({
        "experiment_id": "e-cross", "task_id": "t-cross", "lab_id": "dvwa", "attack_type": "xss",
    }), encoding="utf-8")
    monkeypatch.setattr(proxy, "ACTIVE_TASKS_DIR", marker_dir)
    fake = _FakeUpstream()
    record_path = tmp_path / "requests.jsonl"
    monkeypatch.setattr(proxy, "state", {
        "config": GatewayConfig(
            mode="block",
            upstreams={"dvwa": "http://127.0.0.1:18082"},
            default_upstream="http://127.0.0.1:18082",
            record_path=str(record_path),
            lab_id="dvwa",
        ),
        "detector": RulesDetector(),
        "client": fake,
        "record_path": record_path,
    })
    response = TestClient(proxy.app).get(
        "/Less-1/?id=1%27%20OR%201%3D1--", headers={"host": "dvwa.lab.local"},
    )
    assert response.status_code == 403
    assert fake.requests == []
    rows = [json.loads(line) for line in record_path.read_text(encoding="utf-8").splitlines()]
    assert rows[0]["blocked"] is True
    assert rows[0]["detection"]["attack_type"] == "sqli"
    assert rows[0]["attack_type"] == "xss"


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
    """测试实时实验期间网关会给不带归属头的 ARTEX 请求写入当前 task_id 与 lab_id。"""
    marker_dir = tmp_path / "active-tasks"
    marker_dir.mkdir()
    marker = marker_dir / "dvwa.json"
    marker.write_text(json.dumps({
        "experiment_id": "e-live", "task_id": "t-live", "lab_id": "dvwa", "attack_type": "sqli",
    }), encoding="utf-8")
    monkeypatch.setattr(proxy, "ACTIVE_TASKS_DIR", marker_dir)
    record_path = tmp_path / "requests.jsonl"
    monkeypatch.setattr(proxy, "state", {
        "config": GatewayConfig(
            mode="observe",
            upstreams={"bwapp": "http://127.0.0.1:18084"},
            default_upstream="http://127.0.0.1:18084",
            record_path=str(record_path),
            lab_id="dvwa",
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
    assert [row["campaign_id"] for row in records] == ["c-replay", "t-live"]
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


def _remote_relay_state(tmp_path, **config_overrides):
    """构造仅用于 /__remote 管理中继测试的门关状态：检测器与靶场上游一旦被调用即失败。"""
    record_path = tmp_path / "requests.jsonl"

    class _ExplodingUpstream:
        async def request(self, *args, **kwargs):
            raise AssertionError("管理中继不应转发到靶场上游")

    class _ExplodingDetector:
        def detect(self, *args, **kwargs):
            raise AssertionError("管理中继不应进入检测器")

    config_kwargs = {
        "mode": "block",
        "record_path": str(record_path),
        "lab_id": "remote",
        "remote_management_url": "http://172.18.37.238:18091",
        "dynamic_upstream_file": str(tmp_path / "remote-upstream.json"),
    }
    config_kwargs.update(config_overrides)
    state = {
        "config": GatewayConfig(**config_kwargs),
        "detector": _ExplodingDetector(),
        "client": _ExplodingUpstream(),
        "record_path": record_path,
    }
    return state, record_path


def test_remote_management_relay_forwards_allowlisted_get_without_recording(monkeypatch, tmp_path):
    calls = []

    class _RelayClient:
        def __init__(self, **kwargs):
            self.kwargs = kwargs

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def get(self, url, headers=None):
            calls.append({"url": url, "headers": headers, "kwargs": self.kwargs})
            return httpx.Response(
                200, headers={"content-type": "application/json"},
                content=b'{"instances": {}}',
            )

    monkeypatch.setattr(proxy.httpx, "AsyncClient", lambda **kwargs: _RelayClient(**kwargs))
    state, record_path = _remote_relay_state(tmp_path)
    monkeypatch.setattr(proxy, "state", state)
    client = TestClient(proxy.app)
    response = client.get("/__remote/api/start?id=empirecms&mode=direct")
    assert response.status_code == 200
    assert response.content == b'{"instances": {}}'
    assert response.headers["content-type"] == "application/json"
    assert response.headers["cache-control"] == "no-store"
    assert response.headers.get("x-gt-label") is None
    assert calls == [{
        "url": "http://172.18.37.238:18091/api/start?id=empirecms&mode=direct",
        "headers": {"accept": "application/json"},
        "kwargs": {
            "timeout": proxy.REMOTE_RELAY_TIMEOUT,
            "follow_redirects": False,
            "trust_env": False,
        },
    }]
    assert calls[0]["kwargs"]["timeout"].read == 1800.0
    # 管理流量不进入检测/记录链路。
    assert not record_path.exists()


def test_remote_management_relay_rejects_unknown_path_method_and_non_remote_gateway(monkeypatch, tmp_path):
    calls = []

    class _RelayClient:
        def __init__(self, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def get(self, url, headers=None):
            calls.append(url)
            return httpx.Response(200, content=b"{}")

    monkeypatch.setattr(proxy.httpx, "AsyncClient", lambda **kwargs: _RelayClient(**kwargs))
    state, record_path = _remote_relay_state(tmp_path)
    monkeypatch.setattr(proxy, "state", state)
    client = TestClient(proxy.app)
    assert client.get("/__remote/api/exec").status_code == 404
    assert client.get("/__remote/api/status/extra").status_code == 404
    post = client.post("/__remote/api/status")
    assert post.status_code == 405 and post.headers.get("allow") == "GET"
    assert calls == []
    assert not record_path.exists()

    # 非远程网关不开放管理中继。
    other_state, _ = _remote_relay_state(tmp_path, lab_id="dvwa")
    monkeypatch.setattr(proxy, "state", other_state)
    assert client.get("/__remote/api/status").status_code == 404
    assert calls == []


def test_remote_management_relay_maps_upstream_errors(monkeypatch, tmp_path):
    class _RelayClient:
        def __init__(self, error):
            self.error = error

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def get(self, url, headers=None):
            raise self.error

    state, record_path = _remote_relay_state(tmp_path)
    monkeypatch.setattr(proxy, "state", state)
    client = TestClient(proxy.app)
    monkeypatch.setattr(
        proxy.httpx, "AsyncClient", lambda **kwargs: _RelayClient(httpx.ConnectError("boom")),
    )
    assert client.get("/__remote/api/status").status_code == 502
    monkeypatch.setattr(
        proxy.httpx, "AsyncClient", lambda **kwargs: _RelayClient(httpx.ReadTimeout("slow")),
    )
    assert client.get("/__remote/api/start?id=x").status_code == 504
    assert not record_path.exists()


def test_upstream_client_returns_redirect_with_malformed_location():
    """畸形 Location 不应触发 httpx 重定向构造异常，3xx 响应需原样返回。"""
    async def run():
        for location in ("javascript:alert(1)", "https:example.com", "//example.com/info.php"):
            def handler(request, location=location):
                return httpx.Response(302, headers={"location": location}, content=b"")

            client = proxy._build_upstream_client(transport=httpx.MockTransport(handler))
            try:
                response = await client.request(
                    "GET",
                    "http://127.0.0.1:18081/vulnerabilities/open_redirect/source/low.php?redirect=x",
                )
                assert response.status_code == 302
                assert response.headers["location"] == location
            finally:
                await client.aclose()

    asyncio.run(run())


def test_proxy_forwards_and_records_redirect_response(monkeypatch, tmp_path):
    """网关应把上游 302（含 Location）原样转发并写入请求记录。"""
    location = "https://example.com/next"

    def handler(request):
        return httpx.Response(302, headers={"location": location}, content=b"")

    record_path = tmp_path / "requests.jsonl"
    monkeypatch.setattr(proxy, "state", {
        "config": GatewayConfig(
            mode="observe",
            upstreams={"dvwa": "http://127.0.0.1:18081"},
            default_upstream="http://127.0.0.1:18081",
            record_path=str(record_path),
        ),
        "detector": RulesDetector(),
        "client": proxy._build_upstream_client(transport=httpx.MockTransport(handler)),
        "record_path": record_path,
    })
    client = TestClient(proxy.app)
    response = client.get(
        "/vulnerabilities/open_redirect/source/low.php?redirect=x",
        headers={"host": "dvwa.lab.local"}, follow_redirects=False,
    )
    assert response.status_code == 302
    assert response.headers["location"] == location
    recorded = [json.loads(line) for line in record_path.read_text(encoding="utf-8").splitlines()]
    assert recorded[-1]["response"]["status"] == 302
    assert recorded[-1]["response"]["headers"]["location"] == location
