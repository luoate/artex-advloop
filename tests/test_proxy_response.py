"""测试网关转发响应头处理：httpx 已解压上游响应体，转发时必须去掉 content-encoding。"""
from __future__ import annotations

import gzip

import httpx
from fastapi.testclient import TestClient

from gateway import proxy
from gateway.config import GatewayConfig
from gateway.detector import RulesDetector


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
