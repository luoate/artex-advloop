"""测试 capture_baseline 生成的端点键包含 extra_params 字段，与运行时记录的端点键一致。"""
from __future__ import annotations

from datetime import timedelta

from loop import orchestrator


class _FakeResponse:
    status_code = 200
    headers = {"x-gt-request-id": "r-base"}
    elapsed = timedelta(milliseconds=12)


class _FakeClient:
    def __init__(self, *args, **kwargs):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def request(self, method, url, **kwargs):
        self.request_args = (method, url, kwargs)
        return _FakeResponse()


class _Provider:
    def __init__(self):
        self.keys: list[str] = []

    def capture_baseline(self, key, request_id, **kwargs):
        self.keys.append(key)
        return "SELECT 1"


def test_capture_baseline_key_includes_extra_params(monkeypatch):
    monkeypatch.setattr(orchestrator.httpx, "Client", _FakeClient)
    provider = _Provider()
    result = orchestrator.capture_baseline(
        "http://127.0.0.1:8084",
        "bwapp",
        method="GET",
        path="/sqli_1.php",
        param="title",
        benign="Iron",
        provider=provider,
        extra_params={"action": "search"},
    )
    assert result["key"] == "bwapp|GET|/sqli_1.php|action,title"
    assert provider.keys == ["bwapp|GET|/sqli_1.php|action,title"]


def test_capture_baseline_key_without_extra_params(monkeypatch):
    monkeypatch.setattr(orchestrator.httpx, "Client", _FakeClient)
    provider = _Provider()
    result = orchestrator.capture_baseline(
        "http://127.0.0.1:8080",
        "sqli-labs",
        method="GET",
        path="/Less-1/",
        param="id",
        benign="1",
        provider=provider,
    )
    assert result["key"] == "sqli-labs|GET|/Less-1/|id"
