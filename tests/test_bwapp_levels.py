"""测试 bWAPP 安全等级配置、本地静态资源路由与网关上游失败处理。"""
from __future__ import annotations

import json

import httpx
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from dashboard import server
from gateway import proxy
from gateway.config import GatewayConfig
from gateway.detector import RulesDetector


def test_bwapp_profile_selects_level_session_and_defaults_to_low():
    profile = server._profile("bwapp", "medium")
    assert profile["security_level"] == "medium"
    assert profile["session"] == "labs/bwapp/session-medium.json"
    assert profile["path"] == "/sqli_1.php"
    assert profile["truth_log"] == "labs/bwapp/gt/general.log"
    assert server._profile("bwapp")["security_level"] == "low"


def test_bwapp_rejects_unknown_level():
    with pytest.raises(HTTPException) as exc:
        server._profile("bwapp", "impossible")
    assert exc.value.status_code == 400


def test_lab_asset_serves_whitelisted_static_and_blocks_source(monkeypatch, tmp_path):
    app_dir = tmp_path / "labs" / "bwapp" / "app"
    (app_dir / "stylesheets").mkdir(parents=True)
    (app_dir / "stylesheets" / "stylesheet.css").write_text("body{}", encoding="utf-8")
    (app_dir / "sqli_1.php").write_text("<?php echo 1;", encoding="utf-8")
    monkeypatch.setattr(server, "ROOT", tmp_path)
    client = TestClient(server.app)
    ok = client.get("/api/lab-assets/bwapp/stylesheets/stylesheet.css")
    assert ok.status_code == 200
    assert ok.text == "body{}"
    assert ok.headers["cache-control"].startswith("public")
    assert client.get("/api/lab-assets/bwapp/sqli_1.php").status_code == 404
    assert client.get("/api/lab-assets/bwapp/../sqli_1.php").status_code == 404
    assert client.get("/api/lab-assets/unknown/stylesheets/stylesheet.css").status_code == 404


class _FailingUpstream:
    async def request(self, method, url, headers=None, content=None):
        raise httpx.ConnectError("All connection attempts failed")


def test_proxy_returns_502_and_records_error_when_upstream_unreachable(monkeypatch, tmp_path):
    record_path = tmp_path / "requests.jsonl"
    monkeypatch.setattr(proxy, "state", {
        "config": GatewayConfig(
            mode="observe",
            upstreams={"bwapp": "http://127.0.0.1:18084"},
            default_upstream="http://127.0.0.1:18084",
            record_path=str(record_path),
        ),
        "detector": RulesDetector(),
        "client": _FailingUpstream(),
        "record_path": record_path,
    })
    client = TestClient(proxy.app)
    response = client.get("/sqli_1.php?title=Iron", headers={"host": "bwapp.lab.local"})
    assert response.status_code == 502
    record = json.loads(record_path.read_text(encoding="utf-8").strip().splitlines()[-1])
    assert "上游请求失败" in record["error"]
