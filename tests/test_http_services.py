# 测试模块：多 HTTP 检测服务管理与网关无重启热切换。
# 覆盖：
#   1. DetectorRuntime 在设置文件变化时从规则检测器切换到 HTTP 服务、在多个 HTTP 服务间切换；
#   2. 编辑 config/models.json 中当前服务的地址后自动重建检测器；
#   3. gateway.proxy._refresh_state 把热加载结果同步到网关状态；
#   4. 控制台 /api/detector/services 新增、更新、删除 HTTP 服务及错误校验；
#   5. _wait_gateways_applied 等待在线网关热加载到目标配置。
from __future__ import annotations

import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from dashboard import server
from gateway import proxy
from gateway.config import GatewayConfig
from gateway.detector import settings as detector_settings
from gateway.detector.base import Candidate, NormalizedRequest
from gateway.detector.hot import DetectorRuntime
from gateway.detector.profiles import load_catalog, save_catalog


class _V1Server:
    """轻量 http-v1 检测服务，返回固定分数与版本。"""

    def __init__(self, score: float, version: str = "demo-v1"):
        state = {"score": score, "version": version}

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                return None

            def _send(self, status: int, payload: dict):
                body = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                if self.path == "/health":
                    self._send(200, {"protocol_version": 1, "ready": True,
                                     "model_version": state["version"], "service_name": "demo"})
                else:
                    self._send(404, {"error": "not found"})

            def do_POST(self):
                size = int(self.headers.get("content-length", "0"))
                self.rfile.read(size)
                self._send(200, {"protocol_version": 1, "request_id": "r-test",
                                 "score": state["score"], "model_version": state["version"],
                                 "hits": [], "evidence": {}})

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()


def _request() -> NormalizedRequest:
    return NormalizedRequest(
        request_id="r-test", campaign_id="c-test", lab_id="test", method="GET", host="lab",
        path="/login", query={}, headers={}, body=b"",
        candidates=[Candidate(location="query", name="q", raw="1' OR '1'='1",
                              decoded="1' OR '1'='1", skeleton="1' OR '1'='1")],
        client_ip="127.0.0.1", timestamp="2026-12-18T00:00:00+00:00",
    )


def _profile(profile_id: str, name: str, base_url: str) -> dict:
    return {
        "id": profile_id, "name": name, "base_url": base_url,
        "timeout_s": 2.0, "expected_model_version": "demo-v1", "on_error": "allow",
        "attack_types": ["sqli"],
    }


def test_runtime_hot_switches_between_http_services(tmp_path):
    """不重建网关进程即可在规则检测器与多个 HTTP 服务之间切换并跟随服务地址修改。"""
    with _V1Server(0.1) as first, _V1Server(0.9) as second, _V1Server(0.35) as third:
        models = tmp_path / "config" / "models.json"
        save_catalog(models, [
            _profile("svc-a", "Service A", first.base_url),
            _profile("svc-b", "Service B", second.base_url),
        ], "svc-a")
        settings_file = tmp_path / ".local" / "detector.json"
        detector_settings.save_settings(settings_file, {
            "detector": "rules", "mode": "observe", "threshold": 0.5,
            "model_id": "",
        })
        runtime = DetectorRuntime(GatewayConfig(detector="rules", mode="observe", threshold=0.5), root=tmp_path)
        try:
            assert runtime.profile is None

            # 切换到 A：不重启 runtime，下一次 sync 即生效
            detector_settings.save_settings(settings_file, {
                "detector": "model", "mode": "observe", "threshold": 0.5,
                "model_id": "svc-a",
            })
            assert runtime.sync() is True
            assert runtime.profile["id"] == "svc-a"
            result = runtime.detector.detect(_request())
            assert result.label == "benign" and result.score == 0.1 and result.detector_id == "svc-a"
            # 配置未变化时不重复重建
            assert runtime.sync() is False

            # 切换到 B
            detector_settings.save_settings(settings_file, {
                "detector": "model", "mode": "observe", "threshold": 0.5,
                "model_id": "svc-b",
            })
            assert runtime.sync() is True
            assert runtime.profile["id"] == "svc-b"
            result = runtime.detector.detect(_request())
            assert result.label == "sqli" and result.score == 0.9 and result.detector_id == "svc-b"

            # 仅修改模型清单中 B 的服务地址，运行时自动跟随重建
            save_catalog(models, [
                _profile("svc-a", "Service A", first.base_url),
                _profile("svc-b", "Service B", third.base_url),
            ], "svc-a")
            assert runtime.sync() is True
            assert runtime.profile["base_url"] == third.base_url
            result = runtime.detector.detect(_request())
            assert result.score == 0.35 and result.detector_id == "svc-b"
        finally:
            runtime.close()


def test_proxy_refresh_state_applies_hot_reload(tmp_path, monkeypatch):
    """proxy._refresh_state 会把设置文件变化同步到全局 state。"""
    models = tmp_path / "config" / "models.json"
    save_catalog(models, [], "")
    settings_file = tmp_path / ".local" / "detector.json"
    detector_settings.save_settings(settings_file, {
        "detector": "rules", "mode": "observe", "threshold": 0.5,
        "model_id": "",
    })
    runtime = DetectorRuntime(GatewayConfig(detector="rules", mode="observe", threshold=0.5), root=tmp_path)
    try:
        monkeypatch.setattr(proxy, "state", {
            "config": runtime.config, "detector": runtime.detector, "runtime": runtime,
            "model_profile": runtime.profile, "model_error": runtime.error,
        })
        detector_settings.save_settings(settings_file, {
            "detector": "rules", "mode": "block", "threshold": 0.8,
            "model_id": "",
        })
        proxy._refresh_state()
        assert proxy.state["config"].mode == "block"
        assert proxy.state["config"].threshold == 0.8
        health = asyncio.run(proxy.health())
        assert health["mode"] == "block"
        assert health["threshold"] == 0.8
        assert health["hot_reload"] is True
    finally:
        runtime.close()


def _write_models(tmp_path: Path, profiles=None, default="demo") -> Path:
    path = tmp_path / "models.json"
    path.write_text(json.dumps({
        "schema_version": 1,
        "default_profile": default,
        "profiles": profiles if profiles is not None else [_profile("demo", "Demo", "http://127.0.0.1:9000")],
    }), encoding="utf-8")
    return path


def _client_setup(tmp_path, monkeypatch, profiles=None):
    models = _write_models(tmp_path, profiles)
    monkeypatch.setattr(server, "profiles_path", lambda: models)
    monkeypatch.setattr(server, "DETECTOR_CONFIG_PATH", tmp_path / "detector.json")
    monkeypatch.setattr(server.flag_manager, "running", lambda: False)
    return TestClient(server.app), models


def test_service_crud_endpoints_update_catalog(tmp_path, monkeypatch):
    """控制台只需填写服务地址即可新增多个 HTTP 服务，并支持更新与删除。"""
    client, models = _client_setup(tmp_path, monkeypatch)
    created = client.post("/api/detector/services", json={
        "base_url": " http://10.0.0.5:8091/ ", "name": "Remote A",
        "attack_types": ["sqli"],
    })
    assert created.status_code == 200
    profile = created.json()["profile"]
    assert profile["id"] == "http-10.0.0.5-8091"
    assert profile["base_url"] == "http://10.0.0.5:8091"
    assert set(profile) == {
        "id", "name", "description", "base_url", "timeout_s", "expected_model_version", "on_error",
        "attack_types",
    }
    assert profile["attack_types"] == ["sqli"]

    # 名称留空时按地址生成展示名
    second = client.post("/api/detector/services", json={
        "base_url": "http://10.0.0.6:8091", "attack_types": ["xss"],
    })
    assert second.status_code == 200
    assert second.json()["profile"]["name"].startswith("HTTP · 10.0.0.6:8091")

    profiles, _default, _ = load_catalog(models)
    assert [item["id"] for item in profiles] == [
        "demo", "http-10.0.0.5-8091", "http-10.0.0.6-8091",
    ]

    # 重复地址被拒绝
    duplicate = client.post("/api/detector/services", json={"base_url": "http://10.0.0.5:8091"})
    assert duplicate.status_code == 422

    # 更新名称与地址
    updated = client.post("/api/detector/services", json={
        "id": "http-10.0.0.5-8091", "base_url": "http://10.0.0.7:8091", "name": "Remote B",
    })
    assert updated.status_code == 200
    assert updated.json()["profile"]["base_url"] == "http://10.0.0.7:8091"
    assert updated.json()["profile"]["name"] == "Remote B"

    # 正在使用的服务不允许删除
    server._write_detector_settings({
        "detector": "model", "mode": "block", "threshold": 0.5,
        "model_id": "http-10.0.0.5-8091",
    })
    refused = client.delete("/api/detector/services/http-10.0.0.5-8091")
    assert refused.status_code == 409

    # 未被使用的服务可以删除
    removed = client.delete("/api/detector/services/http-10.0.0.6-8091")
    assert removed.status_code == 200
    profiles, _default, _ = load_catalog(models)
    assert "http-10.0.0.6-8091" not in {item["id"] for item in profiles}

    # 引用不存在服务返回 404
    assert client.delete("/api/detector/services/missing").status_code == 404


def test_wait_gateways_applied_polls_until_matched(monkeypatch):
    """_wait_gateways_applied 轮询在线网关，全部匹配后返回；超时抛错。"""
    settings = {"detector": "rules", "mode": "block", "threshold": 0.7, "model_id": ""}
    pending = {"ok": True, "detector": "rules", "mode": "observe", "threshold": 0.7, "upstreams": {"x": "y"}}
    matched = {"ok": True, "detector": "rules", "mode": "block", "threshold": 0.7, "upstreams": {"x": "y"}}
    responses = [{"lab": pending}, {"lab": pending}, {"lab": matched}]
    calls = []

    def fake_states():
        calls.append(True)
        return responses.pop(0) if len(responses) > 1 else responses[0]

    monkeypatch.setattr(server, "_all_gateway_states", fake_states)
    monkeypatch.setattr(server.time, "sleep", lambda _seconds: None)
    assert server._wait_gateways_applied(settings, timeout=1.0) == {"lab": matched}
    assert len(calls) == 3

    # 没有任何在线网关时直接成功返回（配置已写入，网关启动后会按设置读取）
    monkeypatch.setattr(server, "_all_gateway_states", lambda: {})
    assert server._wait_gateways_applied(settings, timeout=0.0) == {}

    monkeypatch.setattr(server, "_all_gateway_states", lambda: {"lab": pending})
    monkeypatch.setattr(server.time, "monotonic", lambda: 100.0)
    with pytest.raises(RuntimeError, match="热加载新配置"):
        server._wait_gateways_applied(settings, timeout=0.0)
