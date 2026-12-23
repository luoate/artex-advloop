# Phase 4 测试：网关一次评估多个攻击类型、模型 profile 多类型声明与多标签 scores 输出。
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from dashboard import read_views, review, server
from gateway import proxy
from gateway.config import GatewayConfig
from gateway.detector import ModelDetector, RulesDetector, create_detector, probe_profile
from gateway.detector.base import DetectionResult
from gateway.detector.profiles import ModelProfileError, load_catalog, save_catalog
from gateway.normalize import normalize_request


def _request(query=None):
    return normalize_request(
        request_id="r-p4", campaign_id="c-p4", lab_id="dvwa", method="GET",
        host="dvwa.lab.local", path="/", query=query or {}, headers={}, body=b"",
        client_ip="127.0.0.1", timestamp="2026-12-23T00:00:00+00:00",
    )


def _write_models(tmp_path: Path, profiles, default="multi") -> Path:
    path = tmp_path / "models.json"
    path.write_text(json.dumps({
        "schema_version": 1,
        "default_profile": default,
        "profiles": profiles,
    }), encoding="utf-8")
    return path


def _profile(base_url: str, attack_types: list[str]) -> dict:
    return {
        "id": "multi", "name": "Multi", "base_url": base_url,
        "timeout_s": 2.0, "expected_model_version": "multi-v1",
        "on_error": "allow", "attack_types": attack_types,
    }


class _MultiServer:
    """返回固定多类型 scores 的 http-v1 检测服务。"""

    def __init__(self, scores: dict, version: str = "multi-v1"):
        state = {"scores": scores, "version": version}
        self.state = state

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
                                     "model_version": state["version"],
                                     "service_name": "multi"})
                else:
                    self._send(404, {"error": "not found"})

            def do_POST(self):
                size = int(self.headers.get("content-length", "0"))
                self.rfile.read(size)
                self._send(200, {
                    "protocol_version": 1, "request_id": "r-p4",
                    "model_version": state["version"],
                    "scores": state["scores"],
                    "hits": ["multi_hit"], "evidence": {"multi": True},
                })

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


def test_rules_detector_scores_all_enabled_attack_types():
    detector = RulesDetector()
    result = detector.detect(_request({
        "id": ["1' OR 1=1--"],
        "name": ["<script>alert(1)</script>"],
    }), attack_types=("sqli", "xss"))
    assert result.attack_type == "sqli"
    assert result.label == "sqli"
    assert result.scores["sqli"] >= 0.9
    assert result.scores["xss"] >= 0.9
    assert set(result.scores) == {"sqli", "xss"}


def test_profile_attack_types_validation(tmp_path):
    profiles, default, _ = load_catalog(_write_models(tmp_path, [
        _profile("http://127.0.0.1:9000", ["sqli", "xss"]),
    ]))
    assert default == "multi"
    assert profiles[0]["attack_types"] == ["sqli", "xss"]

    for bad in ("sqli", [], ["unknown"], ["sqli", "sqli"], None):
        profile = _profile("http://127.0.0.1:9000", bad)
        with pytest.raises(ModelProfileError):
            load_catalog(_write_models(tmp_path, [profile]))

    saved, _, _ = save_catalog(
        tmp_path / "saved.json",
        [{"id": "multi", "name": "Multi", "base_url": "http://127.0.0.1:9000",
          "attack_types": ["sqli", "xss"]}],
    )
    assert saved[0]["attack_types"] == ["sqli", "xss"]


def test_http_v1_multi_label_scores_and_probe():
    with _MultiServer({"sqli": 0.2, "xss": 0.9}) as service:
        profile = _profile(service.base_url, ["sqli", "xss"])
        probe = probe_profile(profile, threshold=0.5)
        assert probe["ready"] is True
        assert probe["inference"]["label"] == "xss"
        assert probe["inference"]["scores"] == {"sqli": 0.2, "xss": 0.9}

        detector = create_detector(profile, threshold=0.5)
        result = detector.detect(_request())
        assert result.attack_type == "xss" and result.label == "xss"
        assert result.scores == {"sqli": 0.2, "xss": 0.9}

        # 只启用 sqli 时同一份多类型输出仍可正确选择主判定
        only_sqli = detector.detect(_request(), attack_types=("sqli",))
        assert only_sqli.attack_type == "sqli"
        assert only_sqli.label == "benign"
        assert only_sqli.scores == {"sqli": 0.2}


def test_http_v1_multi_label_requires_all_declared_scores():
    with _MultiServer({"sqli": 0.2}) as service:
        probe = probe_profile(_profile(service.base_url, ["sqli", "xss"]), threshold=0.5)
        assert probe["ready"] is False
        assert probe["stage"] == "contract"


def test_model_detector_falls_back_to_rules_for_unsupported_types():
    with _MultiServer({"sqli": 0.1}) as service:
        profile = _profile(service.base_url, ["sqli"])
        detector = ModelDetector(profile, __import__(
            "gateway.detector.adapters.http_v1", fromlist=["HttpV1Adapter"],
        ).HttpV1Adapter, threshold=0.5)
        result = detector.detect(
            _request({"name": ["<script>alert(1)</script>"]}),
            attack_types=("sqli", "xss"),
        )
        assert result.attack_type == "xss" and result.label == "xss"
        assert result.scores["sqli"] == 0.1
        assert result.scores["xss"] >= 0.9
        assert "xss_script_tag" in result.hits


class _EchoUpstream:
    async def request(self, method, url, headers=None, content=None):
        return httpx.Response(200, content=b"ok")


class _ScoredDetector:
    name = "scored"

    def __init__(self, scores: dict):
        primary = max(scores, key=scores.get)
        self.result = DetectionResult(
            label=primary if scores[primary] >= 0.5 else "benign",
            score=scores[primary], scores=dict(scores),
            attack_type=primary, detector_name="scored", detector_version="v0",
        )

    def detect(self, req):
        return self.result


def test_proxy_blocks_when_any_enabled_type_is_positive(monkeypatch, tmp_path):
    record_path = tmp_path / "requests.jsonl"
    monkeypatch.setattr(proxy, "state", {
        "config": GatewayConfig(
            mode="block", threshold=0.5, attack_types=("sqli", "xss"),
            upstreams={"dvwa": "http://127.0.0.1:18081"},
            default_upstream="http://127.0.0.1:18081",
            record_path=str(record_path), lab_id="dvwa",
        ),
        "detector": _ScoredDetector({"sqli": 0.1, "xss": 0.8}),
        "client": _EchoUpstream(),
        "record_path": record_path,
    })
    client = TestClient(proxy.app)
    blocked = client.get("/vulnerabilities/xss_r/?name=x", headers={"host": "dvwa.lab.local"})
    assert blocked.status_code == 403
    assert blocked.json()["reason"] == "xss"
    assert blocked.headers["x-gt-scores"] == "sqli=0.1000,xss=0.8000"
    row = json.loads(record_path.read_text(encoding="utf-8").splitlines()[0])
    assert row["detection"]["scores"] == {"sqli": 0.1, "xss": 0.8}


def test_scores_flow_through_sample_summary_review_and_archive(tmp_path):
    sample = {
        "campaign_id": "c-p4", "lab_id": "dvwa", "request_id": "r-1",
        "attack_type": "xss", "request_label": "xss", "label_source": "human_review",
        "label_version": "1", "gateway_action": "forwarded",
        "prediction": {"label": "xss", "score": 0.8, "attack_type": "xss",
                       "scores": {"sqli": 0.1, "xss": 0.8}},
        "labels": {"attack_type": "xss", "is_attack": True},
    }
    summary = read_views.sample_summary(sample, {"/"})
    assert summary["prediction"]["scores"] == {"sqli": 0.1, "xss": 0.8}

    row = review._review_row(sample, frozenset({"/"}))
    assert row["prediction"]["scores"] == {"sqli": 0.1, "xss": 0.8}

    live = server._live_request_view({
        "request_id": "r-2", "campaign_id": "c-p4", "lab_id": "dvwa",
        "method": "GET", "url": "http://dvwa/", "path": "/", "query": {"q": ["x"]},
        "headers": {}, "body_b64": "",
        "detection": {
            "label": "xss", "attack_type": "xss", "score": 0.8,
            "scores": {"sqli": 0.1, "xss": 0.8},
            "detector_name": "rules", "detector_version": "v0",
        },
    })
    assert live["detection"]["scores"] == {"sqli": 0.1, "xss": 0.8}
