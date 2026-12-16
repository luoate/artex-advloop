from __future__ import annotations

import json
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from gateway.detector.adapters import create_detector, probe_profile
from gateway.detector.base import Candidate, NormalizedRequest
from gateway.detector.profiles import ROOT
from gateway.detector.runtime import runtime_status, start_profile, stop_profile


def _request(candidate_text: str = "1' OR '1'='1") -> NormalizedRequest:
    return NormalizedRequest(
        request_id="r-test", campaign_id="c-test", lab_id="test", method="GET", host="lab",
        path="/login", query={}, headers={}, body=b"",
        candidates=[Candidate(location="query", name="q", raw=candidate_text,
                              decoded=candidate_text, skeleton=candidate_text)],
        client_ip="127.0.0.1", timestamp="2026-12-16T00:00:00+00:00",
    )


class _Server:
    def __init__(self, handler):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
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


def _v1_handler(state: dict):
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
                self._send(200, {"ready": True, "model_version": state.get("health_version", "demo-v1"),
                                 "encoder": "tiny", "feature_dimensions": 4, "artifact_sha256": "ignored"})
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self):
            size = int(self.headers.get("content-length", "0"))
            self.rfile.read(size)
            if state.get("fail"):
                self._send(500, {"error": "boom"})
                return
            if state.get("invalid"):
                self._send(200, {"label": "maybe", "score": 5})
                return
            self._send(200, {"label": "benign", "score": state.get("score", 0.1),
                             "hits": ["v1"], "evidence": {"v1": True},
                             "model_version": state.get("version", "demo-v1")})

    return Handler


def _profile(base_url: str, **extra) -> dict:
    return {
        "id": "demo", "name": "Demo", "adapter": "http-v1", "base_url": base_url,
        "timeout_s": 2.0, "expected_model_version": extra.pop("expected_model_version", "demo-v1"),
        "on_error": extra.pop("on_error", "allow"), "options": {}, "runtime": {"kind": "external"},
        **extra,
    }


def test_http_v1_probe_and_thresholding():
    state = {"score": 0.8}
    with _Server(_v1_handler(state)) as server:
        profile = _profile(server.base_url)
        probe = probe_profile(profile, threshold=0.5)
        assert probe["ready"] is True
        assert probe["inference"]["label"] == "sqli"
        assert probe["health"]["feature_dimensions"] == 4

        detector = create_detector(profile, threshold=0.5)
        result = detector.detect(_request())
        assert result.label == "sqli" and result.score == 0.8
        assert result.detector_id == "demo" and result.detector_version == "demo-v1"

        state["score"] = 0.2
        assert detector.detect(_request()).label == "benign"


def test_http_v1_version_mismatch_uses_error_policy():
    state = {"score": 0.9, "version": "other-v9"}
    with _Server(_v1_handler(state)) as server:
        probe = probe_profile(_profile(server.base_url), threshold=0.5)
        assert probe["ready"] is False and probe["stage"] == "version"

        allow = create_detector(_profile(server.base_url, on_error="allow"), threshold=0.5).detect(_request())
        assert allow.label == "benign"
        assert allow.evidence["model_error"]["stage"] == "version"

        block = create_detector(_profile(server.base_url, on_error="block"), threshold=0.5).detect(_request())
        assert block.label == "sqli" and block.hits == ["model_error"]


def test_http_v1_service_error_and_bad_contract():
    state = {"fail": True}
    with _Server(_v1_handler(state)) as server:
        profile = _profile(server.base_url, on_error="allow")
        result = create_detector(profile, threshold=0.5).detect(_request())
        assert result.label == "benign"
        assert "HTTP 500" in result.evidence["model_error"]["message"]
        state.update(fail=False, invalid=True)
        probe = probe_profile(profile, threshold=0.5)
        assert probe["ready"] is False and probe["stage"] == "contract"


def test_http_json_adapter_uses_configured_paths():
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
            if self.path == "/ping":
                self._send(200, {"status": "ok"})
            else:
                self._send(404, {})

        def do_POST(self):
            size = int(self.headers.get("content-length", "0"))
            body = json.loads(self.rfile.read(size))
            assert self.path == "/predict"
            assert isinstance(body.get("inputs"), list) and body["inputs"]
            self._send(200, {"result": {"probability": 0.73}, "model": "json-v1"})

    with _Server(Handler) as server:
        profile = {
            "id": "json-demo", "name": "JSON demo", "adapter": "http-json",
            "base_url": server.base_url, "timeout_s": 2.0, "expected_model_version": "json-v1",
            "on_error": "allow",
            "options": {
                "health_path": "/ping",
                "health_ready_path": "",
                "detect_path": "/predict",
                "request_shape": "texts",
                "request_key": "inputs",
                "score_path": "result.probability",
                "version_path": "model",
            },
            "runtime": {"kind": "external"},
        }
        probe = probe_profile(profile, threshold=0.5)
        assert probe["ready"] is True, probe
        assert probe["inference"]["label"] == "sqli"
        result = create_detector(profile, threshold=0.5).detect(_request())
        assert result.label == "sqli" and result.score == 0.73
        assert result.detector_id == "json-demo" and result.detector_version == "json-v1"


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def test_command_runtime_start_status_and_stop(tmp_path):
    port = _free_port()
    script = tmp_path / "mini_model.py"
    script.write_text(
        "import json, sys\n"
        "from http.server import BaseHTTPRequestHandler, HTTPServer\n"
        "class H(BaseHTTPRequestHandler):\n"
        "    def log_message(self, *a): pass\n"
        "    def _send(self, obj):\n"
        "        b = json.dumps(obj).encode()\n"
        "        self.send_response(200); self.send_header('content-type', 'application/json')\n"
        "        self.send_header('content-length', str(len(b))); self.end_headers(); self.wfile.write(b)\n"
        "    def do_GET(self): self._send({'ready': True, 'model_version': 'mini-v1'})\n"
        "    def do_POST(self):\n"
        "        n = int(self.headers.get('content-length', '0')); self.rfile.read(n)\n"
        "        self._send({'label': 'benign', 'score': 0.1, 'model_version': 'mini-v1'})\n"
        "HTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()\n",
        encoding="utf-8",
    )
    profile = {
        "id": "mini", "name": "Mini", "adapter": "http-v1", "base_url": f"http://127.0.0.1:{port}",
        "timeout_s": 2.0, "expected_model_version": "mini-v1", "on_error": "allow", "options": {},
        "runtime": {
            "kind": "command",
            "working_dir": "{root}",
            "command": [sys.executable, "{root}/mini_model.py", str(port)],
            "env": {"MINI_FLAG": "1"},
            "health_timeout_s": 20,
        },
    }
    root = tmp_path / "root"
    root.mkdir()
    (root / "mini_model.py").write_text(script.read_text(encoding="utf-8"), encoding="utf-8")
    try:
        outcome = start_profile(profile, root, threshold=0.5)
        assert outcome["ready"] is True, outcome
        assert outcome["started"] is True
        status = runtime_status(profile, root)
        assert status["running"] is True and status["pid"] == outcome["pid"]
        stopped = stop_profile(profile, root)
        assert stopped["stopped"] is True
        assert runtime_status(profile, root)["running"] is False
    finally:
        stop_profile(profile, root)


def test_external_runtime_start_does_not_spawn(tmp_path):
    state = {"score": 0.1}
    profile_template = _profile
    with _Server(_v1_handler(state)) as server:
        profile = profile_template(server.base_url)
        outcome = start_profile(profile, tmp_path, threshold=0.5)
        assert outcome["ready"] is True and outcome["started"] is False
        status = runtime_status(profile, tmp_path)
        assert status["running"] is False and status["kind"] == "external"
        stopped = stop_profile(profile, tmp_path)
        assert stopped["stopped"] is False
