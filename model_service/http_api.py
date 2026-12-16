"""Shared HTTP API for local model services in ``model_service``.

Each service module only provides an inference backend with two methods:
``health() -> dict`` and ``detect(body: dict) -> dict``; this module serves the
``http-v1`` protocol (``GET /health`` and ``POST /v1/detect``) around it.
"""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY_BYTES = 2 * 1024 * 1024


class Handler(BaseHTTPRequestHandler):
    server_version = "ArtexModelService/1"

    def _send(self, status: int, data: dict) -> None:
        encoded = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("content-type", "application/json; charset=utf-8")
        self.send_header("content-length", str(len(encoded)))
        self.send_header("cache-control", "no-store")
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self) -> None:
        if self.path != "/health":
            self._send(404, {"error": "not found"})
            return
        inference = self.server.inference  # type: ignore[attr-defined]
        self._send(200, {"ready": True, **inference.health()})

    def do_POST(self) -> None:
        if self.path != "/v1/detect":
            self._send(404, {"error": "not found"})
            return
        try:
            size = int(self.headers.get("content-length", "0"))
            if size <= 0 or size > MAX_BODY_BYTES:
                raise ValueError("request body size is invalid")
            body = json.loads(self.rfile.read(size))
            if not isinstance(body, dict):
                raise ValueError("request body must be a JSON object")
            inference = self.server.inference  # type: ignore[attr-defined]
            self._send(200, inference.detect(body))
        except (ValueError, json.JSONDecodeError) as exc:
            self._send(400, {"error": str(exc)})
        except Exception as exc:  # noqa: BLE001 - keep gateway response actionable
            self._send(500, {"error": f"model inference failed: {type(exc).__name__}"})

    def log_message(self, format: str, *args) -> None:
        print("[model-service] " + format % args, flush=True)


def run_service(inference, *, host: str = "127.0.0.1", port: int = 8091) -> None:
    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    server.inference = inference  # type: ignore[attr-defined]
    version = inference.health().get("model_version", "unknown")
    print(f"{version} ready at http://{host}:{port}", flush=True)
    server.serve_forever()
