"""OAST（Out-of-Band Application Security Testing）回调收集器。

平台自建的本地 HTTP 回调服务：为每次请求登记唯一 token（gt_<nonce>），
靶场发起 SSRF/XXE/命令外带时请求 `/oast/<token>`，收集器记录回调时间、
来源 IP、路径、方法与 token；真值验证器按 request_id 或 token 查询回调。
"""
from __future__ import annotations

import json
import os
import re
import threading
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from groundtruth.xss import extract_markers

DEFAULT_OAST_HOST = "0.0.0.0"
DEFAULT_OAST_PORT = 8099
DEFAULT_OAST_LOG = Path(__file__).resolve().parents[1] / ".local" / "oast-callbacks.jsonl"
_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_])gt_[A-Za-z0-9_-]{4,}(?![A-Za-z0-9_])", re.IGNORECASE)


def oast_base_url() -> str:
    """返回写入载荷回调 URL 的基础地址（可用 ARTEX_OAST_BASE_URL 覆盖）。"""
    return os.getenv("ARTEX_OAST_BASE_URL", "http://host.docker.internal:8099").rstrip("/")


def new_token() -> str:
    """生成新的 gt_<随机串> 回调 token。"""
    return "gt_oast_" + uuid.uuid4().hex[:10]


def extract_tokens(value: str) -> list[str]:
    """提取文本中的所有 token（保持顺序去重）。"""
    if not isinstance(value, str) or not value:
        return []
    seen: set[str] = set()
    tokens: list[str] = []
    for match in _TOKEN_RE.finditer(value):
        token = match.group(0)
        if token not in seen:
            seen.add(token)
            tokens.append(token)
    return tokens


class OastCollector:
    """线程安全的 OAST 回调记录与查询器。"""

    def __init__(self, log_path: str | os.PathLike | None = None):
        self.log_path = str(log_path) if log_path else ""
        self._lock = threading.RLock()
        self._records: dict[str, list[dict]] = {}
        self._request_tokens: dict[str, list[str]] = {}
        self._token_requests: dict[str, str] = {}
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def clear(self) -> None:
        """清空内存中的回调与登记关系（不删除日志文件）。"""
        with self._lock:
            self._records.clear()
            self._request_tokens.clear()
            self._token_requests.clear()

    def register(self, request_id: str, token: str = "") -> str:
        """登记 request_id 与 token 的对应关系，返回实际使用的 token。"""
        token = token or new_token()
        with self._lock:
            if request_id:
                tokens = self._request_tokens.setdefault(request_id, [])
                if token not in tokens:
                    tokens.append(token)
                self._token_requests.setdefault(token, request_id)
        return token

    def _append_record(self, record: dict) -> None:
        if not self.log_path:
            return
        try:
            path = Path(self.log_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")
        except OSError:
            pass

    def record_callback(
        self,
        token: str = "",
        *,
        path: str = "",
        method: str = "GET",
        source_ip: str = "",
        query: str = "",
        headers: dict | None = None,
        request_id: str = "",
        timestamp: str | None = None,
    ) -> dict | None:
        """记录一次回调；从 token/路径/查询串中解析 gt_ 标记。"""
        candidates = extract_tokens(token)
        for value in (path, query):
            for item in extract_tokens(value):
                if item not in candidates:
                    candidates.append(item)
        if token and not candidates:
            candidates = [token]
        if not candidates:
            return None
        now = timestamp or datetime.now(timezone.utc).isoformat()
        primary: dict | None = None
        with self._lock:
            for item in candidates:
                rec = {
                    "token": item,
                    "request_id": request_id or self._token_requests.get(item, ""),
                    "path": path,
                    "method": method.upper(),
                    "source_ip": source_ip,
                    "query": query,
                    "timestamp": now,
                    "headers": dict(headers or {}),
                }
                self._records.setdefault(item, []).append(rec)
                if primary is None:
                    primary = rec
                self._append_record(rec)
        return primary

    def handle_http(
        self,
        method: str,
        path: str,
        query: str = "",
        *,
        source_ip: str = "",
        headers: dict | None = None,
    ) -> tuple[int, dict]:
        """处理一次 OAST HTTP 回调，返回 (状态码, 响应字典)。"""
        parsed = urlsplit(path)
        tokens = extract_tokens(parsed.path)
        if not tokens and query:
            params = parse_qs(query)
            for values in params.values():
                for value in values:
                    tokens.extend(extract_tokens(value))
            if not tokens:
                raw_token = (params.get("token") or [""])[0]
                if raw_token:
                    tokens = [raw_token]
        if not tokens:
            return 404, {"ok": False, "error": "missing token"}
        for token in tokens:
            self.record_callback(
                token,
                path=parsed.path,
                method=method,
                source_ip=source_ip,
                query=query,
                headers=headers,
            )
        return 200, {"ok": True, "token": tokens[0]}

    def lookup(self, request_id: str = "", tokens: list[str] | None = None) -> list[dict]:
        """按 request_id 与/或候选 token 查询回调记录。"""
        wanted: list[str] = []
        with self._lock:
            if request_id:
                wanted.extend(self._request_tokens.get(request_id, []))
            for token in tokens or []:
                if token and token not in wanted:
                    wanted.append(token)
            records: list[dict] = []
            seen: set[tuple] = set()
            for token in wanted:
                for rec in self._records.get(token, []):
                    key = (rec.get("token"), rec.get("timestamp"), rec.get("path"), rec.get("source_ip"))
                    if key not in seen:
                        seen.add(key)
                        records.append(rec)
            for records_list in self._records.values():
                for rec in records_list:
                    if request_id and rec.get("request_id") == request_id:
                        key = (rec.get("token"), rec.get("timestamp"), rec.get("path"), rec.get("source_ip"))
                        if key not in seen:
                            seen.add(key)
                            records.append(rec)
            return records

    def start_http(self, host: str = DEFAULT_OAST_HOST, port: int = DEFAULT_OAST_PORT) -> str:
        """在后台启动本地 HTTP OAST 服务，返回监听地址。"""
        collector = self

        class _Handler(BaseHTTPRequestHandler):
            def _handle(self) -> None:
                parsed = urlsplit(self.path)
                status, body = collector.handle_http(
                    self.command,
                    parsed.path,
                    parsed.query,
                    source_ip=self.client_address[0] if self.client_address else "",
                    headers={k.lower(): v for k, v in self.headers.items()},
                )
                payload = json.dumps(body, ensure_ascii=False).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(payload)

            do_GET = _handle
            do_POST = _handle
            do_HEAD = _handle
            do_PUT = _handle

            def log_message(self, format, *args):  # noqa: A002
                return None

        server = ThreadingHTTPServer((host, port), _Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True, name="artex-oast")
        thread.start()
        self._server = server
        self._thread = thread
        return f"http://{host}:{server.server_address[1]}"

    def stop_http(self) -> None:
        """停止后台 HTTP OAST 服务。"""
        server = self._server
        self._server = None
        if server is not None:
            server.shutdown()
            server.server_close()
        self._thread = None


_DEFAULT_COLLECTOR: OastCollector | None = None
_DEFAULT_LOCK = threading.Lock()


def get_oast_collector() -> OastCollector:
    """返回进程级共享 OAST 收集器。"""
    global _DEFAULT_COLLECTOR
    with _DEFAULT_LOCK:
        if _DEFAULT_COLLECTOR is None:
            log_path = os.getenv("ARTEX_OAST_LOG", str(DEFAULT_OAST_LOG))
            _DEFAULT_COLLECTOR = OastCollector(log_path=log_path)
        return _DEFAULT_COLLECTOR


def reset_default_collector(collector: OastCollector | None = None) -> OastCollector:
    """测试辅助：替换进程级共享收集器。"""
    global _DEFAULT_COLLECTOR
    with _DEFAULT_LOCK:
        _DEFAULT_COLLECTOR = collector or OastCollector(log_path="")
        return _DEFAULT_COLLECTOR
