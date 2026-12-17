"""``model_service`` 中本地模型服务共用的 HTTP API 封装。

各服务模块只需提供具备两个方法的推理后端：
``health() -> dict`` 与 ``detect(body: dict) -> dict``；本模块围绕该后端
提供 ``http-v1`` 协议：``GET /health`` 返回就绪状态与模型信息，
``POST /v1/detect`` 执行检测。
"""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# 限制请求体大小，避免一次请求占用过多内存。
MAX_BODY_BYTES = 2 * 1024 * 1024


class Handler(BaseHTTPRequestHandler):
    """处理 ``http-v1`` 协议的 HTTP 请求处理器。

    通过 ``self.server.inference`` 访问挂载在服务实例上的推理后端，
    每个请求由 ``ThreadingHTTPServer`` 分配的独立线程处理。
    """

    server_version = "ArtexModelService/1"

    def _send(self, status: int, data: dict) -> None:
        """发送 JSON 响应。

        参数:
            status: HTTP 状态码。
            data: 需要序列化为 JSON 的响应体字典。
        """
        # 先编码再计算长度，确保响应头记录的是字节数。
        encoded = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("content-type", "application/json; charset=utf-8")
        self.send_header("content-length", str(len(encoded)))
        # 模型检测结果不应被缓存，避免响应被中间层复用。
        self.send_header("cache-control", "no-store")
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self) -> None:
        """处理 GET 请求：仅支持 ``/health``，返回就绪标志与后端健康信息。"""
        # 健康接口只接受固定路径，其余路径返回未找到。
        if self.path != "/health":
            self._send(404, {"error": "not found"})
            return
        inference = self.server.inference  # type: ignore[attr-defined]
        self._send(200, {"ready": True, **inference.health()})

    def do_POST(self) -> None:
        """处理 POST 请求：仅支持 ``/v1/detect``，校验并转发 JSON 请求体。

        请求体必须是大小在 (0, MAX_BODY_BYTES] 之间的 JSON 对象；
        参数或 JSON 错误返回 400，推理异常返回 500（仅暴露异常类型名）。
        """
        # 在读取请求体前检查长度，并要求 JSON 顶层为对象。
        if self.path != "/v1/detect":
            self._send(404, {"error": "not found"})
            return
        try:
            size = int(self.headers.get("content-length", "0"))
            # 长度为 0/负数或不合理超出上限均拒绝，防止空体与内存滥用。
            if size <= 0 or size > MAX_BODY_BYTES:
                raise ValueError("request body size is invalid")
            body = json.loads(self.rfile.read(size))
            if not isinstance(body, dict):
                raise ValueError("request body must be a JSON object")
            inference = self.server.inference  # type: ignore[attr-defined]
            self._send(200, inference.detect(body))
        except (ValueError, json.JSONDecodeError) as exc:
            self._send(400, {"error": str(exc)})
        except Exception as exc:  # noqa: BLE001 - 返回推理错误，避免异常中断请求处理
            # 推理异常只返回类型名，避免泄露内部实现细节或敏感路径。
            self._send(500, {"error": f"model inference failed: {type(exc).__name__}"})

    def log_message(self, format: str, *args) -> None:
        """重定向标准库的访问日志到标准输出，并统一前缀与立即刷新。"""
        # 统一日志前缀并立即刷新输出，便于查看服务日志。
        print("[model-service] " + format % args, flush=True)


def run_service(inference, *, host: str = "127.0.0.1", port: int = 8091) -> None:
    """启动多线程 HTTP 推理服务并阻塞运行。

    参数:
        inference: 实现了 ``health()`` 与 ``detect(body)`` 的推理后端对象。
        host: 监听地址，默认仅本机 ``127.0.0.1``。
        port: 监听端口，默认 8091。

    副作用:
        永久阻塞在 ``serve_forever``，直到进程被终止；启动前打印模型版本与地址。
    """
    # 将推理对象挂到服务实例，供各请求处理线程访问。
    server = ThreadingHTTPServer((host, port), Handler)
    # 守护线程模式：主线程退出时不阻塞进程关闭。
    server.daemon_threads = True
    server.inference = inference  # type: ignore[attr-defined]
    version = inference.health().get("model_version", "unknown")
    print(f"{version} ready at http://{host}:{port}", flush=True)
    server.serve_forever()
