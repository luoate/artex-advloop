from __future__ import annotations

# 测试目标：验证统一 http-v1 检测协议适配器。
# 覆盖：
#   - 探活（probe）与阈值判定（score >= threshold -> sqli）；
#   - 模型版本不匹配时按 on_error 策略（allow/block）降级并记录 model_error 证据；
#   - 服务端 HTTP 500、返回契约非法与协议版本不匹配的处理；
#   - 本机未监听端口的快速失败与探测客户端复用。

import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from gateway.detector.adapters import create_detector, probe_profile
from gateway.detector.base import Candidate, NormalizedRequest


def _request(candidate_text: str = "1' OR '1'='1") -> NormalizedRequest:
    """构造一条用于检测的最小标准化请求。

    候选参数来自 query 中的 q 参数，raw/decoded/skeleton 均设为给定文本，
    模板：GET /login，空请求体与空头部，其余字段填充占位值。
    """
    return NormalizedRequest(
        request_id="r-test", campaign_id="c-test", lab_id="test", method="GET", host="lab",
        path="/login", query={}, headers={}, body=b"",
        candidates=[Candidate(location="query", name="q", raw=candidate_text,
                              decoded=candidate_text, skeleton=candidate_text)],
        client_ip="127.0.0.1", timestamp="2026-12-16T00:00:00+00:00",
    )


class _Server:
    """轻量本地 HTTP 测试服务器上下文管理器，用于模拟外部模型服务。

    绑定 127.0.0.1 的随机空闲端口（端口 0），在后台守护线程中运行，
    退出上下文时关闭服务并释放端口。
    """

    def __init__(self, handler):
        # 使用多线程 HTTP 服务器并绑定随机端口
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        # 后台线程运行 serve_forever，daemon 保证不阻塞测试进程退出
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        # 从实际绑定的端口拼出访问地址
        return f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def __enter__(self):
        # 进入 with 时启动后台线程并返回自身
        self.thread.start()
        return self

    def __exit__(self, *exc):
        # 退出 with 时停止服务循环并关闭套接字
        self.httpd.shutdown()
        self.httpd.server_close()


def _v1_handler(state: dict):
    """生成一个模拟 http-v1 模型协议的请求处理器。

    state 字典用于动态控制服务端行为：
      - health_version：/health 返回的 model_version（默认 "demo-v1"）；
      - fail：为真时 POST 返回 500；
      - invalid：为真时 POST 返回不符合契约的响应（label="maybe", score=5）；
      - score：正常 POST 返回的恶意分数（默认 0.1）；
      - version：正常 POST 返回的 model_version（默认 "demo-v1"）。
    """

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            # 静默请求日志，避免测试输出被污染
            return None

        def _send(self, status: int, payload: dict):
            # 统一发送 JSON 响应并带上正确的 content-type 与 content-length
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            # 仅 /health 返回就绪与健康信息，其余路径 404
            if self.path == "/health":
                self._send(200, {
                    "protocol_version": state.get("protocol", 1), "ready": True,
                    "model_version": state.get("health_version", "demo-v1"),
                    "service_name": "demo-service",
                    "metadata": {"encoder": "tiny", "feature_dimensions": 4},
                })
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self):
            # 读取并丢弃请求体（内容长度默认为 0）
            size = int(self.headers.get("content-length", "0"))
            self.rfile.read(size)
            # 模拟服务端 500 错误
            if state.get("fail"):
                self._send(500, {"error": {"code": "inference_error", "message": "boom"}})
                return
            # 模拟违反响应契约的返回：越界分数
            if state.get("invalid"):
                self._send(200, {"protocol_version": state.get("protocol", 1),
                                 "model_version": "demo-v1", "score": 5})
                return
            # 正常响应：统一协议字段
            self._send(200, {"protocol_version": state.get("protocol", 1),
                             "request_id": "r-test", "score": state.get("score", 0.1),
                             "hits": ["v1"], "evidence": {"v1": True},
                             "model_version": state.get("version", "demo-v1")})

    return Handler


def _profile(base_url: str, **extra) -> dict:
    """构造一个 http-v1 适配器的基础 profile 配置。

    支持通过 extra 覆盖附加字段：
      - expected_model_version（默认 "demo-v1"）；
      - on_error（默认 "allow"）；
      - 其他任意关键字会直接合并进 profile 顶层。
    base_url 指向本次测试启动的本地模拟服务。
    """
    return {
        "id": "demo", "name": "Demo", "base_url": base_url,
        "timeout_s": 2.0, "expected_model_version": extra.pop("expected_model_version", "demo-v1"),
        "on_error": extra.pop("on_error", "allow"),
        "attack_types": extra.pop("attack_types", ["sqli"]),
        # 把剩余扩展字段覆盖到 profile 顶层
        **extra,
    }


def test_http_v1_probe_and_thresholding():
    """测试 http-v1 适配器：探活结果与基于阈值的标签判定。

    构造：模拟服务返回 score=0.8。
    预期：
      - probe_profile 在 threshold=0.5 下 ready=True，推理标签为 sqli，健康信息含 feature_dimensions=4；
      - detector.detect 返回 label=sqli、score=0.8、detector_id/version 正确；
      - 将服务端分数改为 0.2 后，同一检测器应判为 benign（阈值生效）。
    """
    state = {"score": 0.8}
    with _Server(_v1_handler(state)) as server:
        profile = _profile(server.base_url)
        probe = probe_profile(profile, threshold=0.5)
        # 探活应为就绪，且按 0.8 >= 0.5 判为 sqli
        assert probe["ready"] is True
        assert probe["inference"]["label"] == "sqli"
        # 健康信息透传服务名与 metadata 中的扩展字段
        assert probe["health"]["service_name"] == "demo-service"
        assert probe["health"]["metadata"]["feature_dimensions"] == 4

        detector = create_detector(profile, threshold=0.5)
        result = detector.detect(_request())
        # 返回分数与标签正确，并透出 detector 元信息
        assert result.label == "sqli" and result.score == 0.8
        assert result.detector_id == "demo" and result.detector_version == "demo-v1"

        # 下调服务端分数后，检测结果应变为 benign
        state["score"] = 0.2
        assert detector.detect(_request()).label == "benign"


def test_http_v1_version_mismatch_uses_error_policy():
    """测试模型版本不匹配时按 on_error 策略降级。

    构造：服务端返回 version="other-v9"，与 expected_model_version="demo-v1" 不一致。
    预期：
      - probe 判定未就绪且 stage=="version"；
      - on_error="allow"：检测结果放行为 benign，并在 evidence.model_error.stage 记录 "version"；
      - on_error="block"：检测结果拦截为 sqli，hits 为 ["model_error"]。
    """
    state = {"score": 0.9, "version": "other-v9"}
    with _Server(_v1_handler(state)) as server:
        probe = probe_profile(_profile(server.base_url), threshold=0.5)
        # 版本不一致应导致探活失败，并标记失败阶段为 version
        assert probe["ready"] is False and probe["stage"] == "version"

        # allow 策略：出错时放行，返回 benign，但保留错误证据
        allow = create_detector(_profile(server.base_url, on_error="allow"), threshold=0.5).detect(_request())
        assert allow.label == "benign"
        assert allow.evidence["model_error"]["stage"] == "version"

        # block 策略：出错时拦截，判为 sqli 且命中 model_error
        block = create_detector(_profile(server.base_url, on_error="block"), threshold=0.5).detect(_request())
        assert block.label == "sqli" and block.hits == ["model_error"]


def test_http_v1_service_error_and_bad_contract():
    """测试服务端 500 错误与响应契约非法两种情况。

    构造：
      1) state={"fail": True}：POST 返回 HTTP 500；
      2) 随后切换为 fail=False, invalid=True：POST 返回 label="maybe"、score=5（越界且非法）。
    预期：
      - 对 500 错误，在 on_error=allow 下检测放行为 benign，错误信息中包含 "HTTP 500"；
      - 对非法契约，probe 判定未就绪且 stage=="contract"。
    """
    state = {"fail": True}
    with _Server(_v1_handler(state)) as server:
        profile = _profile(server.base_url, on_error="allow")
        result = create_detector(profile, threshold=0.5).detect(_request())
        # allow 策略下服务错误不阻断，仍返回 benign
        assert result.label == "benign"
        # 错误证据中应说明是 HTTP 500
        assert "HTTP 500" in result.evidence["model_error"]["message"]
        # 切换服务端为返回非法契约数据
        state.update(fail=False, invalid=True)
        probe = probe_profile(profile, threshold=0.5)
        # 契约校验失败，阶段标记为 contract
        assert probe["ready"] is False and probe["stage"] == "contract"

        # 协议版本不匹配时探活失败并标记协议阶段
        state.update(invalid=False, protocol=2)
        probe = probe_profile(profile, threshold=0.5)
        assert probe["ready"] is False and probe["stage"] == "protocol"


def _free_port() -> int:
    """获取一个本机可用的空闲 TCP 端口号（绑定后立即释放）。"""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def test_probe_profile_fast_fails_on_closed_local_port():
    """本机端口未监听时应在短预检内返回连接失败，不等待系统连接超时。"""
    port = _free_port()
    profile = {
        "id": "demo", "name": "Demo",
        "base_url": f"http://127.0.0.1:{port}", "timeout_s": 3.0,
    }
    started = time.perf_counter()
    probe = probe_profile(profile, threshold=0.5)
    assert probe["ready"] is False and probe["stage"] == "connection"
    assert time.perf_counter() - started < 1.0


def test_shared_probe_client_is_reused():
    """探测客户端应跨调用复用，避免每次探测重新加载 CA 证书。"""
    from gateway.detector.adapters import shared_probe_client

    with shared_probe_client() as first, shared_probe_client() as second:
        assert first is second
