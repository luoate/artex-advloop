from __future__ import annotations

# 测试目标：验证 gateway.detector.adapters 中各类检测器适配器与运行时生命周期。
# 覆盖：
#   - http-v1 适配器的探活（probe）与阈值判定（score >= threshold -> sqli）；
#   - 模型版本不匹配时按 on_error 策略（allow/block）降级并记录 model_error 证据；
#   - 服务端 HTTP 500 与返回契约非法（label/score 不合法）的处理；
#   - http-json 适配器按 profile.options 配置的路径、请求键与分数提取路径工作；
#   - command 运行时：启动本地子进程模型、查询运行状态、停止进程；
#   - external 运行时：启动不拉起子进程，stop 也不做任何停止动作。

import json
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from gateway.detector.adapters import create_detector, probe_profile
from gateway.detector.base import Candidate, NormalizedRequest
from gateway.detector.profiles import ROOT
from gateway.detector.runtime import runtime_status, start_profile, stop_profile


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
                self._send(200, {"ready": True, "model_version": state.get("health_version", "demo-v1"),
                                 "encoder": "tiny", "feature_dimensions": 4, "artifact_sha256": "ignored"})
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self):
            # 读取并丢弃请求体（内容长度默认为 0）
            size = int(self.headers.get("content-length", "0"))
            self.rfile.read(size)
            # 模拟服务端 500 错误
            if state.get("fail"):
                self._send(500, {"error": "boom"})
                return
            # 模拟违反响应契约的返回：非法标签与越界分数
            if state.get("invalid"):
                self._send(200, {"label": "maybe", "score": 5})
                return
            # 正常响应：给出 label/score/hits/evidence 与模型版本
            self._send(200, {"label": "benign", "score": state.get("score", 0.1),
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
        "id": "demo", "name": "Demo", "adapter": "http-v1", "base_url": base_url,
        "timeout_s": 2.0, "expected_model_version": extra.pop("expected_model_version", "demo-v1"),
        "on_error": extra.pop("on_error", "allow"), "options": {}, "runtime": {"kind": "external"},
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
        # 健康信息透传模型的特征维度
        assert probe["health"]["feature_dimensions"] == 4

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


def test_http_json_adapter_uses_configured_paths():
    """测试 http-json 适配器：按 options 中的配置读写请求/响应。

    构造：本地 handler 定义 GET /ping 返回 {"status": "ok"}，
          POST /predict 校验请求体含非空 inputs 数组，返回嵌套分数 result.probability=0.73 与 model="json-v1"。
    预期：
      - probe 就绪且推理标签为 sqli（0.73 >= 0.5）；
      - detect 返回 label=sqli、score=0.73，并正确读取模型版本 json-v1。
    """
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            # 静默请求日志
            return None

        def _send(self, status: int, payload: dict):
            # 统一发送 JSON 响应
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            # 健康检查路径配置为 /ping
            if self.path == "/ping":
                self._send(200, {"status": "ok"})
            else:
                self._send(404, {})

        def do_POST(self):
            # 读取请求体并验证适配器确实发往 /predict、且包含非空 inputs 列表
            size = int(self.headers.get("content-length", "0"))
            body = json.loads(self.rfile.read(size))
            assert self.path == "/predict"
            assert isinstance(body.get("inputs"), list) and body["inputs"]
            # 返回嵌套结构的概率分数与模型版本
            self._send(200, {"result": {"probability": 0.73}, "model": "json-v1"})

    with _Server(Handler) as server:
        # 通过 options 指定健康检查路径、检测路径、请求形状/键名、分数与版本提取路径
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
        # 分数 0.73 超过阈值 0.5，应判为 sqli
        assert probe["inference"]["label"] == "sqli"
        result = create_detector(profile, threshold=0.5).detect(_request())
        assert result.label == "sqli" and result.score == 0.73
        assert result.detector_id == "json-demo" and result.detector_version == "json-v1"


def _free_port() -> int:
    """获取一个本机可用的空闲 TCP 端口号（绑定后立即释放）。"""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def test_command_runtime_start_status_and_stop(tmp_path):
    """测试 command 运行时的完整生命周期：启动、状态查询、停止。

    构造：
      - 获取一个空闲端口，并在临时目录写入极简模型服务脚本 mini_model.py
        （GET 返回 ready/model_version，POST 返回 benign/score=0.1）；
      - profile 的 runtime.kind="command"，命令为 [python, "{root}/mini_model.py", port]，
        工作目录为 {root}，并带环境变量 MINI_FLAG=1，健康超时 20 秒；
      - root 目录中放置该脚本副本，然后调用 start_profile。
    预期：
      - 启动结果为 ready=True、started=True；
      - runtime_status 显示 running=True 且 pid 与启动结果一致；
      - stop_profile 成功（stopped=True），停止后状态 running=False。
    清理：finally 中再次调用 stop_profile，保证子进程不会残留。
    """
    port = _free_port()
    # 在临时目录写入一个可由子进程独立运行的极简 HTTP 模型服务脚本源码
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
    # 配置 command 类型运行时，命令模板中使用 {root} 占位符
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
    # 准备命令模板里的 {root} 目录，并把脚本复制进去
    root = tmp_path / "root"
    root.mkdir()
    (root / "mini_model.py").write_text(script.read_text(encoding="utf-8"), encoding="utf-8")
    try:
        outcome = start_profile(profile, root, threshold=0.5)
        # 子进程启动成功且健康检查就绪
        assert outcome["ready"] is True, outcome
        assert outcome["started"] is True
        # 状态查询应显示运行中，且 pid 与启动返回一致
        status = runtime_status(profile, root)
        assert status["running"] is True and status["pid"] == outcome["pid"]
        stopped = stop_profile(profile, root)
        # 停止操作成功，且停止后不再运行
        assert stopped["stopped"] is True
        assert runtime_status(profile, root)["running"] is False
    finally:
        # 无论断言是否失败都尝试停止子进程，避免端口/进程泄漏
        stop_profile(profile, root)


@pytest.mark.skipif(not Path("/proc/self/stat").exists(), reason="需要 Linux /proc")
def test_is_alive_treats_zombie_process_as_dead():
    """Linux 上已退出但未回收的僵尸进程应被判定为不存活，避免 stop 超时。"""
    from gateway.detector import runtime

    child = subprocess.Popen([sys.executable, "-c", "pass"])
    try:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            stat = Path(f"/proc/{child.pid}/stat").read_text(encoding="utf-8", errors="replace")
            if stat.rsplit(")", 1)[-1].split()[0] in ("Z", "X"):
                break
            time.sleep(0.05)
        assert runtime._is_alive(child.pid) is False
    finally:
        child.wait(timeout=5)


def test_external_runtime_start_does_not_spawn(tmp_path):
    """测试 external 运行时：启动不会拉起子进程，停止也不会执行停止。

    构造：模拟外部 v1 服务，profile.runtime.kind="external"。
    预期：
      - start_profile 返回 ready=True、started=False（仅探活，不拉起进程）；
      - runtime_status 显示 running=False、kind=="external"；
      - stop_profile 返回 stopped=False。
    """
    state = {"score": 0.1}
    profile_template = _profile
    with _Server(_v1_handler(state)) as server:
        profile = profile_template(server.base_url)
        outcome = start_profile(profile, tmp_path, threshold=0.5)
        # 外部服务已就绪，但不是由本流程启动的
        assert outcome["ready"] is True and outcome["started"] is False
        # 外部运行时在本系统中没有本地进程在跑
        status = runtime_status(profile, tmp_path)
        assert status["running"] is False and status["kind"] == "external"
        stopped = stop_profile(profile, tmp_path)
        # 无进程可停，返回 stopped=False
        assert stopped["stopped"] is False


def test_probe_profile_fast_fails_on_closed_local_port():
    """本机端口未监听时应在短预检内返回连接失败，不等待系统连接超时。"""
    port = _free_port()
    profile = {
        "id": "demo", "name": "Demo", "adapter": "http-v1",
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
