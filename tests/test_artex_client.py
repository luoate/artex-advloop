# 测试模块：ARTEX HTTP 客户端（artex_adapter.client.ArtexClient）
# 测试目标：
#   1. 登录后保存 token，并在后续请求中附带 Authorization: Bearer 头；
#   2. 未登录时调用接口抛出 ArtexError("not connected")；
#   3. 探索图、token 用量接口的路径、查询参数与返回解析；
#   4. 服务端错误响应体（status/code）被正确透传到 ArtexError；
#   5. wait_terminal 的轮询结束条件（done 状态、用户停止事件触发 pause）；
#   6. 添加人工目标（add_goal）的请求路径与载荷格式；
#   7. task_detail 对任务活动与各个区块的裁剪/摘要逻辑；
#   8. _recent_activity 基于 seq 游标的翻页、增量缓存与截断逻辑；
#   9. task_detail 并发拉取各区块。
from __future__ import annotations

import json
import threading

import httpx

from artex_adapter.client import ArtexClient, ArtexError


def _client(handler) -> ArtexClient:
    # 用 httpx.MockTransport 把任意 handler 包装成假服务端，避免真实网络请求
    return ArtexClient("http://artex.test", transport=httpx.MockTransport(handler))


def test_login_stores_token_and_sends_bearer():
    """测试登录保存 token 并在后续请求附带 Bearer 认证头。

    构造：Mock handler 在 /api/auth/login 返回 {"token": "tok-123"}，
    其余请求记录 Authorization 头并返回任务创建结果。
    预期：login 返回 token；create_task 返回任务 id；后续请求头为 "Bearer tok-123"，
    且登录请求体中的 username 为默认值 "ARTEX"。
    """
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/auth/login":
            # 登录接口使用默认用户名 ARTEX，返回固定 token
            payload = json.loads(request.content)
            assert payload["username"] == "ARTEX"
            return httpx.Response(200, json={"token": "tok-123"})
        # 非登录请求：记录认证头，供后续断言
        seen["auth"] = request.headers.get("Authorization")
        return httpx.Response(200, json={"id": "7", "status": "created"})

    client = _client(handler)
    assert client.login("password123") == "tok-123"
    task = client.create_task(description="d", goal="g")
    assert task["id"] == "7"
    assert seen["auth"] == "Bearer tok-123"


def test_request_without_login_raises():
    """测试未登录（无 token）调用 API 时抛出 ArtexError。

    构造：Mock 返回 200 空 JSON，但不调用 login。
    预期：get_llm() 抛出 ArtexError，错误信息包含 "not connected"。
    """
    client = _client(lambda request: httpx.Response(200, json={}))
    try:
        client.get_llm()
    except ArtexError as exc:
        assert "not connected" in str(exc)
    else:
        raise AssertionError("expected ArtexError")


def test_exploration_graph_and_token_breakdown():
    """测试探索图与 token 用量明细接口的请求参数和返回解析。

    构造：直接设置 client._token = "tok" 跳过登录；Mock 按路径分别返回
    /api/exploration/graph 的节点/边，以及 /api/exploration/tokens 的
    total/sessions/workers 统计，并校验 Authorization 头和 task 查询参数。
    预期：graph 保留节点类型与边关系；task_token_usage 透传嵌套结构；
    task_token_totals 返回 total 部分的字典（output_tokens == 2）。
    """
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == "Bearer tok"
        if request.url.path == "/api/exploration/graph":
            # 校验查询参数中的任务编号
            assert request.url.params["task"] == "42"
            return httpx.Response(200, json={
                "nodes": [{"id": "1", "type": "begin", "state": "origin", "payload": "{}"}],
                "edges": [{"src": "1", "dst": "2", "rel": "spawns"}],
            })
        if request.url.path == "/api/exploration/tokens":
            assert request.url.params["task"] == "42"
            return httpx.Response(200, json={
                "total": {"input_tokens": 10, "output_tokens": 2,
                          "cache_read_tokens": 3, "cache_write_tokens": 0},
                "sessions": [{"session": "plan", "input_tokens": 10, "output_tokens": 2,
                              "cache_read_tokens": 3, "cache_write_tokens": 0}],
                "workers": [{"worker": "planner", "input_tokens": 10, "output_tokens": 2,
                             "cache_read_tokens": 3, "cache_write_tokens": 0}],
            })
        raise AssertionError(request.url)

    client = _client(handler)
    # 直接注入 token，绕过登录流程
    client._token = "tok"
    graph = client.exploration_graph("42")
    assert graph["nodes"][0]["type"] == "begin"
    assert graph["edges"][0]["rel"] == "spawns"
    usage = client.task_token_usage("42")
    assert usage["total"]["input_tokens"] == 10
    assert usage["sessions"][0]["session"] == "plan"
    assert usage["workers"][0]["worker"] == "planner"
    # task_token_totals 只取 total 汇总字段
    assert client.task_token_totals("42")["output_tokens"] == 2


def test_error_body_is_surfaced():
    """测试服务端错误响应中的状态码与业务错误码被暴露到 ArtexError。

    构造：登录成功返回 token；set_llm 返回 400 及
    {"code": "password_not_initialized", "error": "密码未初始化"}。
    预期：ArtexError.status == 400 且 exc.code == "password_not_initialized"。
    """
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/auth/login":
            return httpx.Response(200, json={"token": "t"})
        return httpx.Response(400, json={"code": "password_not_initialized", "error": "密码未初始化"})

    client = _client(handler)
    client.login("password123")
    try:
        client.set_llm(provider="anthropic", model="m", api_key="k")
    except ArtexError as exc:
        assert exc.status == 400
        assert exc.code == "password_not_initialized"
    else:
        raise AssertionError("expected ArtexError")


def test_wait_terminal_returns_on_done(monkeypatch):
    """测试 wait_terminal 轮询直到任务状态变为 done。

    构造：用 monkeypatch 把 get_task 替换为按序列返回 running、running、done
    的假实现，interval_s=0 避免等待。
    预期：wait_terminal 返回最后一次状态 done 的响应。
    """
    client = _client(lambda request: httpx.Response(200, json={}))
    # 依次返回的任务状态序列
    sequence = [{"status": "running"}, {"status": "running"}, {"status": "done"}]
    calls = []

    def fake_get(task_id):
        calls.append(task_id)
        # 超出序列长度后重复返回最后一个状态，防止死循环
        return sequence[pos[0]] if pos[0] < len(sequence) else sequence[-1]

    # 用列表保存游标，便于闭包内修改
    pos = [0]

    def advancing_get(task_id):
        value = fake_get(task_id)
        pos[0] += 1
        return value

    monkeypatch.setattr(client, "get_task", advancing_get)
    assert client.wait_terminal("1", timeout_s=5, interval_s=0)["status"] == "done"


def test_wait_terminal_without_timeout_ignores_clock(monkeypatch):
    """测试 timeout_s=None 时不设置等待上限，可一直轮询直到任务终态。

    构造：get_task 依次返回 running、running、done；monotonic 固定为极大值，
    若实现仍计算 deadline 或误判超时会返回 stopped_by_loop。
    预期：wait_terminal 返回 done。
    """
    client = _client(lambda request: httpx.Response(200, json={}))
    sequence = [{"status": "running"}, {"status": "running"}, {"status": "done"}]
    pos = [0]

    def advancing_get(task_id):
        value = sequence[pos[0]] if pos[0] < len(sequence) else sequence[-1]
        pos[0] += 1
        return value

    monkeypatch.setattr(client, "get_task", advancing_get)
    monkeypatch.setattr("artex_adapter.client.time.monotonic", lambda: 10**9)
    assert client.wait_terminal("1", timeout_s=None, interval_s=0)["status"] == "done"


def test_wait_terminal_honours_stop_event(monkeypatch):
    """测试 wait_terminal 在 stop_event 已置位时立即停止并暂停任务。

    构造：get_task 永远返回 running；control 记录调用参数；传入已 set 的
    threading.Event 作为 stop_event。
    预期：返回状态为 stopped_by_user，且向 control 发送了 (["1"], "pause")。
    """
    client = _client(lambda request: httpx.Response(200, json={}))
    monkeypatch.setattr(client, "get_task", lambda task_id: {"status": "running"})
    paused = []
    monkeypatch.setattr(client, "control", lambda ids, action: paused.append((ids, action)))

    import threading

    event = threading.Event()
    event.set()
    result = client.wait_terminal("1", timeout_s=5, interval_s=0, stop_event=event)
    assert result["status"] == "stopped_by_user"
    # 确认停止时对任务发送了 pause 控制指令
    assert paused == [(["1"], "pause")]


def test_add_goal_posts_human_goal():
    """测试 add_goal 向任务目标接口 POST 人工目标内容与漏洞类别。

    构造：Mock 记录请求路径与 JSON 请求体，返回带中文文本的目标对象。
    预期：路径为 /api/tasks/42/goals，请求体为 {"text": "继续测试", "vulnclass": "sqli"}。
    """
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json={"id": "9", "text": "继续测试"})

    client = _client(handler)
    client._token = "tok"
    client.add_goal("42", "继续测试", vulnclass="sqli")
    assert seen["path"] == "/api/tasks/42/goals"
    assert seen["body"] == {"text": "继续测试", "vulnclass": "sqli"}


def test_task_detail_curates_task_activity_and_sections():
    """测试 task_detail 对多来源任务数据的汇总、裁剪与脱敏。

    构造：Mock 提供任务详情（超长 goal 5000 字、status=timeout）、目标列表（超长 500 字）、
    探索意图、活动流（5 条乱序 seq，含 usage/tool_use/result/round/text）、覆盖率、
    作用域、返回 404 的约束接口以及发现列表（超长 summary 1500 字、含 evidence 字段）。
    预期：
      - 保留 task_id 与 task.status，但移除 task.goal；
      - goals 文本截断到 400 字并以省略号结尾，丢弃额外字段 extra；
      - intents 规范化为固定字段集合（缺失 origin/priority/ts 补默认值）；
      - activity 按 seq 倒序取最近 activity_limit=3 条，保留 is_error，摘要截断到 800 字；
      - coverage/scope 正常透传；constraints 接口 404 时降级为空列表；
      - findings 移除 evidence，summary 截断到 1200 字。
    """
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == "Bearer tok"
        path = request.url.path
        if path == "/api/tasks/13":
            return httpx.Response(200, json={
                "id": "13", "name": "n", "status": "timeout",
                "goal": "x" * 5000, "run_seconds": 961,
                "findings": {"high": 0},
            })
        if path == "/api/tasks/13/goals":
            return httpx.Response(200, json={"goals": [
                {"id": "2", "state": "open", "text": "b" * 500, "extra": "drop"},
            ]})
        if path == "/api/exploration/intents":
            assert request.url.params["task"] == "13"
            return httpx.Response(200, json=[
                {"id": "86", "state": "open", "type": "intent", "payload": "hidden"},
            ])
        if path == "/api/exploration/activity":
            # 活动流请求默认带 limit=500 且不带 since 游标
            assert request.url.params["task"] == "13"
            assert request.url.params["limit"] == "500"
            assert "since" not in request.url.params
            return httpx.Response(200, json={"items": [
                {"seq": "5", "kind": "usage", "summary": ""},
                {"seq": "2", "kind": "tool_use", "tool": "Bash", "summary": "B" * 900, "is_error": False},
                {"seq": "4", "kind": "result", "summary": "done", "is_error": True},
                {"seq": "1", "kind": "round", "summary": "r0"},
                {"seq": "3", "kind": "text", "summary": "t"},
            ]})
        if path == "/api/tasks/13/coverage":
            return httpx.Response(200, json={"enabled": True, "tested": 1, "denominator": 1, "pct": 1})
        if path == "/api/tasks/13/scope":
            return httpx.Response(200, json={"scope": [{"id": 37, "kind": "ip", "net": "10.0.0.1/32"}]})
        if path == "/api/tasks/13/constraints":
            # 约束接口不存在时返回 404，客户端应降级处理
            return httpx.Response(404, json={"error": "no constraints"})
        if path == "/api/exploration/findings":
            assert request.url.params["task"] == "13"
            return httpx.Response(200, json=[{
                "id": "84", "name": "SQLi", "severity": "high",
                "evidence": "huge", "summary": "s" * 1500,
            }])
        raise AssertionError(request.url)

    client = _client(handler)
    client._token = "tok"
    detail = client.task_detail("13", activity_limit=3)
    assert detail["task_id"] == "13"
    assert detail["task"]["status"] == "timeout"
    # 任务 goal 字段因过长被整体剔除
    assert "goal" not in detail["task"]
    # 目标文本截断到 400 字（含省略号），并去除未声明字段
    assert detail["goals"][0]["text"].endswith("…") and len(detail["goals"][0]["text"]) == 400
    assert "extra" not in detail["goals"][0]
    # 意图统一成固定字段结构，缺失字段补默认值
    assert detail["intents"] == [{
        "id": "86", "state": "open", "type": "intent", "origin": "", "priority": None, "ts": "",
    }]
    # 活动按 seq 倒序取最新 3 条：4、3、2
    assert [item["seq"] for item in detail["activity"]] == ["4", "3", "2"]
    assert detail["activity"][0]["is_error"] is True
    # tool_use 的超长摘要被截断到 800 字
    assert detail["activity"][-1]["summary"].endswith("…")
    assert len(detail["activity"][-1]["summary"]) == 800
    assert detail["coverage"]["pct"] == 1
    assert detail["scope"][0]["net"] == "10.0.0.1/32"
    # 约束接口 404 时返回空列表而非报错
    assert detail["constraints"] == []
    assert detail["findings"][0]["name"] == "SQLi"
    # 发现项移除大字段 evidence，摘要截断到 1200 字
    assert "evidence" not in detail["findings"][0]
    assert len(detail["findings"][0]["summary"]) == 1200


def test_recent_activity_paginates_with_cursor(monkeypatch):
    """测试 _recent_activity 按 seq 游标分页拉取并保留最近记录。

    构造：用 monkeypatch 替换 exploration_activity，首次 since=0 返回 500 条
    （seq 1..500），since=500 返回第 501 条，其余返回空。
    预期：依次调用 (500, 0) 和 (500, 500)；最终只保留 keep=10 条，
    最新一条 seq 为 "501"。
    """
    client = _client(lambda request: httpx.Response(200, json={}))
    calls = []

    def fake(task_id, *, limit=80, since=0):
        calls.append((limit, since))
        if since == 0:
            return [{"seq": str(i), "kind": "text"} for i in range(1, 501)]
        if since == 500:
            return [{"seq": "501", "kind": "result"}]
        return []

    monkeypatch.setattr(client, "exploration_activity", fake)
    recent = client._recent_activity("1", keep=10)
    # 每次请求使用上限 limit=500，并以已有最大 seq 作为游标
    assert calls == [(500, 0), (500, 500)]
    assert len(recent) == 10
    assert recent[-1]["seq"] == "501"

    # 第二次调用只从上次最大 seq=501 增量拉取，不再重扫历史
    def incremental(task_id, *, limit=80, since=0):
        calls.append((limit, since))
        if since == 501:
            return [{"seq": "502", "kind": "result"}, {"seq": "503", "kind": "text"}]
        return []

    monkeypatch.setattr(client, "exploration_activity", incremental)
    recent = client._recent_activity("1", keep=10)
    assert calls == [(500, 0), (500, 500), (500, 501)]
    assert [item["seq"] for item in recent[-2:]] == ["502", "503"]
    assert len(recent) == 10

    # 没有新活动时游标保持不变，返回最近结果
    recent = client._recent_activity("1", keep=10)
    assert calls[-1] == (500, 503)
    assert [item["seq"] for item in recent[-2:]] == ["502", "503"]


def test_task_detail_reuses_incremental_activity_cursor(monkeypatch):
    """测试重复调用 task_detail 时活动流只增量拉取新增记录。

    构造：Mock 返回空对象，其余接口均视为空/可选；活动接口按 since 依次返回
    seq=1、seq=2，之后为空。
    预期：第一次从 since=0 拉取，后续分别只带 since=1、since=2；活动流向前
    累积并保持按 seq 倒序返回。
    """
    client = _client(lambda request: httpx.Response(200, json={}))
    client._token = "tok"
    calls = []

    def fake_activity(task_id, *, limit=80, since=0):
        calls.append(since)
        if since == 0:
            return [{"seq": "1", "kind": "text", "summary": "a"}]
        if since == 1:
            return [{"seq": "2", "kind": "text", "summary": "b"}]
        return []

    monkeypatch.setattr(client, "exploration_activity", fake_activity)
    first = client.task_detail("13")
    second = client.task_detail("13")
    third = client.task_detail("13")
    assert calls == [0, 1, 2]
    assert [item["seq"] for item in first["activity"]] == ["1"]
    assert [item["seq"] for item in second["activity"]] == ["2", "1"]
    assert [item["seq"] for item in third["activity"]] == ["2", "1"]


def test_task_detail_fetches_sections_concurrently(monkeypatch):
    """测试 task_detail 并发拉取任务基础信息与各可选区块。

    构造：各接口替身都在 8 方 Barrier 上等待；串行实现会超时失败。
    预期：全部接口几乎同时进入等待并成功返回聚合结果。
    """
    client = _client(lambda request: httpx.Response(200, json={}))
    barrier = threading.Barrier(8, timeout=2)
    values = {
        "get_task": {"id": "13", "status": "running"},
        "task_goals": [{"id": "1", "state": "open", "text": "goal"}],
        "exploration_intents": [],
        "_recent_activity": [{"seq": "1", "kind": "result", "summary": "ok"}],
        "task_coverage": {"pct": 0.5},
        "task_scope": [],
        "task_constraints": [],
        "task_findings": [],
    }
    for name, value in values.items():
        def call(*args, _value=value, **kwargs):
            barrier.wait()
            return _value
        monkeypatch.setattr(client, name, call)

    detail = client.task_detail("13")
    assert detail["task"]["status"] == "running"
    assert detail["goals"][0]["text"] == "goal"
    assert detail["activity"][0]["seq"] == "1"
    assert detail["coverage"]["pct"] == 0.5
