from __future__ import annotations

import json

import httpx

from artex_adapter.client import ArtexClient, ArtexError


def _client(handler) -> ArtexClient:
    return ArtexClient("http://artex.test", transport=httpx.MockTransport(handler))


def test_login_stores_token_and_sends_bearer():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/auth/login":
            payload = json.loads(request.content)
            assert payload["username"] == "ARTEX"
            return httpx.Response(200, json={"token": "tok-123"})
        seen["auth"] = request.headers.get("Authorization")
        return httpx.Response(200, json={"id": "7", "status": "created"})

    client = _client(handler)
    assert client.login("password123") == "tok-123"
    task = client.create_task(description="d", goal="g")
    assert task["id"] == "7"
    assert seen["auth"] == "Bearer tok-123"


def test_request_without_login_raises():
    client = _client(lambda request: httpx.Response(200, json={}))
    try:
        client.get_llm()
    except ArtexError as exc:
        assert "not connected" in str(exc)
    else:
        raise AssertionError("expected ArtexError")


def test_exploration_graph_and_token_breakdown():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == "Bearer tok"
        if request.url.path == "/api/exploration/graph":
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
    client._token = "tok"
    graph = client.exploration_graph("42")
    assert graph["nodes"][0]["type"] == "begin"
    assert graph["edges"][0]["rel"] == "spawns"
    usage = client.task_token_usage("42")
    assert usage["total"]["input_tokens"] == 10
    assert usage["sessions"][0]["session"] == "plan"
    assert usage["workers"][0]["worker"] == "planner"
    assert client.task_token_totals("42")["output_tokens"] == 2


def test_error_body_is_surfaced():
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
    client = _client(lambda request: httpx.Response(200, json={}))
    sequence = [{"status": "running"}, {"status": "running"}, {"status": "done"}]
    calls = []

    def fake_get(task_id):
        calls.append(task_id)
        return sequence[pos[0]] if pos[0] < len(sequence) else sequence[-1]

    pos = [0]

    def advancing_get(task_id):
        value = fake_get(task_id)
        pos[0] += 1
        return value

    monkeypatch.setattr(client, "get_task", advancing_get)
    assert client.wait_terminal("1", timeout_s=5, interval_s=0)["status"] == "done"


def test_wait_terminal_honours_stop_event(monkeypatch):
    client = _client(lambda request: httpx.Response(200, json={}))
    monkeypatch.setattr(client, "get_task", lambda task_id: {"status": "running"})
    paused = []
    monkeypatch.setattr(client, "control", lambda ids, action: paused.append((ids, action)))

    import threading

    event = threading.Event()
    event.set()
    result = client.wait_terminal("1", timeout_s=5, interval_s=0, stop_event=event)
    assert result["status"] == "stopped_by_user"
    assert paused == [(["1"], "pause")]


def test_add_goal_posts_human_goal():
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
