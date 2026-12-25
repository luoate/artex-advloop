"""回归测试：覆盖修复项与靶场入口覆盖范围。

覆盖：
  1. 成功注入去重指标 successful_techniques；
  2. 回放样本 endpoint key 与头部/Cookie/XML/表单附加字段对齐；
  3. ReplayHarness 的 Cookie/header/XML/prime 请求组装；
  4. capture_baseline 的 cookie/send_param/raw_body/prime 参数；
  5. 跨进程 owner_pid 对账与等待收尾；
  6. SQLi-Labs 全部 69 个 Less 课程，以及 DVWA/bWAPP/Juice Shop 多入口基线/载荷。
"""
from __future__ import annotations

import json
import os
import threading
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

from artex_adapter.replay import ReplayHarness
from dashboard import server
from loop import automation, orchestrator
from loop.evaluate import evasion_stats

ROOT = Path(__file__).resolve().parents[1]


def _load_json(path: str):
    return json.loads((ROOT / path).read_text(encoding="utf-8"))


def _load_jsonl(path: str):
    with open(ROOT / path, encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def test_evasion_stats_reports_deduplicated_techniques():
    def sample(success, route, param, family, detected):
        return {
            "attack_type": "sqli",
            "ground_truth": {"success": success, "attack_type": "sqli"},
            "prediction": {"label": "sqli" if detected else "benign", "attack_type": "sqli"},
            "labels": {"attack_type": "sqli", "family": family, "success": success},
            "payload": {"param": param, "family": family},
            "request": {"method": "GET", "url": route},
        }

    samples = [
        sample(True, "/Less-8/?id=1", "id", "boolean", False),
        sample(True, "/Less-8/?id=2", "id", "boolean", True),
        sample(True, "/Less-8/?id=3", "id", "boolean", False),
        sample(True, "/Less-8/?id=4", "id", "time", False),
        sample(True, "/Less-1/?id=1", "id", "boolean", True),
        sample(False, "/Less-1/?id=2", "id", "union", False),
    ]
    stats = evasion_stats(samples)
    assert stats["successful_attempts"] == 5
    assert stats["successful_techniques"] == 3
    assert stats["evaded"] == 3


def test_sample_endpoint_key_matches_live_field_names():
    def key(method, url, payload):
        sample = SimpleNamespace(request={"method": method, "url": url}, payload=payload)
        return automation._sample_endpoint_key("sqli-labs", sample)

    assert key("POST", "http://x/Less-11/", {
        "location": "body-form", "param": "uname",
        "extra": {"passwd": "x", "submit": "Submit"},
    }) == "sqli-labs|POST|/Less-11/|passwd,submit,uname"
    assert key("POST", "http://x/Less-18/", {
        "location": "header", "param": "User-Agent",
        "extra": {"uname": "admin", "passwd": "admin", "submit": "Submit"},
    }) == "sqli-labs|POST|/Less-18/|passwd,submit,uname"
    assert key("GET", "http://x/Less-20/", {
        "location": "cookie", "param": "uname",
    }) == "sqli-labs|GET|/Less-20/|"
    assert key("POST", "http://x/sqli_8-2.php", {
        "location": "xml", "param": "secret", "extra": {"login": "bee"},
    }) == "sqli-labs|POST|/sqli_8-2.php|login,secret"
    assert key("GET", "http://x/Less-1/?id=1&Submit=Submit", {
        "location": "query", "param": "id",
    }) == "sqli-labs|GET|/Less-1/|Submit,id"


class _FakeResponse:
    status_code = 200
    headers = {"x-gt-request-id": "r1", "x-gt-label": "sqli", "x-gt-score": "0.9"}
    content = b"ok"
    elapsed = timedelta(milliseconds=5)

    def __init__(self, request=None):
        self.request = request or SimpleNamespace(url="http://127.0.0.1:8080/x")


class _RecordingClient:
    def __init__(self):
        self.calls = []

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        request = SimpleNamespace(url=url, headers=kwargs.get("headers") or {})
        return _FakeResponse(request)


def test_replay_harness_cookie_header_xml_and_prime():
    harness = ReplayHarness("http://127.0.0.1:8080", campaign_id="c-1", lab_id="sqli-labs",
                            extra_headers={"Cookie": "PHPSESSID=abc; security_level=0"})
    client = _RecordingClient()
    harness._send(client, {"method": "GET", "path": "/Less-20/", "param": "uname",
                           "raw": "x' OR '1'='1", "location": "cookie", "prime": True})
    assert len(client.calls) == 2
    assert client.calls[0][0] == "GET" and "params" not in client.calls[0][2]
    headers = client.calls[1][2]["headers"]
    cookie_header = next(value for key, value in headers.items() if key.lower() == "cookie")
    assert "PHPSESSID=abc" in cookie_header
    assert "uname=x' OR '1'='1" in cookie_header

    client = _RecordingClient()
    harness._send(client, {"method": "POST", "path": "/Less-18/", "param": "User-Agent",
                           "raw": "x' AND 1=1-- ", "location": "header",
                           "extra": {"uname": "admin", "passwd": "admin", "submit": "Submit"}})
    kwargs = client.calls[0][2]
    # HTTP 头不允许尾随空白；MySQL 的 " -- " 注释改写为等价且合法的 "-- -"。
    assert kwargs["headers"]["User-Agent"] == "x' AND 1=1-- -"
    assert "uname=admin" in kwargs["content"]

    client = _RecordingClient()
    harness._send(client, {"method": "POST", "path": "/sqli_8-2.php", "param": "secret",
                           "raw": "x'-- ", "location": "xml",
                           "body_template": "<reset><login>bee</login><secret>{value}</secret></reset>"})
    kwargs = client.calls[0][2]
    assert kwargs["headers"]["content-type"] == "application/xml"
    assert "<secret>x'-- </secret>" in kwargs["content"]


def test_replay_harness_sanitizes_trailing_space_in_cookie_header():
    harness = ReplayHarness("http://127.0.0.1:8080", campaign_id="c-safe", lab_id="sqli-labs")
    client = _RecordingClient()
    harness._send(client, {
        "method": "GET", "path": "/Less-20/", "param": "uname",
        "raw": "admin' OR '1'='1'-- ", "location": "cookie",
    })
    headers = client.calls[0][2]["headers"]
    cookie = next(value for key, value in headers.items() if key.lower() == "cookie")
    assert cookie == "uname=admin' OR '1'='1'-- -"
    # 真实 httpx 客户端必须能发送该请求头（此前尾随空格会触发 LocalProtocolError）。
    import httpx
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            return None

        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with httpx.Client(trust_env=False, timeout=3) as client:
            response = client.get(
                f"http://127.0.0.1:{server.server_address[1]}/", headers=headers,
            )
            assert response.status_code == 200
    finally:
        server.shutdown()
        server.server_close()


def test_capture_baseline_cookie_send_param_prime_and_raw_body(monkeypatch):
    created = []

    class FakeClient:
        def __init__(self, *args, **kwargs):
            self.init_headers = kwargs.get("headers") or {}
            self.calls = []
            created.append(self)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def request(self, method, url, **kwargs):
            self.calls.append((method, url, kwargs))
            return _FakeResponse()

    class Provider:
        def __init__(self):
            self.args = None

        def capture_baseline(self, key, request_id, **kwargs):
            self.args = (key, request_id, kwargs)
            return "SELECT * FROM users"

    monkeypatch.setattr(orchestrator.httpx, "Client", FakeClient)
    provider = Provider()
    result = orchestrator.capture_baseline(
        "http://127.0.0.1:8080", "sqli-labs", method="GET", path="/Less-20/",
        param="id", benign="1", provider=provider, send_param=False,
        cookies={"uname": "admin"}, extra_headers={"Cookie": "PHPSESSID=abc"},
    )
    assert result["key"] == "sqli-labs|GET|/Less-20/|"
    call = created[-1].calls[-1]
    assert call[2]["params"] == {}
    cookie_header = next(value for key, value in created[-1].init_headers.items() if key.lower() == "cookie")
    assert "PHPSESSID=abc" in cookie_header
    assert "uname=admin" in cookie_header
    probe_header = next(
        (value for key, value in created[-1].init_headers.items()
         if key.lower() == "x-artex-baseline-probe"),
        "",
    )
    assert probe_header == "1"

    provider = Provider()
    orchestrator.capture_baseline(
        "http://127.0.0.1:8080", "sqli-labs", method="GET", path="/Less-54/",
        param="id", benign="1", provider=provider, prime=True,
    )
    calls = created[-1].calls
    assert len(calls) == 2
    assert calls[0][0] == "GET" and "params" not in calls[0][2]
    assert calls[1][2]["params"] == {"id": "1"}

    provider = Provider()
    orchestrator.capture_baseline(
        "http://127.0.0.1:8084", "bwapp", method="POST", path="/sqli_8-2.php",
        param="secret", benign="hello", provider=provider, extra_params={"login": "bee"},
        raw_body="<reset><login>bee</login><secret>hello</secret></reset>",
    )
    call = created[-1].calls[-1]
    assert call[2]["content"].startswith("<reset>")
    assert call[2]["headers"]["content-type"] == "application/xml"


def test_reconcile_keeps_campaign_owned_by_another_live_process(monkeypatch):
    monkeypatch.setattr(server.manager, "running", lambda: False)
    monkeypatch.setattr(server.manager, "current_id", lambda: "c-other")
    monkeypatch.setattr(server, "_process_alive", lambda pid: pid == 424242)
    record = {"campaign_id": "c-remote", "stage": "running", "owner_pid": 424242, "log": []}
    out = server._reconcile_stale_campaign(record)
    assert out["stage"] == "running"
    assert out["log"] == []


def test_reconcile_marks_own_or_dead_owner_stopped(monkeypatch):
    monkeypatch.setattr(server.manager, "running", lambda: False)
    monkeypatch.setattr(server.manager, "current_id", lambda: "c-other")
    monkeypatch.setattr(server, "_process_alive", lambda pid: True)
    own = {"campaign_id": "c-own", "stage": "running", "owner_pid": os.getpid(), "log": []}
    assert server._reconcile_stale_campaign(own)["stage"] == "stopped"
    dead = {"campaign_id": "c-dead", "stage": "running", "owner_pid": 987654321, "log": []}
    monkeypatch.setattr(server, "_process_alive", lambda pid: False)
    assert server._reconcile_stale_campaign(dead)["stage"] == "stopped"


def test_process_alive_handles_current_and_invalid_pid():
    assert server._process_alive(os.getpid()) is True
    assert server._process_alive(0) is False
    assert server._process_alive(-1) is False
    assert server._process_alive(True) is False
    assert server._process_alive("123") is False


def test_campaign_finishing_and_wait_idle(monkeypatch):
    monkeypatch.setattr(server.manager, "running", lambda: True)
    monkeypatch.setattr(server.manager, "current_id", lambda: "c-done")
    monkeypatch.setattr(server, "load_campaign", lambda cid: {"campaign_id": cid, "stage": "done"})
    assert server._campaign_finishing() is True
    monkeypatch.setattr(server, "load_campaign", lambda cid: {"campaign_id": cid, "stage": "running"})
    assert server._campaign_finishing() is False

    mgr = automation.CampaignManager()
    thread = threading.Thread(target=lambda: None)
    thread.start()
    thread.join()
    mgr._thread = thread
    assert mgr.wait_idle(1.0) is True
    mgr._thread = None
    assert mgr.wait_idle(0.1) is True


def test_sqli_labs_covers_every_lesson_directory():
    app_dir = ROOT / "labs" / "sqli-labs" / "app"
    lesson_dirs = {p.name for p in app_dir.iterdir() if p.is_dir() and p.name.startswith("Less-")}
    assert len(lesson_dirs) == 69
    baselines = _load_json("labs/sqli-labs/baselines.json")
    payloads = _load_jsonl("labs/sqli-labs/payloads.jsonl")

    def lesson_name(path: str) -> str:
        return Path(path).parts[1]

    assert {lesson_name(b["path"]) for b in baselines} == lesson_dirs
    assert {lesson_name(p["path"]) for p in payloads} == lesson_dirs
    # 全部 69 个课程都为基线预留了请求；挑战课先取 Cookie，头部/Cookie 课单独建模。
    assert len(baselines) >= 69
    assert any(b.get("prime") for b in baselines if b["path"] == "/Less-54/")
    assert any(b.get("cookies") for b in baselines if b["path"] == "/Less-21/")
    assert any(p.get("location") == "header" and p["path"] == "/Less-18/" for p in payloads)
    assert any(p.get("location") == "cookie" and p["path"] == "/Less-20/" for p in payloads)
    assert any(p["path"].endswith("/login.php") for p in payloads)
    assert any(p["path"] == "/Less-46/" and p["param"] == "sort" for p in payloads)
    # Less-24 二级注入：注册→登录→改密 的准备请求链与 pass_change 主请求基线/载荷。
    assert any(b["path"] == "/Less-24/pass_change.php" and b.get("pre") for b in baselines)
    less24 = [p for p in payloads if p["path"] == "/Less-24/pass_change.php"]
    assert less24 and all(len(p.get("pre") or []) == 2 for p in less24)
    assert {p["family"] for p in less24} >= {"boolean", "error", "time"}
    assert all("{payload}" in p["pre"][0]["data"]["username"] for p in less24)
    # username 为 varchar(20)：5 位 nonce 加注入原文后不能超过列宽。
    assert max(len(p["raw"]) for p in less24) <= 15


def test_bwapp_dvwa_juiceshop_multi_entry_coverage():
    bwapp_baselines = _load_json("labs/bwapp/baselines.json")
    bwapp_payloads = _load_jsonl("labs/bwapp/payloads.jsonl")
    required_bwapp = {
        "/sqli_1.php", "/sqli_2.php", "/sqli_3.php", "/sqli_4.php", "/sqli_5.php",
        "/sqli_6.php", "/sqli_7.php", "/sqli_8-2.php", "/sqli_9.php", "/sqli_10-2.php",
        "/sqli_11.php", "/sqli_12.php", "/sqli_13.php", "/sqli_14.php", "/sqli_15.php",
        "/sqli_16.php", "/sqli_17.php",
    }
    assert required_bwapp <= {b["path"] for b in bwapp_baselines}
    assert required_bwapp <= {p["path"] for p in bwapp_payloads}
    assert any(b["path"] == "/sqli_8-2.php" and b.get("raw_body") for b in bwapp_baselines)
    assert any(p["path"] == "/sqli_8-2.php" and p.get("location") == "xml" for p in bwapp_payloads)
    assert any(p["path"] == "/sqli_17.php" and p.get("location") == "header" for p in bwapp_payloads)

    for base_file, payload_file in [
        ("labs/dvwa/baselines.json", "labs/dvwa/payloads.jsonl"),
        ("labs/dvwa/medium_baselines.json", "labs/dvwa/medium_payloads.jsonl"),
        ("labs/dvwa/high_baselines.json", "labs/dvwa/high_payloads.jsonl"),
    ]:
        baselines = _load_json(base_file)
        payloads = _load_jsonl(payload_file)
        assert any(b["path"] == "/vulnerabilities/sqli/" or b["path"].endswith("session-input.php") for b in baselines)
        assert any("/vulnerabilities/sqli_blind/" in p["path"] for p in payloads), payload_file
    high = _load_json("labs/dvwa/high_baselines.json")
    assert any(b["path"] == "/vulnerabilities/sqli_blind/" and b.get("cookies") for b in high)
    high_payloads = _load_jsonl("labs/dvwa/high_payloads.jsonl")
    assert any(p["path"] == "/vulnerabilities/sqli_blind/" and p.get("location") == "cookie" for p in high_payloads)

    js_baselines = _load_json("labs/juice-shop/baselines.json")
    js_payloads = _load_jsonl("labs/juice-shop/payloads.jsonl")
    assert any(b["path"] == "/rest/user/login" and b.get("json") for b in js_baselines)
    assert any(p["path"] == "/rest/user/login" and p.get("location") == "body-json" for p in js_payloads)


def test_replay_harness_pre_steps_and_value_override():
    harness = ReplayHarness("http://127.0.0.1:8080", campaign_id="c-2", lab_id="sqli-labs")
    client = _RecordingClient()
    payload = {
        "method": "POST", "path": "/Less-24/pass_change.php", "location": "body-form",
        "param": "password", "raw": "' AND '1'='1'#", "value": "NewPass1", "family": "boolean",
        "extra": {"current_password": "x", "re_password": "NewPass1", "submit": "Reset"},
        "pre": [
            {"method": "POST", "path": "/Less-24/login_create.php",
             "data": {"username": "artex{nonce}{payload}", "password": "x", "submit": "Register"}},
            {"method": "POST", "path": "/Less-24/login.php",
             "data": {"login_user": "artex{nonce}{payload}", "login_password": "x", "mysubmit": "Login"}},
        ],
    }
    sample = harness._send(client, payload)
    assert len(client.calls) == 3
    register = client.calls[0]
    login = client.calls[1]
    assert register[1].endswith("/Less-24/login_create.php")
    assert login[1].endswith("/Less-24/login.php")
    # {payload} 替换为注入原文，{nonce} 为单次随机后缀；两次准备请求使用同一用户名。
    from urllib.parse import parse_qs

    reg_form = parse_qs(register[2]["content"])
    login_form = parse_qs(login[2]["content"])
    username = reg_form["username"][0]
    assert username.endswith("' AND '1'='1'#") and "{nonce}" not in username and "{payload}" not in username
    assert login_form["login_user"][0] == username
    main = client.calls[2]
    assert "NewPass1" in main[2]["content"]
    assert "AND" not in main[2]["content"]
    assert sample.payload["raw"] == "' AND '1'='1'#"
    assert sample.response["pre_statuses"] == [200, 200]


def test_capture_baseline_pre_steps(monkeypatch):
    created = []

    class FakeClient:
        def __init__(self, *args, **kwargs):
            self.calls = []
            created.append(self)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def request(self, method, url, **kwargs):
            self.calls.append((method, url, kwargs))
            return _FakeResponse()

    class Provider:
        def capture_baseline(self, key, request_id, **kwargs):
            return "UPDATE users SET PASSWORD='?' where username='?' and password='?'"

    monkeypatch.setattr(orchestrator.httpx, "Client", FakeClient)
    result = orchestrator.capture_baseline(
        "http://127.0.0.1:8080", "sqli-labs", method="POST",
        path="/Less-24/pass_change.php", param="password", benign="NewPass1",
        provider=Provider(),
        extra_params={"current_password": "x", "re_password": "NewPass1", "submit": "Reset"},
        pre=[
            {"method": "POST", "path": "/Less-24/login_create.php",
             "data": {"username": "{nonce}", "password": "x", "re_password": "x", "submit": "Register"}},
            {"method": "POST", "path": "/Less-24/login.php",
             "data": {"login_user": "{nonce}", "login_password": "x", "mysubmit": "Login"}},
        ],
    )
    assert result["key"] == "sqli-labs|POST|/Less-24/pass_change.php|current_password,password,re_password,submit"
    calls = created[-1].calls
    assert len(calls) == 3
    assert calls[0][1].endswith("/Less-24/login_create.php")
    assert calls[1][1].endswith("/Less-24/login.php")
    assert calls[2][1].endswith("/Less-24/pass_change.php")
    username = calls[0][2]["data"]["username"]
    assert len(username) == 5 and "{nonce}" not in username
    assert calls[1][2]["data"]["login_user"] == username


def test_replay_harness_stops_when_pre_request_is_blocked():
    class BlockedResponse(_FakeResponse):
        status_code = 403
        headers = {"x-gt-request-id": "r-pre", "x-gt-label": "sqli", "x-gt-score": "1.0"}
        content = b'{"blocked": true, "reason": "sqli"}'

    class Client:
        def __init__(self):
            self.calls = []

        def request(self, method, url, **kwargs):
            self.calls.append((method, url, kwargs))
            request = SimpleNamespace(url=url, headers=kwargs.get("headers") or {})
            return BlockedResponse(request)

    harness = ReplayHarness("http://127.0.0.1:8080", campaign_id="c-3", lab_id="sqli-labs")
    client = Client()
    payload = {
        "method": "POST", "path": "/Less-24/pass_change.php", "location": "body-form",
        "param": "password", "raw": "' AND '1'='1'#", "value": "NewPass1", "family": "boolean",
        "pre": [
            {"method": "POST", "path": "/Less-24/login_create.php",
             "data": {"username": "artex{nonce}{payload}", "password": "x", "submit": "Register"}},
            {"method": "POST", "path": "/Less-24/login.php",
             "data": {"login_user": "artex{nonce}{payload}", "login_password": "x", "mysubmit": "Login"}},
        ],
    }
    sample = harness._send(client, payload)
    # 首个准备请求被拦截后，不再发送第二个准备请求或主请求。
    assert len(client.calls) == 1
    assert sample.request_id == "r-pre"
    assert sample.request["method"] == "POST"
    assert sample.request["url"].endswith("/Less-24/login_create.php")
    assert sample.response["status"] == 403
    assert sample.response["pre_statuses"] == [403]
    assert sample.prediction["label"] == "sqli"


def test_sqli_open_redirect_and_csrf_family_gaps_are_covered():
    from groundtruth.attack_types import get_attack_type

    sqli_families = set(get_attack_type("sqli").families)
    assert {"quote_break", "comment"} <= sqli_families

    expected_sqli_families = {
        "labs/dvna/payloads.jsonl": {"boolean", "union", "error", "time", "stacked", "quote_break"},
        "labs/dvwa/payloads.jsonl": {"boolean", "union", "error", "time", "stacked", "quote_break"},
        "labs/dvwa/medium_payloads.jsonl": {"boolean", "union", "error", "time", "stacked", "quote_break"},
        "labs/dvwa/high_payloads.jsonl": {"boolean", "union", "error", "time", "stacked", "quote_break"},
        "labs/juice-shop/payloads.jsonl": {"boolean", "union", "error", "time", "stacked", "quote_break"},
        "labs/bwapp/payloads.jsonl": {"boolean", "union", "error", "time", "stacked", "quote_break"},
        "labs/vulnado/payloads.jsonl": {"boolean", "union", "error", "time", "stacked", "quote_break"},
        "labs/django-nv/payloads.jsonl": {"boolean", "union", "error", "comment", "quote_break"},
        "labs/webgoat/payloads.jsonl": {"boolean", "union", "error", "comment"},
    }
    for path, required in expected_sqli_families.items():
        rows = _load_jsonl(path)
        families = {row["family"] for row in rows}
        assert required <= families, (path, required - families)
        assert all(row["family"] in sqli_families for row in rows), path

    for path in ("labs/dvwa/payloads.jsonl", "labs/dvwa/medium_payloads.jsonl"):
        rows = _load_jsonl(path)
        for endpoint in ("/vulnerabilities/sqli/", "/vulnerabilities/sqli_blind/"):
            endpoint_families = {r["family"] for r in rows if r["path"] == endpoint}
            assert {"stacked", "quote_break"} <= endpoint_families, (path, endpoint)

    high_rows = _load_jsonl("labs/dvwa/high_payloads.jsonl")
    assert any(r["path"].endswith("session-input.php") and r["family"] == "stacked" for r in high_rows)
    for endpoint in ("/vulnerabilities/sqli/session-input.php", "/vulnerabilities/sqli_blind/"):
        assert any(r["path"] == endpoint and r["family"] == "quote_break" for r in high_rows)

    juice_rows = _load_jsonl("labs/juice-shop/payloads.jsonl")
    for endpoint in ("/rest/products/search", "/rest/user/login"):
        assert any(r["path"] == endpoint and r["family"] == "quote_break" for r in juice_rows)

    bwapp_quote = [r for r in _load_jsonl("labs/bwapp/payloads.jsonl") if r["family"] == "quote_break"]
    assert {"/sqli_1.php", "/sqli_7.php", "/sqli_11.php"} <= {r["path"] for r in bwapp_quote}
    assert any("#" in r["raw"] for r in bwapp_quote)
    assert any("-- " in r["raw"] for r in bwapp_quote)

    django_rows = _load_jsonl("labs/django-nv/payloads.jsonl")
    comment_raws = " ".join(r["raw"] for r in django_rows if r["family"] in {"comment", "quote_break"})
    assert "/*" in comment_raws and "-- " in comment_raws

    assert any(r["family"] == "quote_break" and "rick'-- " == r["raw"]
               for r in _load_jsonl("labs/vulnado/payloads.jsonl"))

    redirect_required = {
        "labs/dvwa/payloads-open_redirect-low.jsonl": {"absolute_url", "scheme_relative", "backslash", "encoded"},
        "labs/dvwa/payloads-open_redirect-medium.jsonl": {"scheme_relative", "backslash", "encoded"},
        "labs/dvwa/payloads-open_redirect-high.jsonl": {"keyword_bypass", "encoded"},
    }
    all_redirect_families: set[str] = set()
    for path, required in redirect_required.items():
        rows = _load_jsonl(path)
        families = {r["family"] for r in rows}
        all_redirect_families |= families
        assert required <= families, (path, required - families)
        encoded = [r for r in rows if r["family"] == "encoded"]
        assert encoded and all(r["raw"].startswith("%2f%2f") and r["decoded"].startswith("//evil.example/")
                               for r in encoded)
    assert all_redirect_families == {
        "absolute_url", "scheme_relative", "backslash", "encoded", "keyword_bypass",
    }
    high_redirect = _load_jsonl("labs/dvwa/payloads-open_redirect-high.jsonl")
    assert any(r["family"] == "encoded" and "info.php" in r["decoded"] for r in high_redirect)

    csrf_rows = _load_jsonl("labs/dvwa/payloads-csrf.jsonl")
    assert {"state_change", "token_bypass"} <= {r["family"] for r in csrf_rows}
    token_rows = [r for r in csrf_rows if r["family"] == "token_bypass"]
    assert token_rows and all("user_token" in (r.get("extra") or {}) for r in token_rows)
    assert token_rows and all(r["extra"]["user_token"] == "" for r in token_rows)
