"""CSRF 浏览器验证桥接：通过 Node + Playwright 执行真实浏览器攻击与状态检查。"""
from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
from pathlib import Path

import httpx
from typing import Callable

PROBE_SCRIPT = Path(__file__).with_name("browser_probe.cjs")


def parse_cookie_header(cookie_header: str) -> list[dict]:
    """把 ``a=1; b=2`` 形式的 Cookie 头解析为 Playwright cookie 列表。"""
    cookies: list[dict] = []
    for item in str(cookie_header or "").split(";"):
        name, sep, value = item.strip().partition("=")
        if not sep or not name.strip():
            continue
        cookies.append({"name": name.strip(), "value": value.strip()})
    return cookies


def _node_bin() -> str:
    return os.getenv("ARTEX_NODE_BIN") or shutil.which("node") or "node"


def run_probe(payload: dict, *, timeout_s: float = 45.0) -> dict:
    """调用 Node 浏览器探针并解析 JSON 输出。"""
    probe = Path(os.getenv("ARTEX_BROWSER_PROBE", str(PROBE_SCRIPT)))
    try:
        completed = subprocess.run(
            [_node_bin(), str(probe)],
            input=json.dumps(payload, ensure_ascii=False),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
            cwd=str(Path(__file__).resolve().parent.parent),
        )
    except FileNotFoundError:
        return {"ok": False, "error": "node_not_found"}
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "browser_timeout"}
    except OSError as exc:
        return {"ok": False, "error": str(exc)}
    lines = [line.strip() for line in (completed.stdout or "").splitlines() if line.strip()]
    parsed = None
    for line in reversed(lines):
        try:
            candidate = json.loads(line)
        except ValueError:
            continue
        if isinstance(candidate, dict):
            parsed = candidate
            break
    if parsed is None:
        return {
            "ok": False,
            "error": "browser_probe_failed",
            "stderr": (completed.stderr or "")[-500:],
        }
    if completed.returncode != 0 and parsed.get("ok"):
        parsed = {**parsed, "ok": False, "error": parsed.get("error") or "browser_probe_exit"}
    return parsed


def csrf_browser_attack(
    target_url: str,
    fields: dict,
    *,
    method: str = "GET",
    cookies: list[dict] | None = None,
    cookie_url: str = "",
    timeout_s: float = 45.0,
) -> dict:
    """在真实浏览器中从攻击者页面自动提交跨站表单到目标 URL。"""
    result = run_probe({
        "action": "csrf_attack",
        "target_url": target_url,
        "method": method,
        "fields": fields,
        "cookies": cookies or [],
        "cookie_url": cookie_url or target_url,
        "timeout_ms": int(timeout_s * 1000),
    }, timeout_s=timeout_s)
    if result.get("ok"):
        try:
            result["body"] = base64.b64decode(result.get("body_b64") or "")
        except ValueError:
            result["body"] = b""
    return result


def verify_login_password(
    url: str,
    username: str,
    password: str,
    success_text: str,
    *,
    cookies: list[dict] | None = None,
    cookie_url: str = "",
    username_field: str = "username",
    password_field: str = "password",
    timeout_s: float = 45.0,
) -> dict:
    """在真实浏览器中以给定密码提交登录/凭据检查表单并核对成功文案。"""
    return run_probe({
        "action": "login_check",
        "url": url,
        "username": username,
        "password": password,
        "success_text": success_text,
        "cookies": cookies or [],
        "cookie_url": cookie_url or url,
        "username_field": username_field,
        "password_field": password_field,
        "timeout_ms": int(timeout_s * 1000),
    }, timeout_s=timeout_s)


def render_dom_html(
    url: str,
    *,
    selector: str = "",
    wait_ms: int = 1200,
    cookies: list[dict] | None = None,
    timeout_s: float = 65.0,
) -> dict:
    """在真实浏览器中渲染页面并返回渲染后的 DOM HTML（用于 DOM XSS 验证）。"""
    return run_probe({
        "action": "dom_html",
        "url": url,
        "selector": selector,
        "wait_ms": wait_ms,
        "cookies": cookies or [],
        "timeout_ms": int(timeout_s * 1000),
    }, timeout_s=timeout_s)


def _project_root() -> Path:
    return Path(__file__).resolve().parent.parent


def load_session_cookies(session_path: str, *, root: Path | None = None) -> tuple[list[dict], str]:
    """读取会话 JSON 的 Cookie 头，返回 (cookie 列表, 原始 Cookie 头)。"""
    if not session_path:
        return [], ""
    path = Path(session_path)
    if not path.is_absolute():
        path = (root or _project_root()) / path
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return [], ""
    headers = data.get("headers") if isinstance(data, dict) else None
    if not isinstance(headers, dict):
        return [], ""
    cookie_header = ""
    for key, value in headers.items():
        if str(key).lower() == "cookie":
            cookie_header = str(value)
            break
    return parse_cookie_header(cookie_header), cookie_header


def resolve_state_cookies(config: dict, *, root: Path | None = None) -> tuple[list[dict], str]:
    """从 state_verification 配置或 session 文件解析 Cookie。"""
    cookies = [dict(item) for item in (config.get("cookies") or []) if isinstance(item, dict)]
    cookie_header = str(config.get("cookie_header") or "")
    session_path = str(config.get("session") or "")
    if session_path:
        session_cookies, session_header = load_session_cookies(session_path, root=root)
        if not cookies:
            cookies = session_cookies
        if not cookie_header:
            cookie_header = session_header
    if not cookie_header and cookies:
        cookie_header = "; ".join(
            f"{item.get('name')}={item.get('value')}" for item in cookies if item.get("name")
        )
    return cookies, cookie_header


def restore_state(config: dict, *, root: Path | None = None, timeout_s: float = 10.0) -> bool:
    """按 state_verification.restore 配置恢复靶场状态，失败返回 False。"""
    restore = config.get("restore") if isinstance(config, dict) else None
    if not isinstance(restore, dict) or not restore.get("url"):
        return False
    _cookies, cookie_header = resolve_state_cookies(config, root=root)
    headers = {"cookie": cookie_header} if cookie_header else {}
    method = str(restore.get("method") or "GET").upper()
    params = restore.get("params") if isinstance(restore.get("params"), dict) else None
    data = restore.get("data") if isinstance(restore.get("data"), dict) else None
    try:
        with httpx.Client(timeout=timeout_s, trust_env=False, follow_redirects=False) as client:
            response = client.request(
                method, str(restore["url"]), params=params, data=data, headers=headers,
            )
        return 200 <= response.status_code < 400
    except httpx.HTTPError:
        return False
