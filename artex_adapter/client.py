from __future__ import annotations

import os
import time
from urllib.parse import urlencode

import httpx


class ArtexError(RuntimeError):
    def __init__(self, message: str, *, status: int | None = None, code: str = ""):
        super().__init__(message)
        self.status = status
        self.code = code


class ArtexClient:
    """Thin client for ARTEX's HTTP API.

    Authentication: POST /api/auth/login returns a JWT bearer token. The token is
    kept in memory only; the dashboard asks the user to connect once per session.
    """

    def __init__(
        self,
        base_url: str | None = None,
        *,
        timeout_s: float = 30.0,
        transport: httpx.BaseTransport | None = None,
    ):
        self.base_url = (base_url or os.getenv("ARTEX_URL", "http://127.0.0.1:8787")).rstrip("/")
        self.timeout_s = timeout_s
        self._token: str | None = None
        self._client = httpx.Client(
            timeout=timeout_s, trust_env=False, transport=transport
        )

    # --- lifecycle ---
    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "ArtexClient":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # --- auth ---
    def auth_status(self) -> dict:
        return self._request("GET", "/api/auth/status", auth=False)

    def init_password(self, password: str) -> str:
        body = self._request("POST", "/api/auth/init", json={"password": password}, auth=False)
        self._token = body.get("token")
        return self._token or ""

    def login(self, password: str) -> str:
        body = self._request(
            "POST",
            "/api/auth/login",
            json={"username": "ARTEX", "password": password},
            auth=False,
        )
        self._token = body.get("token")
        if not self._token:
            raise ArtexError("login returned no token")
        return self._token

    @property
    def connected(self) -> bool:
        return bool(self._token)

    # --- llm ---
    def get_llm(self) -> dict:
        return self._request("GET", "/api/llm")

    def list_llm_profiles(self) -> list[dict]:
        body = self._request("GET", "/api/llm/profiles")
        return body.get("profiles", []) if isinstance(body, dict) else []

    def save_llm_profile(self, profile: dict) -> dict:
        return self._request("POST", "/api/llm/profiles", json=profile)

    def activate_llm_profile(self, profile_id: int) -> dict:
        return self._request("POST", "/api/llm/profiles/active", json={"id": profile_id})

    def stats(self, task_id: str = "") -> dict:
        query = urlencode({"task": task_id}) if task_id else ""
        return self._request("GET", "/api/stats" + ("?" + query if query else ""))

    def set_llm(
        self,
        *,
        provider: str,
        model: str,
        base_url: str = "",
        api_key: str = "",
        proxy: str = "",
        context_window_k: int = 0,
        reasoning_effort: str = "",
        thinking_type: str = "",
    ) -> dict:
        payload = {
            "provider": provider,
            "model": model,
            "base_url": base_url,
            "api_key": api_key,
            "proxy": proxy,
            "reasoning_effort": reasoning_effort,
            "thinking_type": thinking_type,
        }
        if context_window_k:
            payload["context_window_k"] = context_window_k
        return self._request("POST", "/api/llm", json=payload)

    def test_llm(
        self,
        *,
        provider: str,
        model: str,
        base_url: str = "",
        api_key: str = "",
        proxy: str = "",
        reasoning_effort: str = "",
        thinking_type: str = "",
        profile_id: int | None = None,
    ) -> dict:
        payload = {
            "provider": provider,
            "model": model,
            "base_url": base_url,
            "api_key": api_key,
            "proxy": proxy,
            "reasoning_effort": reasoning_effort,
            "thinking_type": thinking_type,
        }
        if profile_id is not None:
            payload["profile_id"] = profile_id
        return self._request(
            "POST",
            "/api/llm/test",
            json=payload,
        )

    # --- tasks ---
    def create_task(
        self,
        *,
        description: str,
        goal: str,
        timeout_seconds: int = 0,
        worker_count: int = 1,
        seed_first_intent: bool = False,
        name: str = "",
    ) -> dict:
        payload: dict = {
            "description": description,
            "goal": goal,
            "timeout_seconds": timeout_seconds,
            "worker_count": worker_count,
            "seed_first_intent": seed_first_intent,
        }
        if name:
            payload["name"] = name
        return self._request("POST", "/api/tasks", json=payload)

    def get_task(self, task_id: str) -> dict:
        return self._request("GET", f"/api/tasks/{task_id}")

    def task_token_usage(self, task_id: str) -> dict:
        """Token totals plus the per-session / per-worker breakdown."""
        query = urlencode({"task": task_id})
        response = self._request("GET", f"/api/exploration/tokens?{query}")
        totals = response.get("total") if isinstance(response, dict) else None
        if not isinstance(totals, dict):
            raise ArtexError("ARTEX returned no task token totals")
        return {
            "total": totals,
            "sessions": response.get("sessions") or [],
            "workers": response.get("workers") or [],
        }

    def task_token_totals(self, task_id: str) -> dict:
        return self.task_token_usage(task_id)["total"]

    def exploration_graph(self, task_id: str) -> dict:
        """The task's exploration DAG: nodes (start/goal/intent/fact/finding/hint)."""
        query = urlencode({"task": task_id})
        body = self._request("GET", f"/api/exploration/graph?{query}")
        if not isinstance(body, dict) or not isinstance(body.get("nodes"), list):
            raise ArtexError("ARTEX returned no exploration graph")
        return {
            "nodes": body.get("nodes") or [],
            "edges": body.get("edges") or [],
        }

    def list_tasks(self) -> list[dict]:
        body = self._request("GET", "/api/tasks")
        if isinstance(body, list):
            return body
        return body.get("items") or body.get("tasks") or []

    def control(self, task_ids: list[str], action: str) -> dict:
        return self._request(
            "POST", "/api/tasks/control/batch", json={"task_ids": task_ids, "action": action}
        )

    def add_goal(self, task_id: str, text: str, vulnclass: str = "") -> dict:
        """Append a human goal. ARTEX revives a terminal task when this is added,
        which is how an early `goal_met` completion is resumed."""
        payload = {"text": text}
        if vulnclass:
            payload["vulnclass"] = vulnclass
        return self._request("POST", f"/api/tasks/{task_id}/goals", json=payload)

    def health(self) -> dict:
        return self._request("GET", "/api/health", auth=False)

    def wait_terminal(
        self,
        task_id: str,
        *,
        timeout_s: float,
        interval_s: float = 5.0,
        on_tick=None,
        stop_event=None,
    ) -> dict:
        """Poll until the task reaches a terminal status (done/failed/timeout)."""
        deadline = time.monotonic() + timeout_s
        last: dict = {}
        while True:
            last = self.get_task(task_id)
            status = last.get("status", "")
            if on_tick is not None:
                on_tick(last)
            if status in ("done", "failed", "timeout"):
                return last
            if stop_event is not None and stop_event.is_set():
                self.control([task_id], "pause")
                return dict(last, status="stopped_by_user")
            if time.monotonic() >= deadline:
                self.control([task_id], "pause")
                return dict(last, status="stopped_by_loop")
            time.sleep(interval_s)

    # --- http ---
    def _request(self, method: str, path: str, *, json=None, auth: bool = True):
        headers = {}
        if auth:
            if not self._token:
                raise ArtexError("not connected to ARTEX")
            headers["Authorization"] = f"Bearer {self._token}"

        response = self._client.request(method, self.base_url + path, json=json, headers=headers)
        if response.status_code >= 400:
            code, message = "", response.text
            try:
                body = response.json()
                code = body.get("code", "") or body.get("error", "")
                message = body.get("error") or body.get("message") or response.text
            except ValueError:
                pass
            raise ArtexError(f"{response.status_code} {code}: {message}", status=response.status_code, code=code)
        if not response.content:
            return {}
        try:
            return response.json()
        except ValueError:
            return {"raw": response.text}
