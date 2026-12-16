from __future__ import annotations

import os
import time
from urllib.parse import urlencode

import httpx


TASK_SUMMARY_FIELDS = (
    "id", "name", "description", "status", "paused", "queued", "stop_reason",
    "error", "created_at", "completed_at", "run_seconds", "active_run_seconds",
    "goals_total", "goals_met", "in_flight", "worker_count", "worker_actual_count",
    "last_activity_unix", "findings",
)


def _as_list(body, key: str) -> list[dict]:
    if isinstance(body, list):
        return [item for item in body if isinstance(item, dict)]
    if isinstance(body, dict):
        items = body.get(key)
        if isinstance(items, list):
            return [item for item in items if isinstance(item, dict)]
    return []


def _clip(value, limit: int) -> str:
    text = value if isinstance(value, str) else ("" if value is None else str(value))
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _task_summary(task: dict) -> dict:
    if not isinstance(task, dict):
        return {}
    return {key: task[key] for key in TASK_SUMMARY_FIELDS if key in task}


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

    def task_goals(self, task_id: str) -> list[dict]:
        body = self._request("GET", f"/api/tasks/{task_id}/goals")
        return _as_list(body, "goals")

    def task_scope(self, task_id: str) -> list[dict]:
        body = self._request("GET", f"/api/tasks/{task_id}/scope")
        return _as_list(body, "scope")

    def task_constraints(self, task_id: str) -> list[dict]:
        body = self._request("GET", f"/api/tasks/{task_id}/constraints")
        return _as_list(body, "constraints")

    def task_coverage(self, task_id: str) -> dict:
        body = self._request("GET", f"/api/tasks/{task_id}/coverage")
        return body if isinstance(body, dict) else {}

    def task_findings(self, task_id: str) -> list[dict]:
        query = urlencode({"task": task_id})
        body = self._request("GET", f"/api/exploration/findings?{query}")
        return _as_list(body, "findings")

    def exploration_intents(self, task_id: str) -> list[dict]:
        query = urlencode({"task": task_id})
        body = self._request("GET", f"/api/exploration/intents?{query}")
        return _as_list(body, "intents")

    def exploration_activity(self, task_id: str, *, limit: int = 80, since: int = 0) -> list[dict]:
        params = {"task": task_id, "limit": limit}
        if since:
            params["since"] = since
        query = urlencode(params)
        body = self._request("GET", f"/api/exploration/activity?{query}")
        return _as_list(body, "items")

    def _recent_activity(self, task_id: str, *, keep: int) -> list[dict]:
        page_size = 500
        cursor = 0
        items: list[dict] = []
        for _ in range(20):
            batch = self.exploration_activity(task_id, limit=page_size, since=cursor)
            if not batch:
                break
            items.extend(batch)
            next_cursor = cursor
            for item in batch:
                try:
                    next_cursor = max(next_cursor, int(item.get("seq")))
                except (TypeError, ValueError):
                    pass
            if len(batch) < page_size or next_cursor <= cursor:
                break
            cursor = next_cursor
        return items[-keep:]

    def _optional(self, call, default):
        try:
            return call()
        except ArtexError as exc:
            if exc.status in (400, 404, 405, 501):
                return default
            raise

    def task_detail(self, task_id: str, *, activity_limit: int = 60) -> dict:
        """Curated task view (goals, activity, findings, scope) for the dashboard."""
        task = self.get_task(task_id)
        goals = self._optional(lambda: self.task_goals(task_id), [])
        intents = self._optional(lambda: self.exploration_intents(task_id), [])
        activity = self._optional(
            lambda: self._recent_activity(task_id, keep=max(activity_limit * 3, 200)),
            [],
        )
        coverage = self._optional(lambda: self.task_coverage(task_id), {})
        scope = self._optional(lambda: self.task_scope(task_id), [])
        constraints = self._optional(lambda: self.task_constraints(task_id), [])
        findings = self._optional(lambda: self.task_findings(task_id), [])

        def seq_number(item: dict) -> int:
            try:
                return int(item.get("seq"))
            except (TypeError, ValueError):
                return 0

        events = [
            item
            for item in activity
            if isinstance(item, dict) and item.get("kind") != "usage"
        ]
        events.sort(key=seq_number)
        events = events[-activity_limit:][::-1]

        return {
            "task_id": str(task_id),
            "task": _task_summary(task),
            "goals": [
                {
                    "id": str(goal.get("id") or ""),
                    "text": _clip(goal.get("text"), 400),
                    "state": goal.get("state") or "",
                    "vulnclass": goal.get("vulnclass") or "",
                    "origin": goal.get("origin") or "",
                    "ts": goal.get("ts") or "",
                }
                for goal in goals
                if isinstance(goal, dict)
            ],
            "intents": [
                {
                    "id": str(intent.get("id") or ""),
                    "state": intent.get("state") or "",
                    "type": intent.get("type") or "",
                    "origin": intent.get("origin") or "",
                    "priority": intent.get("priority"),
                    "ts": intent.get("ts") or "",
                }
                for intent in intents
                if isinstance(intent, dict)
            ],
            "activity": [
                {
                    "seq": str(item.get("seq") or ""),
                    "ts": item.get("ts") or "",
                    "worker": item.get("worker") or "",
                    "kind": item.get("kind") or "",
                    "is_error": bool(item.get("is_error")),
                    "summary": _clip(item.get("summary"), 800),
                    "tool": item.get("tool") or "",
                    "intent_id": str(item.get("intent_id") or ""),
                }
                for item in events
            ],
            "coverage": coverage,
            "scope": [item for item in scope if isinstance(item, dict)],
            "constraints": [item for item in constraints if isinstance(item, dict)],
            "findings": [
                {
                    "id": str(finding.get("id") or ""),
                    "finding_id": str(finding.get("finding_id") or ""),
                    "vulnclass": finding.get("vulnclass") or "",
                    "name": finding.get("name") or "",
                    "severity": finding.get("severity") or "",
                    "status": finding.get("status") or "",
                    "summary": _clip(finding.get("summary"), 1200),
                    "ts": finding.get("ts") or "",
                }
                for finding in findings
                if isinstance(finding, dict)
            ],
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
