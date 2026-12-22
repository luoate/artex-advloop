"""ARTEX HTTP API 的轻量客户端。

职责：
- 使用 ``httpx`` 与 ARTEX 后端通信，统一处理 JWT Bearer 认证；
- 封装认证（初始化/登录/状态）、LLM 配置、任务（创建/查询/控制/目标）、
  探索图/意图/活动/发现/覆盖度、Token 用量等接口；
- 提供 ``task_detail`` 聚合视图，将多个接口整理为仪表盘所需的数据结构；
- 对可选接口在 400/404/405/501 时降级为默认值，保证前端部分可用。

认证模型：``POST /api/auth/login`` 返回 JWT bearer token，token 仅保存在
当前客户端实例内存中；仪表盘每个会话要求用户连接一次。
"""

from __future__ import annotations

import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlencode

import httpx


# 任务摘要中暴露给前端的字段白名单（避免把大字段或内部字段整体透传）。
TASK_SUMMARY_FIELDS = (
    "id", "name", "description", "status", "paused", "queued", "stop_reason",
    "error", "created_at", "completed_at", "run_seconds", "active_run_seconds",
    "goals_total", "goals_met", "in_flight", "worker_count", "worker_actual_count",
    "last_activity_unix", "findings",
)
# 活动流增量拉取参数：单页上限、单次最多翻页数、每任务保留的最近条目数。
ACTIVITY_PAGE_SIZE = 500
ACTIVITY_MAX_PAGES = 20
ACTIVITY_TAIL_LIMIT = 1000
ACTIVITY_MAX_TASKS = 16


def _as_list(body, key: str) -> list[dict]:
    """从响应体中提取字典列表，兼容“直接返回列表”与“包在字段中”两种形态。

    参数:
        body: 接口返回的 JSON（可能是 list 或 dict）。
        key: 当 body 为 dict 时读取的字段名。

    返回:
        仅包含 dict 元素的列表；形态不符时返回空列表。
    """
    if isinstance(body, list):
        return [item for item in body if isinstance(item, dict)]
    if isinstance(body, dict):
        items = body.get(key)
        if isinstance(items, list):
            return [item for item in items if isinstance(item, dict)]
    return []


def _clip(value, limit: int) -> str:
    """把任意值转为字符串并截断到指定长度，超长时用省略号结尾。

    参数:
        value: 待截断的值；None 视为空串，其它非字符串用 ``str`` 转换。
        limit: 最大长度（字符数）。

    返回:
        长度不超过 ``limit`` 的字符串；被截断时最后一个字符为 ``…``。
    """
    text = value if isinstance(value, str) else ("" if value is None else str(value))
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _task_summary(task: dict) -> dict:
    """按白名单字段抽取任务摘要。

    参数:
        task: 原始任务字典。

    返回:
        仅包含 ``TASK_SUMMARY_FIELDS`` 中且实际存在的字段的字典；
        task 非字典时返回空字典。
    """
    if not isinstance(task, dict):
        return {}
    return {key: task[key] for key in TASK_SUMMARY_FIELDS if key in task}


class ArtexError(RuntimeError):
    """ARTEX 调用错误，携带 HTTP 状态码与业务错误码。

    属性:
        status: HTTP 状态码；本地校验/未连接类错误为 None。
        code: 服务端返回的业务错误码（可能为空串）。
    """

    def __init__(self, message: str, *, status: int | None = None, code: str = ""):
        super().__init__(message)
        self.status = status
        self.code = code


class ArtexClient:
    """ARTEX HTTP API 的轻量客户端。

    认证：``POST /api/auth/login`` 返回 JWT bearer token。token 仅保存在
    内存中；仪表盘每个会话要求用户连接一次。
    """

    def __init__(
        self,
        base_url: str | None = None,
        *,
        timeout_s: float = 30.0,
        transport: httpx.BaseTransport | None = None,
    ):
        """创建客户端。

        参数:
            base_url: ARTEX 服务地址；缺省读取环境变量 ``ARTEX_URL``，
                再缺省为 ``http://127.0.0.1:8787``；末尾斜杠会被去除。
            timeout_s: 请求超时（秒）。
            transport: 可注入的 httpx transport（测试用 mock）。
        """
        self.base_url = (base_url or os.getenv("ARTEX_URL", "http://127.0.0.1:8787")).rstrip("/")
        self.timeout_s = timeout_s
        self._token: str | None = None
        # trust_env=False 避免系统代理拦截发往本机 ARTEX 的请求。
        self._client = httpx.Client(
            timeout=timeout_s, trust_env=False, transport=transport
        )
        # 任务活动增量缓存：task_id -> (最大 seq 游标, 最近活动列表)。
        self._activity_lock = threading.Lock()
        self._activity_cache: dict[str, tuple[int, list[dict]]] = {}

    # --- 生命周期 ---
    def close(self) -> None:
        """关闭底层 httpx 客户端连接。"""
        self._client.close()

    def __enter__(self) -> "ArtexClient":
        """支持 with 语句，返回自身。"""
        return self

    def __exit__(self, *exc) -> None:
        """退出 with 上下文时关闭客户端。"""
        self.close()

    # --- 认证 ---
    def auth_status(self) -> dict:
        """查询 ARTEX 认证状态（是否需要初始化/已登录等），无需 token。"""
        return self._request("GET", "/api/auth/status", auth=False)

    def init_password(self, password: str) -> str:
        """首次初始化管理员密码并保存返回的 token。

        参数:
            password: 要设置的管理员密码。

        返回:
            服务端返回的 token；未返回时为空串。
        """
        body = self._request("POST", "/api/auth/init", json={"password": password}, auth=False)
        self._token = body.get("token")
        return self._token or ""

    def login(self, password: str) -> str:
        """使用固定用户名 ``ARTEX`` 与密码登录并保存 token。

        参数:
            password: 登录密码。

        返回:
            JWT token 字符串。

        异常:
            ArtexError: 服务端未返回 token。
        """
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
        """当前客户端是否持有 token（即已连接 ARTEX）。"""
        return bool(self._token)

    # --- LLM 配置 ---
    def get_llm(self) -> dict:
        """获取当前 LLM 配置。"""
        return self._request("GET", "/api/llm")

    def list_llm_profiles(self) -> list[dict]:
        """列出已保存的 LLM 配置档案。"""
        body = self._request("GET", "/api/llm/profiles")
        # 响应不是 dict（异常形态）时返回空列表。
        return body.get("profiles", []) if isinstance(body, dict) else []

    def save_llm_profile(self, profile: dict) -> dict:
        """保存一条 LLM 配置档案。"""
        return self._request("POST", "/api/llm/profiles", json=profile)

    def activate_llm_profile(self, profile_id: int) -> dict:
        """将指定 id 的 LLM 配置档案设为当前激活档案。"""
        return self._request("POST", "/api/llm/profiles/active", json={"id": profile_id})

    def stats(self, task_id: str = "") -> dict:
        """获取统计信息，可选按任务 id 过滤。"""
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
        """更新 LLM 配置。

        参数:
            provider/model/base_url/api_key/proxy: 模型提供方连接参数。
            context_window_k: 上下文窗口大小（千 token），为 0 时不下发该字段。
            reasoning_effort/thinking_type: 推理强度与思考模式配置。
        """
        payload = {
            "provider": provider,
            "model": model,
            "base_url": base_url,
            "api_key": api_key,
            "proxy": proxy,
            "reasoning_effort": reasoning_effort,
            "thinking_type": thinking_type,
        }
        # 仅在设置了非零窗口时发送，避免覆盖服务端默认值。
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
        """测试 LLM 连接是否可用。

        参数:
            同 ``set_llm``；``profile_id`` 可选，用于基于已保存档案测试。
        """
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

    # --- 任务 ---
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
        """创建一个 ARTEX 任务。

        参数:
            description: 任务自然语言描述。
            goal: 任务目标。
            timeout_seconds: 任务超时秒数（0 表示由服务端决定）。
            worker_count: 并发 worker 数量。
            seed_first_intent: 是否自动播种首个意图。
            name: 可选任务名称，为空时不下发。
        """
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
        """获取指定任务的完整信息。"""
        return self._request("GET", f"/api/tasks/{task_id}")

    def task_token_usage(self, task_id: str) -> dict:
        """获取任务的 token 总用量以及按会话/按 worker 的明细。"""
        query = urlencode({"task": task_id})
        response = self._request("GET", f"/api/exploration/tokens?{query}")
        totals = response.get("total") if isinstance(response, dict) else None
        # total 缺失时视为服务端异常响应，明确报错。
        if not isinstance(totals, dict):
            raise ArtexError("ARTEX returned no task token totals")
        return {
            "total": totals,
            "sessions": response.get("sessions") or [],
            "workers": response.get("workers") or [],
        }

    def task_token_totals(self, task_id: str) -> dict:
        """仅返回任务的 token 总用量字典。"""
        return self.task_token_usage(task_id)["total"]

    def exploration_graph(self, task_id: str) -> dict:
        """获取任务的探索 DAG：节点（start/goal/intent/fact/finding/hint）与边。"""
        query = urlencode({"task": task_id})
        body = self._request("GET", f"/api/exploration/graph?{query}")
        # 必须返回 dict 且包含 nodes 列表，否则认为图数据无效。
        if not isinstance(body, dict) or not isinstance(body.get("nodes"), list):
            raise ArtexError("ARTEX returned no exploration graph")
        return {
            "nodes": body.get("nodes") or [],
            "edges": body.get("edges") or [],
        }

    def task_goals(self, task_id: str) -> list[dict]:
        """获取任务的目标列表。"""
        body = self._request("GET", f"/api/tasks/{task_id}/goals")
        return _as_list(body, "goals")

    def task_scope(self, task_id: str) -> list[dict]:
        """获取任务的作用域/范围定义列表。"""
        body = self._request("GET", f"/api/tasks/{task_id}/scope")
        return _as_list(body, "scope")

    def task_constraints(self, task_id: str) -> list[dict]:
        """获取任务的约束条件列表。"""
        body = self._request("GET", f"/api/tasks/{task_id}/constraints")
        return _as_list(body, "constraints")

    def task_coverage(self, task_id: str) -> dict:
        """获取任务的覆盖度信息；响应非 dict 时返回空字典。"""
        body = self._request("GET", f"/api/tasks/{task_id}/coverage")
        return body if isinstance(body, dict) else {}

    def task_findings(self, task_id: str) -> list[dict]:
        """获取任务的发现（findings）列表。"""
        query = urlencode({"task": task_id})
        body = self._request("GET", f"/api/exploration/findings?{query}")
        return _as_list(body, "findings")

    def exploration_intents(self, task_id: str) -> list[dict]:
        """获取任务的探索意图（intents）列表。"""
        query = urlencode({"task": task_id})
        body = self._request("GET", f"/api/exploration/intents?{query}")
        return _as_list(body, "intents")

    def exploration_activity(self, task_id: str, *, limit: int = 80, since: int = 0) -> list[dict]:
        """获取任务的探索活动（events）分页。

        参数:
            task_id: 任务 id。
            limit: 单页返回的最大条数。
            since: 游标，仅请求 seq 大于该值的活动（0 表示从头开始）。

        返回:
            活动条目字典列表（从响应 ``items`` 字段提取）。
        """
        params = {"task": task_id, "limit": limit}
        # since=0 时不传，避免某些后端将其当作非法游标。
        if since:
            params["since"] = since
        query = urlencode(params)
        body = self._request("GET", f"/api/exploration/activity?{query}")
        return _as_list(body, "items")

    def _recent_activity(self, task_id: str, *, keep: int) -> list[dict]:
        """通过 ``seq`` 游标分页拉取最近的活动记录，并按任务缓存增量游标。

        首次读取从游标 0 翻页拉取历史，之后只请求 ``since=上次最大 seq`` 的新增
        记录；每次最多翻 ``ACTIVITY_MAX_PAGES`` 页、每页 ``ACTIVITY_PAGE_SIZE`` 条。
        单任务仅保留最近 ``ACTIVITY_TAIL_LIMIT`` 条以限制内存占用。

        参数:
            task_id: 任务 id。
            keep: 最终保留最近多少条（按返回顺序截取末尾）。

        返回:
            最近的若干活动条目（可能少于 ``keep``）。
        """
        page_size = ACTIVITY_PAGE_SIZE
        keep = max(0, keep)
        with self._activity_lock:
            cached = self._activity_cache.get(task_id)
            cursor, items = (cached[0], list(cached[1])) if cached else (0, [])
            for _ in range(ACTIVITY_MAX_PAGES):
                batch = self.exploration_activity(task_id, limit=page_size, since=cursor)
                if not batch:
                    break
                items.extend(batch)
                next_cursor = cursor
                for item in batch:
                    try:
                        # 取本批最大 seq，兼容乱序返回。
                        next_cursor = max(next_cursor, int(item.get("seq")))
                    except (TypeError, ValueError):
                        # 缺失或非数值 seq 的条目不影响游标推进。
                        pass
                # 不足一页或游标未前进时结束翻页；末页也要推进游标供下次增量读取。
                stalled = next_cursor <= cursor
                cursor = next_cursor
                if len(batch) < page_size or stalled:
                    break
            if cursor > 0:
                tail = items[-ACTIVITY_TAIL_LIMIT:]
                self._activity_cache.pop(task_id, None)
                self._activity_cache[task_id] = (cursor, tail)
                while len(self._activity_cache) > ACTIVITY_MAX_TASKS:
                    self._activity_cache.pop(next(iter(self._activity_cache)))
                items = tail
        return items[-keep:] if keep else []

    def _optional(self, call, default):
        """调用可选接口，对“接口不存在/不支持”类错误返回默认值。

        仅当 ``ArtexError.status`` 为 400/404/405/501 时降级；其它错误
        （鉴权失败、5xx 等）继续向上抛出。
        """
        try:
            return call()
        except ArtexError as exc:
            if exc.status in (400, 404, 405, 501):
                return default
            raise

    def task_detail(self, task_id: str, *, activity_limit: int = 60) -> dict:
        """为仪表盘聚合整理任务视图（目标、意图、活动、发现、范围等）。

        并发调用多个 ARTEX 接口；除基础任务信息外均为可选，接口不支持时
        以默认空值降级。活动记录会过滤掉 ``usage`` 类型，按 ``seq`` 升序排序后
        取最近 ``activity_limit`` 条并倒序（最新在前）。

        参数:
            task_id: 任务 id。
            activity_limit: 返回的活动条数上限。

        返回:
            精简、截断后的任务详情字典，可直接 JSON 返回给前端。
        """
        # 各区块互不依赖，并发拉取；活动流由 _recent_activity 增量读取。
        with ThreadPoolExecutor(max_workers=8) as executor:
            task_future = executor.submit(self.get_task, task_id)
            goals_future = executor.submit(self._optional, lambda: self.task_goals(task_id), [])
            intents_future = executor.submit(self._optional, lambda: self.exploration_intents(task_id), [])
            # 多取一些活动，避免 usage/错误条目过滤后不足 activity_limit。
            activity_future = executor.submit(
                self._optional,
                lambda: self._recent_activity(task_id, keep=max(activity_limit * 3, 200)),
                [],
            )
            coverage_future = executor.submit(self._optional, lambda: self.task_coverage(task_id), {})
            scope_future = executor.submit(self._optional, lambda: self.task_scope(task_id), [])
            constraints_future = executor.submit(self._optional, lambda: self.task_constraints(task_id), [])
            findings_future = executor.submit(self._optional, lambda: self.task_findings(task_id), [])
            task = task_future.result()
            goals = goals_future.result()
            intents = intents_future.result()
            activity = activity_future.result()
            coverage = coverage_future.result()
            scope = scope_future.result()
            constraints = constraints_future.result()
            findings = findings_future.result()

        def seq_number(item: dict) -> int:
            """排序键：把条目的 seq 解析为整数，失败时按 0 处理。"""
            try:
                return int(item.get("seq"))
            except (TypeError, ValueError):
                return 0

        # 过滤掉 token 用量等非展示型活动，保证时间线只含有效事件。
        events = [
            item
            for item in activity
            if isinstance(item, dict) and item.get("kind") != "usage"
        ]
        events.sort(key=seq_number)
        # 先取最近 activity_limit 条，再逆序得到“最新在前”。
        events = events[-activity_limit:][::-1]

        return {
            "task_id": str(task_id),
            "task": _task_summary(task),
            "goals": [
                {
                    "id": str(goal.get("id") or ""),
                    # 目标文本可能很长，截断到 400 字符保护前端渲染。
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
        """列出任务，兼容返回纯列表或 ``{items: []}`` / ``{tasks: []}`` 结构。"""
        body = self._request("GET", "/api/tasks")
        if isinstance(body, list):
            return body
        return body.get("items") or body.get("tasks") or []

    def control(self, task_ids: list[str], action: str) -> dict:
        """批量控制任务（如 pause/resume 等）。

        参数:
            task_ids: 目标任务 id 列表。
            action: 控制动作字符串，由 ARTEX 服务端解释。
        """
        return self._request(
            "POST", "/api/tasks/control/batch", json={"task_ids": task_ids, "action": action}
        )

    def add_goal(self, task_id: str, text: str, vulnclass: str = "") -> dict:
        """为任务追加一条人工目标。

        ARTEX 会在追加目标时唤醒处于终态的任务，这也是提前 ``goal_met``
        结束的任务得以继续运行的方式。
        """
        payload = {"text": text}
        if vulnclass:
            payload["vulnclass"] = vulnclass
        return self._request("POST", f"/api/tasks/{task_id}/goals", json=payload)

    def health(self) -> dict:
        """调用 ARTEX 健康检查接口（无需认证）。"""
        return self._request("GET", "/api/health", auth=False)

    def wait_terminal(
        self,
        task_id: str,
        *,
        timeout_s: float | None,
        interval_s: float = 5.0,
        on_tick=None,
        stop_event=None,
    ) -> dict:
        """轮询任务直到进入终态（done/failed/timeout）。

        参数:
            task_id: 任务 id。
            timeout_s: 最大等待秒数；None 表示不限制等待时间；超时后暂停任务并返回。
            interval_s: 轮询间隔（秒）。
            on_tick: 可选回调，每次获取到任务状态后调用 ``on_tick(task)``。
            stop_event: 可选 threading.Event；置位时暂停任务并提前返回。

        返回:
            最后一次获取的任务字典；若被用户或上层循环停止，会以
            ``status="stopped_by_user"`` / ``"stopped_by_loop"`` 覆盖状态返回。
        """
        deadline = None if timeout_s is None else time.monotonic() + timeout_s
        last: dict = {}
        while True:
            last = self.get_task(task_id)
            status = last.get("status", "")
            if on_tick is not None:
                on_tick(last)
            if status in ("done", "failed", "timeout"):
                return last
            if stop_event is not None and stop_event.is_set():
                # 用户主动停止：先暂停远端任务，再返回带标记的状态副本。
                self.control([task_id], "pause")
                return dict(last, status="stopped_by_user")
            if deadline is not None and time.monotonic() >= deadline:
                # 等待超时：同样暂停远端任务，避免其继续消耗资源。
                self.control([task_id], "pause")
                return dict(last, status="stopped_by_loop")
            time.sleep(interval_s)

    # --- HTTP 基础 ---
    def _request(self, method: str, path: str, *, json=None, auth: bool = True):
        """发送一次 HTTP 请求并统一处理认证、错误与响应解析。

        参数:
            method: HTTP 方法。
            path: 以 ``/`` 开头的接口路径（可含查询串）。
            json: 作为 JSON 请求体发送的对象。
            auth: 是否需要携带 Bearer token。

        返回:
            解析后的响应对象：有正文时为 JSON（非 JSON 时包装为
            ``{"raw": 文本}``），无正文时为空字典。

        异常:
            ArtexError: 需要认证但未连接（status=None）；或响应状态码 >= 400
                （携带状态码与从响应体解析出的错误码/消息）。
        """
        headers = {}
        if auth:
            if not self._token:
                # 未登录直接失败，避免发送必然 401 的请求。
                raise ArtexError("not connected to ARTEX")
            headers["Authorization"] = f"Bearer {self._token}"

        response = self._client.request(method, self.base_url + path, json=json, headers=headers)
        if response.status_code >= 400:
            code, message = "", response.text
            try:
                body = response.json()
                # 兼容不同版本的错误字段：code/error 与 error/message。
                code = body.get("code", "") or body.get("error", "")
                message = body.get("error") or body.get("message") or response.text
            except ValueError:
                # 非 JSON 错误响应：保留原始文本作为消息。
                pass
            raise ArtexError(f"{response.status_code} {code}: {message}", status=response.status_code, code=code)
        if not response.content:
            # 204/空响应统一返回空字典，简化调用方处理。
            return {}
        try:
            return response.json()
        except ValueError:
            # 响应声明为 JSON 但无法解析时保留原文，避免丢信息。
            return {"raw": response.text}
