"""实验（campaign）阶段汇总与任务级 token 计量快照。

本模块把一轮实验记录（campaign 字典，来自 loop/automation.py 的持久化）
转换成控制台首页/概览页所需的只读视图：
1. 根据 campaign 的阶段字段与日志时间戳推断五个阶段（实验准备、基线采集、
   任务执行、网关录制、评估归档）的状态与时间点；
2. 解析本轮关联的 ARTEX 任务 ID，并读取/保存该任务的 token 用量快照
   （reports/token-usage/<campaign_id>.json）。

与项目其他模块的关系：
- dashboard/server.py 的 ``/api/campaigns/{campaign_id}/overview`` 调用
  ``campaign_overview``；``/api/campaigns/{campaign_id}/token-usage`` 调用
  ``save_token_snapshot``；
- dashboard/server.py 中 ``task_id_for`` 也被用于校验 ARTEX 任务关联；
- 所有函数都只做纯数据校验/转换，不依赖网络或数据库。
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

# 阶段定义：(内部键, 界面展示标题)，顺序即前端展示顺序。
PHASES = (
    ("prepare", "实验准备"),
    ("baseline", "基线采集"),
    ("task", "任务执行"),
    ("capture", "网关录制"),
    ("archive", "评估归档"),
)
# campaign.stage 字段到当前所处阶段的映射；用于标记前端“current”状态。
STAGE_PHASE = {
    "created": "prepare", "baseline": "baseline", "running": "task",
    "collecting": "capture", "evaluating": "archive",
}
# ARTEX 用量接口返回的四类 token 计数（输入、输出、缓存读、缓存写）。
TOKEN_FIELDS = ("input_tokens", "output_tokens", "cache_read_tokens", "cache_write_tokens")


def _count(value) -> int | None:
    """把值规范化为非负安全整数；非法值返回 None。

    使用 ``type(value) is int`` 而非 ``isinstance``，以排除 bool（True/False
    是 int 子类会被误当作 1/0）；上限 2**53-1 对应 JavaScript 安全整数范围，
    防止前端 JSON 解析丢精度。
    """
    return value if type(value) is int and 0 <= value <= 2**53 - 1 else None


def _timestamp(value) -> str | None:
    """校验并规范化 ISO-8601 时间戳字符串；必须带时区，否则返回 None。

    解析失败或缺少 tzinfo 的值会被丢弃（无时区的时间无法跨时区比较/展示）。
    返回 ``datetime.isoformat()`` 标准化后的字符串。
    """
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed.isoformat() if parsed.tzinfo else None


def _origin(value) -> str | None:
    """提取 URL 的 origin（scheme://host[:port]），用于展示目标站点来源。

    只接受 http/https 且必须有主机名；非法 URL（urlsplit 抛 ValueError）返回
    None。IPv6 主机地址会补上方括号（如 ``[::1]``）保证输出为合法 URL；
    该函数会丢弃路径、查询串、用户信息等敏感/冗余部分。
    """
    if not isinstance(value, str):
        return None
    try:
        parsed = urlsplit(value)
        host, port = parsed.hostname, parsed.port
    except ValueError:
        return None
    if parsed.scheme not in ("http", "https") or not host:
        return None
    # IPv6 地址本身含冒号，拼接端口前需要加方括号。
    host = f"[{host}]" if ":" in host else host
    return f"{parsed.scheme}://{host}" + (f":{port}" if port is not None else "")


def task_id_for(campaign: dict) -> str | None:
    """从 campaign 记录中提取合法的 ARTEX 任务 ID。

    合法条件：字符串、纯 ASCII 十进制数字、长度 1~19（对应无符号 64 位整数
    范围），避免把任意字符串拼接到 ARTEX API 路径造成注入或越界。不合法返回 None。
    """
    value = campaign.get("task_id")
    if isinstance(value, str) and value.isascii() and value.isdecimal() and 1 <= len(value) <= 19:
        return value
    return None


def _phase_times(campaign: dict) -> dict[str, str]:
    """从 campaign 日志中解析各阶段首次出现的时间戳。

    campaign 的 ``log`` 是形如 ``"<ISO时间> <消息>"`` 的字符串列表：
    - 消息以“采集基线”开头 → baseline 阶段；
    - 消息以“ARTEX 任务已创建:”开头 → task 阶段；
    - 消息以“评估完成:”或“模拟评估完成:”开头 → archive 阶段。
    使用 ``setdefault`` 只记录每阶段首次时间；解析失败的时间戳会跳过。
    返回 ``{phase: ISO时间字符串}``。
    """
    times = {}
    markers = {
        "采集基线": "baseline",
        "ARTEX 任务已创建:": "task",
        "评估完成:": "archive",
        "模拟评估完成:": "archive",
    }
    for entry in campaign.get("log") or []:
        if not isinstance(entry, str):
            continue
        # partition 只按首个空格切分，保留后续消息全文（消息内部可含空格）。
        stamp, _, message = entry.partition(" ")
        if observed := _timestamp(stamp):
            for prefix, phase in markers.items():
                if message.startswith(prefix):
                    times.setdefault(phase, observed)
    return times


def campaign_overview(campaign: dict, lab: str | None, usage_path: Path) -> dict:
    """构造单轮实验的概览视图（阶段状态、目标来源、计数、token 用量）。

    参数：
    - ``campaign``：持久化的 campaign 记录字典（必须含 ``campaign_id``）；
    - ``lab``：已验证的靶场 ID，未知时为 None；
    - ``usage_path``：本轮 token 用量快照文件路径。

    阶段状态判定（state 字段）：
    - ``current``：campaign.stage 映射到的当前阶段（见 STAGE_PHASE）；
    - ``observed``：由时间戳、基线列表、task_id、录制计数或 done 阶段推断
      “确实发生过”的阶段；
    - ``unknown``：其余无法确认的阶段。

    返回 dict：campaign_id、task_id、lab、target_origin、mode、requests
    （网关录制请求数）、samples（样本数）、phases 列表、token_usage（无
    task_id 或快照不可用时为 None）。注意 ``mode`` 只接受 live/simulated。
    """
    stage = campaign.get("stage")
    task_id = task_id_for(campaign)
    times = _phase_times(campaign)
    # 启动时间作为“实验准备”阶段的准确时间点。
    if started_at := _timestamp(campaign.get("started_at")):
        times["prepare"] = started_at
    # 已结束的实验用 finished_at 作为归档阶段的最终时间。
    if stage == "done" and (finished_at := _timestamp(campaign.get("finished_at"))):
        times["archive"] = finished_at

    captures = _count(campaign.get("records_captured"))
    samples = _count(campaign.get("samples"))
    confirmed = set(times)
    # 以下为补充推断：即使日志里没出现对应文字，也能确认阶段已发生。
    if campaign.get("baselines"):
        confirmed.add("baseline")
    if task_id or (campaign.get("mode") == "simulated" and captures):
        confirmed.add("task")
    if captures:
        confirmed.add("capture")
    if stage == "done":
        confirmed.add("archive")

    return {
        "campaign_id": campaign["campaign_id"],
        "task_id": task_id,
        "lab": lab,
        "target_origin": _origin(campaign.get("target")),
        "mode": campaign.get("mode") if campaign.get("mode") in ("live", "simulated") else None,
        "requests": captures,
        "samples": samples,
        "phases": [
            {
                "label": title,
                # 三态优先级：当前阶段 > 已观测到 > 未知。
                "state": "current" if STAGE_PHASE.get(stage) == key else
                "observed" if key in confirmed else "unknown",
                "at": times.get(key),
            }
            for key, title in PHASES
        ],
        "token_usage": read_token_snapshot(usage_path, task_id) if task_id else None,
    }


def _token_counts(values: dict) -> dict:
    """提取并校验四类 token 计数；input/output 缺失时抛 ValueError。

    缺失的 cache 计数保持 None（不强制为 0）；但 input_tokens 与
    output_tokens 是必备总量，缺失说明上游返回结构异常，直接拒绝。
    """
    counts = {key: _count(values.get(key)) for key in TOKEN_FIELDS}
    if counts["input_tokens"] is None or counts["output_tokens"] is None:
        raise ValueError("missing ARTEX token totals")
    return counts


def _token_breakdown(values) -> list[dict]:
    """把按会话/按 worker 的 token 明细规范化为列表。

    每个条目须为 dict，名称依次取 ``name`` / ``session`` / ``worker``，
    去除首尾空白后截断到 120 字符，空白名称跳过；四类计数非法按 0 计，
    全为 0 的空条目也跳过；最多处理前 64 条，防止超大响应拖垮页面。
    非 list 输入返回空列表。
    （原英文 docstring：Per-session / per-worker rows; malformed or partial rows are dropped.）
    """
    if not isinstance(values, list):
        return []
    rows = []
    for item in values[:64]:
        if not isinstance(item, dict):
            continue
        name = item.get("name") or item.get("session") or item.get("worker")
        if not isinstance(name, str) or not name.strip():
            continue
        counts = {key: _count(item.get(key)) or 0 for key in TOKEN_FIELDS}
        if not any(counts.values()):
            continue
        rows.append({"name": name.strip()[:120], **counts})
    return rows


def read_token_snapshot(path: Path, task_id: str) -> dict | None:
    """读取指定 ARTEX 任务的本地 token 用量快照；不可用/不匹配时返回 None。

    校验逻辑：
    - JSON 必须是 dict 且 ``task_id`` 与请求一致（防止复用旧文件）；
    - ``recorded_at`` 必须是带时区的合法时间戳；
    - 总量必须通过 ``_token_counts`` 校验（缺失 input/output 抛 ValueError）；
    - 可选的 sessions/workers 明细仅在非空时写入快照。
    任何文件不存在、JSON 损坏、字段缺失等错误（OSError/ValueError）都被吞掉
    并返回 None，让调用方按“无快照”处理。
    """
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or data.get("task_id") != task_id:
            return None
        stamp = _timestamp(data.get("recorded_at"))
        if stamp:
            snapshot = {"task_id": task_id, "recorded_at": stamp, **_token_counts(data)}
            sessions = _token_breakdown(data.get("sessions"))
            workers = _token_breakdown(data.get("workers"))
            if sessions:
                snapshot["sessions"] = sessions
            if workers:
                snapshot["workers"] = workers
            return snapshot
    except (OSError, ValueError):
        pass
    return None


def save_token_snapshot(path: Path, task_id: str, values: dict) -> dict:
    """把 ARTEX 返回的 token 用量规范化后原子写入本地快照并回读返回。

    参数：
    - ``path``：快照文件路径（reports/token-usage/<campaign_id>.json）；
    - ``task_id``：ARTEX 任务 ID；
    - ``values``：ARTEX 用量响应，可能把总量放在 ``total`` 子字典中，也可能
      直接平铺在顶层，两者都兼容。

    实现要点：
    - 先在父目录下创建临时目录写完整文件，再用 ``Path.replace`` 原子替换，
      避免进程中断留下半截 JSON；
    - sessions/workers 明细存在时才写入；
    - 写入后调用 ``read_token_snapshot`` 回读以返回与磁盘一致的规范化结构，
      回读失败则退回内存中的 snapshot。

    异常：``_token_counts`` 在缺少必要总量时抛 ValueError；磁盘错误抛 OSError。
    """
    totals = values.get("total") if isinstance(values.get("total"), dict) else values
    snapshot = {
        "task_id": task_id,
        "recorded_at": datetime.now(timezone.utc).isoformat(),
        **_token_counts(totals),
    }
    sessions = _token_breakdown(values.get("sessions"))
    workers = _token_breakdown(values.get("workers"))
    if sessions:
        snapshot["sessions"] = sessions
    if workers:
        snapshot["workers"] = workers
    path.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=path.parent) as pending:
        # 临时目录与目标文件位于同一文件系统，replace 才能保证原子性。
        temp = Path(pending) / path.name
        temp.write_text(json.dumps(snapshot, indent=2) + "\n", encoding="utf-8")
        temp.replace(path)
    return read_token_snapshot(path, task_id) or snapshot
