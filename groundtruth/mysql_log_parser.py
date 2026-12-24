"""MySQL/MariaDB general log（通用查询日志）解析与按请求归组。

职责：
1. 逐行解析 MySQL 8 与 MariaDB/旧格式的 general log，产出 ``Statement`` 列表；
2. 识别实验靶场适配器在请求开始时写入的 ``set @gt_req = '<request_id>'``
   标记，把同一连接（线程）后续的语句归属到对应请求；
3. 过滤建连、切换库等“管道类”语句，只保留真正访问数据的查询。

多个靶场与模型服务通过该模块把数据库侧的真实执行记录映射回网关请求 id，
作为服务端真值判定的原始输入。
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# MySQL 8 文件日志格式：
#   2026-12-11T12:34:56.123456Z	   12 Query	SELECT ...
# MariaDB / 旧版制表符格式：
#   261211 22:03:56	    38 Query	SELECT ...
# MariaDB 对与上一行处于同一秒的记录会省略时间戳：
#   \t\t    38 Init DB	security
# 正则同时兼容 ISO 时间戳（带 T/空格、可选小数秒和 Z）与 YYMMDD HH:MM:SS。
LOG_LINE_RE = re.compile(
    r"^(?P<ts>(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)"
    r"|\d{6}\s+\d{1,2}:\d{2}:\d{2})"
    r"\s+(?P<thread>\d+)\s+"
    r"(?P<command>Close stmt|Init DB|Change user|Field List|Query|Connect|Prepare"
    r"|Execute|Statistics|Quit|Ping|Shutdown|Killed)"
    r"\s*(?P<statement>.*)$"
)

# 续行：没有时间戳、以空白开头，沿用上一条记录的时间戳。
# 这是 MariaDB 在同一秒内省略时间戳的日志行。
CONTINUATION_RE = re.compile(
    r"^\s+(?P<thread>\d+)\s+"
    r"(?P<command>Close stmt|Init DB|Change user|Field List|Query|Connect|Prepare"
    r"|Execute|Statistics|Quit|Ping|Shutdown|Killed)"
    r"\s*(?P<statement>.*)$"
)

# 靶场适配器会在每个请求开始时通过连接执行该语句，写入当前请求 id。
# 例如：SET @gt_req = 'r-abc123'
MARKER_RE = re.compile(r"set\s+@gt_req\s*=\s*'(?P<request_id>[^']*)'", re.IGNORECASE)


@dataclass(slots=True)
class Statement:
    """日志中的一条数据库语句记录。

    属性:
        timestamp: 该行（或继承自上一行的）时间戳文本。
        thread_id: 数据库连接/线程号，用于在同一连接上追踪请求标记。
        command: 日志命令类型，如 ``Query``、``Connect``、``Execute`` 等。
        sql: 命令对应的 SQL 或参数文本。
    """

    timestamp: str
    thread_id: str
    command: str
    sql: str


def parse_general_log(lines) -> list[Statement]:
    """解析 general log 文本行并转换为 ``Statement`` 列表。

    参数:
        lines: 可迭代的日志文本行（通常为打开的文件对象），每行含换行符也可。

    返回:
        按出现顺序排列的 ``Statement`` 列表。无法匹配主格式或续行格式的
        行（如表头、启动日志）会被跳过；续行沿用最近一次解析到的时间戳。
    """
    statements: list[Statement] = []
    last_ts = ""
    for line in lines:
        raw = line.rstrip("\n")
        match = LOG_LINE_RE.match(raw)
        if match:
            # 完整行：刷新当前时间戳，后续续行若省略时间戳则继承它。
            last_ts = match.group("ts")
        else:
            match = CONTINUATION_RE.match(raw)
            if not match:
                # 既不是完整日志行也不是续行，视为噪声直接忽略。
                continue
        statements.append(
            Statement(
                timestamp=last_ts,
                thread_id=match.group("thread"),
                command=match.group("command"),
                sql=match.group("statement"),
            )
        )
    return statements


def extract_request_marker(sql: str) -> str | None:
    """从 SQL 文本中提取适配器写入的请求标记 ``@gt_req`` 的值。

    参数:
        sql: 待检查的 SQL 文本。

    返回:
        匹配到的 request_id 字符串；未找到标记时返回 None。
    """
    match = MARKER_RE.search(sql)
    return match.group("request_id") if match else None


def apply_grouping(
    grouped: dict[str, list[Statement]],
    current: dict[str, str],
    statements: list[Statement],
) -> None:
    """把一批按时间顺序排列的语句增量归入已有分组与线程归属状态。

    参数:
        grouped: 累积的 ``{request_id: [Statement, ...]}`` 映射，原地更新。
        current: 各线程当前生效的 request_id 映射，原地更新。
        statements: 本次新解析出的语句列表。
    """
    for statement in statements:
        # 连接线程号可能被数据库复用（尤其是服务重启后）；Connect/Quit 明确标志
        # 一次会话的边界，必须清掉旧的请求归属，否则后续未带标记的查询会被
        # 错误归到上一个请求。
        if statement.command.lower() in ("connect", "quit"):
            current.pop(statement.thread_id, None)
            continue
        marker = extract_request_marker(statement.sql)
        if marker is not None:
            # 遇到新的标记：切换该线程当前归属，并确保该请求在结果中有条目。
            current[statement.thread_id] = marker
            grouped.setdefault(marker, [])
            continue
        request_id = current.get(statement.thread_id)
        if request_id is None:
            # 该线程还没设置过标记，属于连接准备阶段的语句，丢弃。
            continue
        grouped.setdefault(request_id, []).append(statement)


def group_by_request(statements: list[Statement]) -> dict[str, list[Statement]]:
    """按连接上的请求标记把语句归属到各 request_id。

    标记对同一线程（数据库连接）持续有效，直到该线程出现下一个标记；
    同一线程上标记之前的语句会被丢弃（通常是连接初始化杂项）。

    参数:
        statements: 已解析的语句列表（按时间顺序）。

    返回:
        ``{request_id: [Statement, ...]}`` 映射；标记本身不会出现在结果中，
        但其对应的 request_id 会被初始化为空列表，便于区分“请求存在但无查询”。
    """
    grouped: dict[str, list[Statement]] = {}
    # 每个线程当前生效的 request_id。
    current: dict[str, str] = {}
    apply_grouping(grouped, current, statements)
    return grouped


def data_statements(statements: list[Statement]) -> list[Statement]:
    """过滤掉会话/管道类语句，只保留访问数据的查询。

    被忽略的语句包括：协议层命令（quit/connect/ping/init db）、Prepared Statement
    的 Prepare/Close stmt/Statistics/Field List，以及以 ``set``、``use``、
    ``select @@``、``show`` 开头的会话设置或元信息查询。MariaDB general log
    对预编译语句先记录 Prepare（带 ? 占位符的模板），再记录 Execute（服务端
    填入实际字面量后的语句）；只有 Execute 代表本次请求的数据执行。

    参数:
        statements: 某请求名下的全部语句。

    返回:
        过滤后的语句列表，保持原有顺序。
    """
    ignored_commands = {
        "quit", "connect", "ping", "init db", "prepare", "close stmt",
        "statistics", "field list",
    }
    result: list[Statement] = []
    for statement in statements:
        command = statement.command.lower()
        # 非 Query 类型的协议命令直接跳过。
        if command in ignored_commands:
            continue
        sql = statement.sql.strip()
        lowered = sql.lower()
        if not sql:
            continue
        # 会话/元数据类语句：设置变量、切换库、查询系统变量或 show 信息。
        if lowered.startswith(("set ", "use ", "select @@", "show ")):
            continue
        result.append(statement)
    return result
