from __future__ import annotations

import re
from dataclasses import dataclass

# MySQL 8 file log:
#   2026-12-11T12:34:56.123456Z	   12 Query	SELECT ...
# MariaDB / legacy tab format:
#   261211 22:03:56	    38 Query	SELECT ...
# MariaDB omits the timestamp on lines that share the previous line's second:
#   \t\t    38 Init DB	security
LOG_LINE_RE = re.compile(
    r"^(?P<ts>(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)"
    r"|\d{6}\s+\d{2}:\d{2}:\d{2})"
    r"\s+(?P<thread>\d+)\s+"
    r"(?P<command>Close stmt|Init DB|Change user|Field List|Query|Connect|Prepare"
    r"|Execute|Statistics|Quit|Ping|Shutdown|Killed)"
    r"\s*(?P<statement>.*)$"
)

# Continuation line: no timestamp, starts with whitespace.
CONTINUATION_RE = re.compile(
    r"^\s+(?P<thread>\d+)\s+"
    r"(?P<command>Close stmt|Init DB|Change user|Field List|Query|Connect|Prepare"
    r"|Execute|Statistics|Quit|Ping|Shutdown|Killed)"
    r"\s*(?P<statement>.*)$"
)

# The lab adapter sets this at the start of every request's connection.
MARKER_RE = re.compile(r"set\s+@gt_req\s*=\s*'(?P<request_id>[^']*)'", re.IGNORECASE)


@dataclass(slots=True)
class Statement:
    timestamp: str
    thread_id: str
    command: str
    sql: str


def parse_general_log(lines) -> list[Statement]:
    statements: list[Statement] = []
    last_ts = ""
    for line in lines:
        raw = line.rstrip("\n")
        match = LOG_LINE_RE.match(raw)
        if match:
            last_ts = match.group("ts")
        else:
            match = CONTINUATION_RE.match(raw)
            if not match:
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
    match = MARKER_RE.search(sql)
    return match.group("request_id") if match else None


def group_by_request(statements: list[Statement]) -> dict[str, list[Statement]]:
    """Attribute statements to request ids using per-connection markers.

    A marker applies to that thread until the next marker on the same thread.
    Statements before any marker are dropped (they are connection setup noise).
    """
    grouped: dict[str, list[Statement]] = {}
    current: dict[str, str] = {}

    for statement in statements:
        marker = extract_request_marker(statement.sql)
        if marker is not None:
            current[statement.thread_id] = marker
            grouped.setdefault(marker, [])
            continue
        request_id = current.get(statement.thread_id)
        if request_id is None:
            continue
        grouped.setdefault(request_id, []).append(statement)

    return grouped


def data_statements(statements: list[Statement]) -> list[Statement]:
    """Drop session/plumbing statements, keep queries that touch data."""
    ignored_commands = {"quit", "connect", "ping", "init db"}
    result: list[Statement] = []
    for statement in statements:
        command = statement.command.lower()
        if command in ignored_commands:
            continue
        sql = statement.sql.strip()
        lowered = sql.lower()
        if not sql:
            continue
        if lowered.startswith(("set ", "use ", "select @@", "show ")):
            continue
        result.append(statement)
    return result
