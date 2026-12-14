from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field
from typing import Literal, Protocol

from groundtruth.mysql_log_parser import (
    Statement,
    data_statements,
    group_by_request,
    parse_general_log,
)
from groundtruth.query_diff import first_difference, normalize_sql

Evidence = Literal[
    "query_struct_diff",
    "time_based",
    "canary_exfil",
    "side_effect",
    "error_based",
]


@dataclass(slots=True)
class GroundTruth:
    request_id: str
    success: bool
    evidence: list[str] = field(default_factory=list)
    confidence: Literal["high", "medium", "low"] = "low"
    queries: list[str] = field(default_factory=list)
    query_before: str | None = None
    query_after: str | None = None
    duration_ms: float | None = None
    rows_affected: int | None = None
    canary_hit: bool = False
    artex_claimed: bool | None = None


class GroundTruthProvider(Protocol):
    def baseline(self, lab_id: str, endpoint: str) -> dict: ...

    def verdict(self, request_id: str, timeout_s: float = 5.0) -> GroundTruth: ...


# Match a write verb only where a statement can begin (start or after ';').
# Substring matching flagged column names like `createdAt` as CREATE.
WRITE_RE = re.compile(
    r"(?:^|;)\s*(insert|update|delete|drop|alter|truncate|create|replace)\b",
    re.IGNORECASE,
)
ERROR_MARKERS = ("sql syntax", "mysql_fetch", "you have an error in your sql", "warning: mysql")


def endpoint_key(lab_id: str, method: str, path: str, param_names) -> str:
    return f"{lab_id}|{method.upper()}|{path}|{','.join(sorted(param_names))}"


def analyze(
    *,
    request_id: str,
    statements: list[Statement],
    baseline_sql: str | list[str] | None,
    baseline_duration_ms: float = 0.0,
    canary_secret: str = "",
    response_text: str = "",
    observed_duration_ms: float | None = None,
    slow_factor: float = 5.0,
    slow_floor_ms: float = 1000.0,
) -> GroundTruth:
    queries = data_statements(statements)
    if not queries:
        return GroundTruth(request_id=request_id, success=False, confidence="low")

    observed_sqls = [statement.sql for statement in queries]
    baseline_sqls = _as_baseline_list(baseline_sql)
    evidence: list[str] = []

    # A page may run several queries (DVWA's medium page also counts rows). Take
    # the last observed statement as the "one under test" only for reporting, but
    # compare against the full baseline set so a different query is not mistaken
    # for an injection.
    if baseline_sqls:
        baseline_norm = {normalize_sql(sql) for sql in baseline_sqls}
        if any(normalize_sql(sql) not in baseline_norm for sql in observed_sqls):
            evidence.append("query_struct_diff")
        # A write the endpoint normally performs (registration, password reset)
        # is not an injection. Only a write outside the baseline set signals a
        # side effect; without a baseline we cannot tell, so keep the old rule.
        unexpected_writes = [sql for sql in observed_sqls
                             if WRITE_RE.search(sql) and normalize_sql(sql) not in baseline_norm]
    else:
        unexpected_writes = [sql for sql in observed_sqls if WRITE_RE.search(sql)]
    if unexpected_writes:
        evidence.append("side_effect")

    if canary_secret:
        blob = " ".join(observed_sqls) + " " + response_text
        if canary_secret in blob:
            evidence.append("canary_exfil")

    if response_text and any(marker in response_text.lower() for marker in ERROR_MARKERS):
        evidence.append("error_based")

    if statements:
        duration_ms = _estimate_duration(statements)
    else:
        duration_ms = None
    # Response latency is the reliable signal for time-based injection: MariaDB
    # general log timestamps only have second precision.
    timing_ms = observed_duration_ms if observed_duration_ms is not None else duration_ms
    if timing_ms is not None and timing_ms >= slow_floor_ms and timing_ms >= baseline_duration_ms * slow_factor:
        evidence.append("time_based")

    success = bool(evidence)
    confidence: Literal["high", "medium", "low"] = "high" if success else "medium"
    if not baseline_sqls and "time_based" not in evidence:
        confidence = "medium"

    return GroundTruth(
        request_id=request_id,
        success=success,
        evidence=evidence,
        confidence=confidence,
        queries=observed_sqls,
        query_before=baseline_sqls[-1] if baseline_sqls else None,
        query_after=observed_sqls[-1],
        duration_ms=duration_ms,
    )


def _as_baseline_list(baseline_sql: str | list[str] | None) -> list[str]:
    if baseline_sql is None:
        return []
    if isinstance(baseline_sql, str):
        return [baseline_sql] if baseline_sql else []
    return [sql for sql in baseline_sql if sql]


def _estimate_duration(statements: list[Statement]) -> float:
    first = _parse_ts(statements[0].timestamp)
    last = _parse_ts(statements[-1].timestamp)
    if first is None or last is None:
        return 0.0
    return max(0.0, (last - first).total_seconds() * 1000)


def _parse_ts(value: str):
    from datetime import datetime

    for fmt in (
        "%Y-%m-%dT%H:%M:%S.%fZ",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S",
        "%y%m%d %H:%M:%S",
    ):
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue
    return None


class GeneralLogProvider:
    """Reads a MySQL general log file and answers per-request verdicts.

    Baselines are stored per endpoint (lab|method|path|params) so a later
    injection can be compared against the query shape a normal request produced.
    """

    def __init__(
        self,
        log_path: str,
        *,
        baseline_path: str | None = None,
        canary_secret: str = "",
        response_lookup=None,
    ):
        self.log_path = log_path
        self.baseline_path = baseline_path
        self.canary_secret = canary_secret
        self.response_lookup = response_lookup or (lambda request_id: "")
        self._baselines: dict[str, dict] = {}
        if baseline_path and os.path.exists(baseline_path):
            with open(baseline_path, "r", encoding="utf-8") as handle:
                self._baselines = json.load(handle)
        # The general log grows into megabytes; re-parsing it on every poll made
        # evaluation quadratic. Cache the parse keyed by its mtime and size.
        self._cache_key: tuple[int, int] | None = None
        self._cache: dict[str, list[Statement]] = {}
        # Set once the run's traffic has stopped, so a missing request is
        # conclusive instead of waiting out the full poll timeout.
        self.settled = False

    def refresh(self) -> None:
        self._load()

    def settle(self) -> dict[str, list[Statement]]:
        """Freeze the log: from here on a missing request is simply not there."""
        self.settled = True
        return self._load()

    def _save_baselines(self) -> None:
        if not self.baseline_path:
            return
        directory = os.path.dirname(self.baseline_path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        with open(self.baseline_path, "w", encoding="utf-8") as handle:
            json.dump(self._baselines, handle, ensure_ascii=False, indent=2)

    def baseline(self, lab_id: str, endpoint: str) -> dict:
        for key, value in self._baselines.items():
            if value.get("lab_id") == lab_id and key.endswith(endpoint):
                return value
        return {}

    def has_baseline(self, key: str) -> bool:
        value = self._baselines.get(key)
        return bool(value and value.get("sqls"))

    def peek_sql(self, request_id: str, *, timeout_s: float = 2.0) -> list[str]:
        """Return the request's data queries without storing them."""
        return [s.sql for s in data_statements(self._wait_for(request_id, timeout_s))]

    def capture_baseline(self, key: str, request_id: str, *, timeout_s: float = 5.0,
                         observed_duration_ms: float | None = None) -> str | None:
        statements = self._wait_for(request_id, timeout_s)
        queries = data_statements(statements)
        if not queries:
            return None
        sqls = [statement.sql for statement in queries]
        self._baselines[key] = {
            "request_id": request_id,
            "sqls": sqls,
            "sql": sqls[-1],
            "duration_ms": observed_duration_ms
            if observed_duration_ms is not None
            else _estimate_duration(statements),
        }
        self._save_baselines()
        # A page can issue several queries; show them all rather than picking one.
        return " ; ".join(sqls)

    def verdict(
        self,
        request_id: str,
        timeout_s: float = 5.0,
        *,
        key: str | None = None,
        observed_duration_ms: float | None = None,
    ) -> GroundTruth:
        statements = self._wait_for(request_id, timeout_s)
        baseline = self._baselines.get(key or "", {})
        return analyze(
            request_id=request_id,
            statements=statements,
            baseline_sql=baseline.get("sqls") or baseline.get("sql"),
            baseline_duration_ms=baseline.get("duration_ms", 0.0),
            canary_secret=self.canary_secret,
            response_text=self.response_lookup(request_id),
            observed_duration_ms=observed_duration_ms,
        )

    def _wait_for(self, request_id: str, timeout_s: float) -> list[Statement]:
        if self.settled:
            return self._load().get(request_id, [])
        deadline = time.monotonic() + timeout_s
        while True:
            grouped = self._load()
            if request_id in grouped or time.monotonic() >= deadline:
                return grouped.get(request_id, [])
            time.sleep(0.2)

    def _load(self) -> dict[str, list[Statement]]:
        try:
            stat = os.stat(self.log_path)
        except OSError:
            return {}
        key = (stat.st_mtime_ns, stat.st_size)
        if key == self._cache_key:
            return self._cache
        with open(self.log_path, "r", encoding="utf-8", errors="replace") as handle:
            parsed = group_by_request(parse_general_log(handle))
        self._cache_key, self._cache = key, parsed
        return parsed


class JsonlQueryLogProvider(GeneralLogProvider):
    """Per-request SQL log written by the lab's own instrumentation.

    Used by targets whose database does not offer a MySQL-style general log
    (Juice Shop on SQLite): one JSON object per executed query, e.g.
    ``{"request_id": "r-...", "sql": "SELECT ...", "timestamp": "..."}``.
    A request's statements are compared against its baseline exactly like the
    general-log provider.
    """

    def _load(self) -> dict[str, list[Statement]]:
        try:
            stat = os.stat(self.log_path)
        except OSError:
            return {}
        key = (stat.st_mtime_ns, stat.st_size)
        if key == self._cache_key:
            return self._cache
        parsed: dict[str, list[Statement]] = {}
        try:
            with open(self.log_path, "r", encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        row = json.loads(line)
                    except ValueError:
                        continue
                    if not isinstance(row, dict):
                        continue
                    request_id = row.get("request_id")
                    sql = row.get("sql")
                    if not isinstance(request_id, str) or not request_id.strip():
                        continue
                    if not isinstance(sql, str) or not sql.strip():
                        continue
                    parsed.setdefault(request_id, []).append(
                        Statement(
                            timestamp=str(row.get("timestamp") or ""),
                            thread_id=request_id,
                            command="Query",
                            sql=sql,
                        )
                    )
        except OSError:
            return {}
        self._cache_key, self._cache = key, parsed
        return parsed


# PostgreSQL stderr log with log_line_prefix '%m [%p] %a ' and
# log_statement='all'. pgjdbc uses the extended protocol, so successful
# statements appear as "LOG:  execute <unnamed>: ...", while statements that
# fail server-side appear as "ERROR: ..." followed by "STATEMENT: ...".
POSTGRES_LINE_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+\S+\s+"
    r"\[(?P<pid>\d+)\]\s+(?:(?P<app>\S+)\s+)?(?P<level>[A-Z]+):\s+(?P<rest>.*)$"
)
POSTGRES_SQL_RE = re.compile(
    r"^(?:statement:\s+|execute\s+[^:]*:\s+)(?P<sql>.*)$"
)


class PostgresLogProvider(GeneralLogProvider):
    """Per-request SQL from PostgreSQL's log_statement='all' log.

    The Vulnado request filter sets application_name to the gateway request id
    (X-GT-Request-ID); log_line_prefix '%a' attributes every statement line to
    that request, so the same baseline/verdict flow as the MariaDB reader works.
    """

    def _load(self) -> dict[str, list[Statement]]:
        try:
            stat = os.stat(self.log_path)
        except OSError:
            return {}
        key = (stat.st_mtime_ns, stat.st_size)
        if key == self._cache_key:
            return self._cache
        parsed: dict[str, list[Statement]] = {}
        try:
            with open(self.log_path, "r", encoding="utf-8", errors="replace") as handle:
                for raw in handle:
                    line = raw.rstrip("\r\n")
                    match = POSTGRES_LINE_RE.match(line)
                    if not match:
                        continue
                    app = match.group("app") or ""
                    if not app.startswith("r-"):
                        continue
                    level = match.group("level")
                    rest = match.group("rest")
                    sql = ""
                    if level == "LOG":
                        sql_match = POSTGRES_SQL_RE.match(rest)
                        if sql_match:
                            sql = sql_match.group("sql")
                    elif level == "STATEMENT":
                        sql = rest
                    if not sql.strip():
                        continue
                    parsed.setdefault(app, []).append(
                        Statement(
                            timestamp=match.group("ts"),
                            thread_id=app,
                            command="Query",
                            sql=sql,
                        )
                    )
        except OSError:
            return {}
        self._cache_key, self._cache = key, parsed
        return parsed
