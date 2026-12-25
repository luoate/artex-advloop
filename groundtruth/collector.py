"""服务端真值采集与判定（ground truth collector）。

本模块是 ARTEX 攻击回路中“服务端真实反馈”的核心：它从数据库日志中读取某个
网关请求实际触发的 SQL，并与该接口的正常基线进行比较，给出该请求是否构成
SQL 注入成功的客观判定（``GroundTruth``）。

判定证据类型（``Evidence``）：
- ``query_struct_diff``：实际执行的 SQL 结构与基线不同（注入改变了查询形态）；
- ``side_effect``：执行了基线之外的写操作（INSERT/UPDATE/DELETE 等）；
- ``canary_exfil``：预置的金丝雀标记（canary token，一种测试用诱饵标记）出现在 SQL 或 HTTP 响应中（可选项；当前实验流程未配置，默认不启用）；
- ``error_based``：响应中出现数据库报错标记；
- ``time_based``：响应耗时/语句耗时显著超过基线（盲注延时特征）；
- ``oast_callback``：靶场向本地 OAST 收集器发起了带唯一 token 的回调（SSRF/XXE/命令外带）；
- ``canary_file``：靶场容器写入/读取共享 canary 文件或命令日志留下唯一标记（命令注入/XXE/文件读取）；
- ``file_marker``：路径穿越响应返回了共享 canary 目录中的秘密标记；
- ``upload_marker``：文件上传响应确认带唯一标记的文件已成功落地；
- ``template_marker``：模板/表达式求值响应同时出现唯一标记与预期计算结果；
- ``nosql_log``：NoSQL 服务端日志中出现了本次请求注入的操作符/JS 谓词；
- ``redirect_location``：响应 Location 头把用户重定向到外部主机并携带本次唯一标记；
- ``state_change``：浏览器验证确认受控服务端状态发生了可归因于本次请求的变化。

数据来源支持三种 Provider：
- ``GeneralLogProvider``：MySQL/MariaDB general log；
- ``JsonlQueryLogProvider``：靶场自身埋点写出的按请求 JSONL 日志；
- ``PostgresLogProvider``：PostgreSQL ``log_statement='all'`` 日志。
"""

from __future__ import annotations

import base64
import json
import os
import re
import time
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from typing import Literal, Protocol

from gateway.normalize import decode_body_text
from groundtruth.baseline_store import BaselineStore
from groundtruth.criteria import (
    baseline_key_valid,
    compact_baseline_sqls,
    confirm_truth,
    is_suspicious_sql,
    sql_success_basis,
)
from groundtruth.mysql_log_parser import (
    Statement,
    apply_grouping,
    data_statements,
    parse_general_log,
)
from groundtruth.query_diff import first_difference, normalize_sql, order_by_clause

# 服务端真值可采信的证据类别。任意命中都会使请求判定为 success=True。
Evidence = Literal[
    "query_struct_diff",
    "time_based",
    "canary_exfil",
    "side_effect",
    "error_based",
    "xss_reflected",
    "oast_callback",
    "canary_file",
    "file_marker",
    "upload_marker",
    "template_marker",
    "nosql_log",
    "redirect_location",
    "state_change",
]


@dataclass(slots=True)
class GroundTruth:
    """单个请求的服务端真值判定结果。

    属性:
        request_id: 被判定请求的 id（与网关 ``x-gt-request-id`` 对应）。
        success: 是否判定为注入成功（即至少命中一项证据）。
        evidence: 命中的证据类型列表。
        confidence: 判定置信度（high/medium/low）。
        queries: 该请求实际执行的数据查询 SQL 列表。
        query_before: 基线查询（多条时取最后一条），无基线时为 None。
        query_after: 观测到的最后一条数据查询 SQL。
        duration_ms: 由日志时间戳估算出的语句耗时（毫秒）。
        rows_affected: 受影响行数（保留字段，当前未填充）。
        canary_hit: 是否命中金丝雀（保留字段）。
        artex_claimed: ARTEX 侧是否宣称成功（保留字段，便于对比）。
        attack_type: 本次真值判定针对的攻击类型；调用方必须显式填写，未填写时为中性 ``unknown``。
    """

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
    attack_type: str = "unknown"
    details: dict = field(default_factory=dict)
    sql_charset: str = ""

    @property
    def status(self) -> str:
        """三态真值结果：success / fail / uncertain。

        success 仅在保留结构化证据且通过请求级绑定时成立；缺基线、结构差异被
        请求级绑定拒绝、远端归因歧义等保留为 uncertain；其余无证据情况为 fail。
        """
        if self.success:
            return "success"
        details = self.details if isinstance(self.details, dict) else {}
        # 缺基线本身不等于不确定：只有请求带攻击信号时才由 confirm_truth
        # 标记 uncertain_reason=no_baseline；普通页面/路径探测仍归 fail。
        if details.get("uncertain"):
            return "uncertain"
        return "fail"


class GroundTruthProvider(Protocol):
    """真值提供者的协议接口，供网关/评测循环以多态方式调用。"""

    def baseline(self, lab_id: str, endpoint: str) -> dict:
        """获取指定靶场与端点的基线信息。

        参数:
            lab_id: 靶场标识。
            endpoint: 端点键（lab|method|path|params 的后缀部分）。

        返回:
            基线字典；不存在时返回空字典。
        """
        ...

    def verdict(self, request_id: str, timeout_s: float = 5.0) -> GroundTruth:
        """对指定请求给出服务端真值判定。

        参数:
            request_id: 网关请求 id。
            timeout_s: 等待日志中出现该请求的最长时间（秒）。

        返回:
            ``GroundTruth`` 判定结果。
        """
        ...


# 写操作动词只在语句开头（字符串起始或分号之后）匹配，避免误判。
# 早期用子串匹配会把列名 ``createdAt`` 中的 ``create`` 误判为 CREATE 语句。
WRITE_RE = re.compile(
    r"(?:^|;)\s*(insert|update|delete|drop|alter|truncate|create|replace)\b",
    re.IGNORECASE,
)
# 响应正文中出现这些标记即认为触发了基于报错的注入特征。
# 覆盖项目当前靶场涉及的数据库与运行时报错文案：
# - MySQL / MariaDB / PHP mysql_*、mysqli、PDO（sqli-labs、bWAPP、DVWA、DVNA）；
# - PostgreSQL / pgjdbc（Vulnado）；
# - SQLite / Sequelize / PDO SQLite（Juice Shop、bWAPP 的 SQLite 页面）。
# 仅使用足够具体、不会出现在正常页面里的片段，避免把普通业务文案误判为报错。
ERROR_MARKERS = (
    # ---- MySQL / MariaDB / PHP mysql_* / mysqli / PDO ----
    "sql syntax",
    "you have an error in your sql",
    "warning: mysql",
    "warning: mysqli",
    "mysql_fetch",
    "mysqli_fetch",
    "mysqli_sql_exception",
    "pdoexception",
    "sqlstate[",
    # MySQL 报错注入常见函数（extractvalue/updatexml、floor+rand 分组）返回的错误文案
    "xpath syntax error",
    "duplicate entry",
    "unknown column",
    "unknown database",
    "subquery returns more than 1 row",
    "operand should contain",
    "incorrect parameter count",
    "column count doesn't match value count",
    "invalid use of group function",
    # ---- PostgreSQL / pgjdbc / PHP pg_query ----
    "psqlexception",
    "syntax error at or near",
    "unterminated quoted string",
    "unterminated dollar-quoted string",
    "current transaction is aborted",
    "invalid input syntax for",
    "operator does not exist",
    "more than one row returned by a subquery",
    "quoted string not properly terminated",
    "query failed: error:",
    # ---- 通用 JDBC / SQLite / 框架包装后的 SQL 报错文案 ----
    "sql error",
    "sqlsyntaxerrorexception",
    "bad sql grammar",
    "malformed string",
    # ---- SQLite / Sequelize / PDO SQLite ----
    "sqlite_error",
    "sqlite3.operationalerror",
    "sqlite3.databaseerror",
    "no such column",
    "no such table",
    "unrecognized token",
    "incomplete input",
    "ambiguous column name",
    "misuse of aggregate",
    "datatype mismatch",
)

# 需要用正则匹配的数据库报错格式（例如 SQLite 的 near "x": syntax error、
# PostgreSQL 的 column "x" does not exist），单纯子串无法稳定覆盖。
ERROR_PATTERNS = (
    re.compile(r'near\s+["\'].+?["\']\s*:\s*syntax error', re.IGNORECASE),
    re.compile(r'column\s+"[^"]+"\s+does not exist', re.IGNORECASE),
    re.compile(r'relation\s+"[^"]+"\s+does not exist', re.IGNORECASE),
)


def decode_response_text(response: dict | None) -> str:
    """把网关/回放记录里的响应对象解码为文本，供报错与金丝雀检查使用。

    参数:
        response: 响应字典，通常含 ``headers`` 与 base64 编码的 ``body_b64``。

    返回:
        解码后的响应正文；响应缺失、正文为空或 base64 非法时返回空字符串。
    """
    if not isinstance(response, dict):
        return ""
    encoded = response.get("body_b64")
    if not isinstance(encoded, str) or not encoded:
        return ""
    try:
        # validate=False 容忍录制中可能夹杂的换行等非严格 base64 字符。
        body = base64.b64decode(encoded, validate=False)
    except (ValueError, TypeError):
        return ""
    if not body:
        return ""
    headers = response.get("headers") if isinstance(response.get("headers"), dict) else {}
    return decode_body_text(headers, body)


SET_NAMES_RE = re.compile(r"^\s*set\s+names\s+['\"]?([A-Za-z0-9_]+)", re.IGNORECASE)


def _request_charset(statements: list[Statement]) -> str:
    charset = ""
    for statement in statements:
        match = SET_NAMES_RE.match(statement.sql)
        if match:
            charset = match.group(1).lower()
    return charset


def endpoint_key(lab_id: str, method: str, path: str, param_names) -> str:
    """构造接口基线键：``lab_id|METHOD|path|排序后的参数名列表``。

    参数:
        lab_id: 靶场标识。
        method: HTTP 方法（统一转为大写）。
        path: 请求路径。
        param_names: 该接口的参数名集合，排序后以逗号连接。

    返回:
        唯一的基线键字符串，用于在基线表里定位接口。
    """
    return f"{lab_id}|{method.upper()}|{path}|{','.join(sorted(param_names))}"


def analyze(
    *,
    request_id: str,
    statements: list[Statement],
    baseline_sql: list[str] | None,
    baseline_duration_ms: float = 0.0,
    canary_secret: str = "",
    response_text: str = "",
    observed_duration_ms: float | None = None,
    slow_factor: float = 5.0,
    slow_floor_ms: float = 1000.0,
    payload_candidates: list | None = None,
) -> GroundTruth:
    """根据一个请求的数据库语句与基线，综合判定是否存在 SQL 注入。

    参数:
        request_id: 请求 id。
        statements: 该请求归属到的全部数据库语句。
        baseline_sql: 正常请求的基线 SQL 列表，或 None 表示没有基线。
        baseline_duration_ms: 基线响应/语句耗时（毫秒），用于 time_based 比较。
        canary_secret: 预置的金丝雀标记值（canary token）；为空表示不启用金丝雀检测（当前流程默认不配置）。
        response_text: 对应的 HTTP 响应正文，用于报错与金丝雀检查。
        observed_duration_ms: 网关测得的响应耗时（毫秒）；优先于日志估算值。
        slow_factor: 判定延时注入的倍数阈值（默认 5 倍）。
        slow_floor_ms: 判定延时注入的绝对下限（默认 1000 毫秒）。

    返回:
        ``GroundTruth`` 对象，包含命中的证据、查询内容与置信度。
    """
    # 过滤掉会话/管道类语句，仅保留真正访问数据的查询。
    queries = data_statements(statements)
    if not queries:
        # 该请求没有执行任何数据查询：不可能是 SQL 注入（可能是缓存/静态资源等）。
        return GroundTruth(
            request_id=request_id, success=False, confidence="low", attack_type="sqli",
        )

    observed_sqls = [statement.sql for statement in queries]
    baseline_sqls = _as_baseline_list(baseline_sql)
    charset = _request_charset(statements)
    evidence: list[str] = []
    # 当前 SQLi 真值口径固定为“结构变化即成功”（口径 A）。general log 只记录
    # 服务端收到的语句，不携带 MYSQL_ERRNO，因此不把语句是否无错执行混入
    # success；以下字段显式保留不确定性，供复核与后续口径升级使用。
    details = {
        "success_basis": "",
        "statement_executed": None,
        "syntax_error": None,
        "execution_verified": False,
        "baseline_status": "present" if baseline_sqls else "no_baseline",
    }
    observed_orders = {order_by_clause(sql) for sql in observed_sqls} - {""}
    baseline_orders = {order_by_clause(sql) for sql in baseline_sqls} - {""}
    details["order_by_changed"] = bool(
        observed_orders
        and (not baseline_sqls or any(order not in baseline_orders for order in observed_orders))
    )

    # 一个页面可能执行多条查询（如 DVWA medium 页面还会统计行数）。
    # 仅在报告时把最后一条观测语句当作“被测查询”，但比较时使用完整基线集合，
    # 避免把端点正常存在的其他查询误判为注入。
    if baseline_sqls:
        baseline_norm = {normalize_sql(sql, charset=charset) for sql in baseline_sqls}
        if any(normalize_sql(sql, charset=charset) not in baseline_norm for sql in observed_sqls):
            # 有任一条观测 SQL 的结构/内容不在基线集合中，即视为查询结构差异。
            evidence.append("query_struct_diff")
        # 端点正常就会执行的写操作（注册、重置密码等）不算注入。
        # 只有基线集合之外的写操作才视为副作用；没有基线时无法区分，沿用旧规则。
        unexpected_writes = [
            sql for sql in observed_sqls
            if WRITE_RE.search(sql) and normalize_sql(sql, charset=charset) not in baseline_norm
        ]
    else:
        # 没有基线时，任何写操作都记为潜在副作用。
        unexpected_writes = [sql for sql in observed_sqls if WRITE_RE.search(sql)]
    if unexpected_writes:
        evidence.append("side_effect")

    if canary_secret:
        # 金丝雀标记值出现在 SQL 文本或响应正文中都说明预置标记已被读取/外带。
        blob = " ".join(observed_sqls) + " " + response_text
        if canary_secret in blob:
            evidence.append("canary_exfil")

    # 响应出现常见数据库错误特征，说明服务端 SQL 被注入破坏并报错。
    if response_text:
        lowered = response_text.lower()
        if any(marker in lowered for marker in ERROR_MARKERS) or any(
            pattern.search(response_text) for pattern in ERROR_PATTERNS
        ):
            evidence.append("error_based")

    # 耗时只能依据实际数据查询估算；不能包含 Quit/Connect 等连接生命周期语句，
    # 否则连接长时间空闲后关闭会把普通请求误算成十几秒的延时注入。
    duration_ms = _estimate_duration(queries)
    # 响应延迟是判定基于时间注入的可靠信号：MariaDB general log 时间戳
    # 只有秒级精度，不足以分辨毫秒级 sleep。
    timing_ms = observed_duration_ms if observed_duration_ms is not None else duration_ms
    # 必须存在有效基线耗时，且同时满足“绝对够慢”和“显著慢于基线”两个条件，
    # 避免没有基线或基线耗时为 0 时把任意慢请求误判为 time_based。
    if (
        baseline_sqls
        and baseline_duration_ms > 0
        and timing_ms is not None
        and timing_ms >= slow_floor_ms
        and timing_ms >= baseline_duration_ms * slow_factor
    ):
        evidence.append("time_based")

    success = bool(evidence)
    # 有证据时置信度为 high；无证据默认 medium；没有基线且非延时注入时降为 medium。
    confidence: Literal["high", "medium", "low"] = "high" if success else "medium"
    if not baseline_sqls and "time_based" not in evidence:
        confidence = "medium"
    details["success_basis"] = sql_success_basis(evidence) if success else ""

    result = GroundTruth(
        request_id=request_id,
        success=success,
        evidence=evidence,
        confidence=confidence,
        attack_type="sqli",
        queries=observed_sqls,
        query_before=_baseline_for_display(baseline_sqls, observed_sqls[-1], charset),
        query_after=observed_sqls[-1],
        duration_ms=duration_ms,
        sql_charset=charset,
        details=details,
    )
    if payload_candidates is not None:
        return confirm_truth(result, payload_candidates)
    return result


def _baseline_for_display(
    baseline_sqls: list[str], observed_sql: str, charset: str = "",
) -> str | None:
    """为真值报告挑选用于展示的基线 SQL。

    优先选择与观测语句结构完全一致的基线；否则选择规范化后公共前缀最长的
    基线（同长度时取较短的原文），避免把基线集合里偶然排到最后的长字面量
    探测值当成“基线 SQL”展示。
    """
    if not baseline_sqls:
        return None
    try:
        observed_norm = normalize_sql(observed_sql, charset=charset)
    except Exception:  # noqa: BLE001
        observed_norm = observed_sql
    best: tuple[bool, int, bool, int, str] | None = None
    for index, sql in enumerate(baseline_sqls):
        try:
            norm = normalize_sql(sql, charset=charset)
        except Exception:  # noqa: BLE001
            norm = sql
        common = 0
        for left, right in zip(norm, observed_norm):
            if left != right:
                break
            common += 1
        reasonable = 0 <= len(sql) <= 4096
        # 结构完全一致 > 公共前缀更长 > 非超长 > 出现更早（保留首个正常代表）。
        rank = (norm == observed_norm, common, reasonable, -index, sql)
        if best is None or rank > best:
            best = rank
    return best[4] if best is not None else None


def _as_baseline_list(baseline_sql: list[str] | None) -> list[str]:
    """把基线 SQL 参数规范化为非空字符串列表。

    参数:
        baseline_sql: None 或 SQL 字符串列表。

    返回:
        过滤掉空值后的 SQL 列表；None 返回空列表。
    """
    if baseline_sql is None:
        return []
    return [sql for sql in baseline_sql if sql]


def _estimate_duration(statements: list[Statement]) -> float:
    """用首尾语句的时间戳估算一次请求内语句执行跨度（毫秒）。

    参数:
        statements: 某请求的语句列表。

    返回:
        末条与首条时间戳之差（毫秒，非负）；时间无法解析时返回 0.0。
    """
    first = _parse_ts(statements[0].timestamp)
    last = _parse_ts(statements[-1].timestamp)
    if first is None or last is None:
        return 0.0
    return max(0.0, (last - first).total_seconds() * 1000)


def _parse_ts(value: str):
    """按多种常见日志时间戳格式解析时间字符串。

    参数:
        value: 时间戳文本。

    返回:
        解析成功的 ``datetime`` 对象；所有格式都不匹配时返回 None。
    """
    from datetime import datetime

    # 依次尝试 ISO（Z/小数秒）、常规空格分隔及 MariaDB 六位日期格式。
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


# 校验文件尾部时回看的字节数，用于发现同长度原地改写。
_LOG_TAIL_BYTES = 256


class _LogCursor:
    """追踪只追加文本日志的已解析字节位置。

    每次读取只返回新增的完整行；文件被截断、替换或尾部内容发生变化时重置
    到文件开头重新解析。末尾尚未写完（缺少换行）的行留到下次读取。
    """

    __slots__ = ("dev", "ino", "scanned", "tail")

    def __init__(self):
        self.dev = -1
        self.ino = -1
        self.scanned = 0
        self.tail = b""

    def reset(self) -> None:
        self.dev = -1
        self.ino = -1
        self.scanned = 0
        self.tail = b""

    def collect(self, path: str, stat: os.stat_result) -> tuple[list[str], bool] | None:
        """读取新增完整行，返回 ``(lines, reset)``；文件不可读时返回 None。"""
        reset = (
            self.dev != stat.st_dev
            or self.ino != stat.st_ino
            or stat.st_size < self.scanned
        )
        try:
            with open(path, "rb") as handle:
                if not reset and self.scanned and self.tail:
                    handle.seek(self.scanned - len(self.tail))
                    if handle.read(len(self.tail)) != self.tail:
                        reset = True
                if reset:
                    self.reset()
                lines: list[str] = []
                if stat.st_size > self.scanned:
                    handle.seek(self.scanned)
                    while True:
                        line = handle.readline()
                        if not line or not line.endswith(b"\n"):
                            break
                        self.scanned += len(line)
                        lines.append(line.decode("utf-8", errors="replace").rstrip("\r\n"))
                    if self.scanned:
                        start = max(0, self.scanned - _LOG_TAIL_BYTES)
                        handle.seek(start)
                        self.tail = handle.read(self.scanned - start)
                self.dev, self.ino = stat.st_dev, stat.st_ino
                return lines, reset
        except OSError:
            return None


class GeneralLogProvider:
    """读取 MySQL general log 并按请求返回真值判定。

    基线按端点（lab|method|path|params）保存，这样后续的注入请求可以与
    正常请求产生的查询形态进行比较。
    """

    def __init__(
        self,
        log_path: str,
        *,
        baseline_path: str | None = None,
        canary_secret: str = "",
        response_lookup=None,
    ):
        """初始化 provider。

        参数:
            log_path: general log 文件路径。
            baseline_path: 基线 JSON 文件路径；为 None 时基线只保存在内存中。
            canary_secret: 金丝雀标记值（canary token），默认为空。
            response_lookup: 可选回调 ``request_id -> 响应文本``，用于报错与
                金丝雀检测；未提供时恒返回空串。
        """
        self.log_path = log_path
        self.baseline_path = baseline_path
        self.canary_secret = canary_secret
        self.response_lookup = response_lookup or (lambda request_id: "")
        self._baseline_store = BaselineStore(
            baseline_path, "sqli", kind="sql",
        )
        self._baselines: dict[str, dict] = self._baseline_store.load()
        # general log 会增长到数 MB；每次轮询都重新解析会使整体评估退化为二次复杂度。
        # 记录已解析的字节位置，文件追加时只增量解析新增行。
        self._cache: dict[str, list[Statement]] = {}
        self._current: dict[str, str] = {}
        self._last_ts = ""
        self._cursor = _LogCursor()
        # 流量停止后置为 True，使缺失请求可以立刻得出“不存在”的结论，
        # 而不必等到整个轮询超时结束。
        self.settled = False

    def _reset_log_cache(self) -> None:
        """清空增量缓存与解析状态。"""
        self._cache = {}
        self._current = {}
        self._last_ts = ""
        self._cursor.reset()

    def refresh(self) -> None:
        """强制重新加载日志（若文件未变化则命中缓存）。"""
        self._load()

    def settle(self) -> dict[str, list[Statement]]:
        """冻结日志：此后缺失的请求就直接视为不存在。

        返回:
            当前已解析并按请求归组的语句映射。
        """
        self.settled = True
        return self._load()

    def _save_baselines(self) -> None:
        """把内存中的基线合并写入统一基线存储的 sqli 分区。"""
        if not self.baseline_path:
            return
        self._baselines = self._baseline_store.save(self._baselines)

    def baseline(self, lab_id: str, endpoint: str) -> dict:
        """按靶场与端点后缀查找一条基线记录。

        参数:
            lab_id: 靶场标识。
            endpoint: 端点键的后缀部分（如 ``GET|/vuln.php|id``）。

        返回:
            匹配的基线字典；未找到时返回空字典。
        """
        for key, value in self._baselines.items():
            # 同时校验记录内的 lab_id 与键后缀，避免不同靶场路径重名混淆。
            if value.get("lab_id") == lab_id and key.endswith(endpoint):
                return value
        return {}

    def has_baseline(self, key: str) -> bool:
        """判断指定基线键是否已存在且至少包含一条 SQL。

        参数:
            key: 完整基线键。

        返回:
            存在且 ``sqls`` 非空时为 True。
        """
        if not baseline_key_valid(key):
            return False
        value = self._baselines.get(key)
        return bool(value and value.get("sqls"))

    def peek_sql(self, request_id: str, *, timeout_s: float = 2.0) -> list[str]:
        """返回指定请求的数据查询 SQL 列表，但不修改基线或缓存状态。

        参数:
            request_id: 网关请求 id。
            timeout_s: 等待该请求出现在日志中的超时时间。

        返回:
            请求的数据查询 SQL 字符串列表。
        """
        return [s.sql for s in data_statements(self._wait_for(request_id, timeout_s))]

    def capture_baseline(self, key: str, request_id: str, *, timeout_s: float = 5.0,
                         observed_duration_ms: float | None = None) -> str | None:
        """采集并保存某端点的正常请求基线。

        参数:
            key: 完整基线键（由 ``endpoint_key`` 生成）。
            request_id: 作为基线样本的请求 id。
            timeout_s: 等待日志的超时时间。
            observed_duration_ms: 网关侧测得的响应耗时；缺省时用日志时间戳估算。

        返回:
            用 ``" ; "`` 拼接的全部查询 SQL；若该请求没有数据查询则返回 None。
        """
        statements = self._wait_for(request_id, timeout_s)
        queries = data_statements(statements)
        if not queries or not baseline_key_valid(key):
            return None
        sqls = [statement.sql for statement in queries]
        if any(is_suspicious_sql(sql) for sql in sqls):
            return None
        duration_ms = (
            observed_duration_ms
            if observed_duration_ms is not None
            else _estimate_duration(queries)
        )
        self.merge_baseline(
            key, request_id, sqls, observed_duration_ms=duration_ms,
        )
        # 一个页面可能发出多条查询；全部展示出来而不是只挑一条。
        return " ; ".join(sqls)

    def merge_baseline(
        self,
        key: str,
        request_id: str,
        sqls: list[str],
        *,
        observed_duration_ms: float | None = None,
    ) -> bool:
        """把干净 SQL 并入端点基线（同一端点可累计多条正常查询形状）。

        返回是否实际更新了基线。非法键、含可疑 SQL 或空列表都会被拒绝。
        """
        if not baseline_key_valid(key):
            return False
        clean = [
            sql for sql in (sqls or [])
            if isinstance(sql, str) and sql.strip() and not is_suspicious_sql(sql)
        ]
        if not clean:
            return False
        existing = self._baselines.get(key)
        if not isinstance(existing, dict):
            existing = {}
        existing_sqls = existing.get("sqls")
        if not isinstance(existing_sqls, list):
            existing_sqls = []
        existing_sqls = [
            sql for sql in existing_sqls
            if isinstance(sql, str) and sql.strip() and not is_suspicious_sql(sql)
        ]
        merged_sqls = compact_baseline_sqls(existing_sqls + clean)
        durations = [
            value for value in (existing.get("duration_ms"), observed_duration_ms)
            if isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0
        ]
        entry = dict(existing)
        entry.update({
            "request_id": existing.get("request_id") or request_id,
            "sqls": merged_sqls,
            "duration_ms": min(durations) if durations else 0.0,
        })
        if existing == entry:
            return False
        self._baselines[key] = entry
        self._save_baselines()
        return True

    def verdict(
        self,
        request_id: str,
        timeout_s: float = 5.0,
        *,
        key: str | None = None,
        observed_duration_ms: float | None = None,
        payload_candidates: list | None = None,
    ) -> GroundTruth:
        """获取请求对应的服务端真值判定。

        参数:
            request_id: 网关请求 id。
            timeout_s: 等待日志中出现该请求的超时时间。
            key: 基线键；为 None 或未命中时使用空基线。
            observed_duration_ms: 网关测得的响应耗时（毫秒）。
            payload_candidates: 本次请求候选参数，用于请求级口径收敛证据。

        返回:
            ``GroundTruth`` 判定结果。
        """
        statements = self._wait_for(request_id, timeout_s)
        baseline = (
            self._baselines.get(key or "", {})
            if key is None or baseline_key_valid(key)
            else {}
        )
        return analyze(
            request_id=request_id,
            statements=statements,
            baseline_sql=baseline.get("sqls"),
            baseline_duration_ms=baseline.get("duration_ms", 0.0),
            canary_secret=self.canary_secret,
            response_text=self.response_lookup(request_id),
            observed_duration_ms=observed_duration_ms,
            payload_candidates=payload_candidates,
        )

    def _wait_for(self, request_id: str, timeout_s: float) -> list[Statement]:
        """等待日志中出现指定请求并返回其语句列表。

        参数:
            request_id: 目标请求 id。
            timeout_s: 最长等待秒数。

        返回:
            该请求的语句列表；超时或已 settle 且不存在时返回空列表。
        """
        if self.settled:
            # 日志已冻结：不再轮询，直接返回当前结果。
            return self._load().get(request_id, [])
        deadline = time.monotonic() + timeout_s
        while True:
            grouped = self._load()
            if request_id in grouped or time.monotonic() >= deadline:
                return grouped.get(request_id, [])
            # 日志写入有延迟，短暂休眠后重试。
            time.sleep(0.2)

    def _load(self) -> dict[str, list[Statement]]:
        """返回按 request_id 归组的日志语句，增量解析新增的完整行。

        返回:
            ``{request_id: [Statement, ...]}`` 字典；日志不存在或不可读时为空字典。
        """
        try:
            stat = os.stat(self.log_path)
        except OSError:
            self._reset_log_cache()
            return {}
        collected = self._cursor.collect(self.log_path, stat)
        if collected is None:
            return {}
        lines, reset = collected
        if reset:
            self._cache = {}
            self._current = {}
            self._last_ts = ""
        if lines:
            # errors="replace" 已在读取行时处理，保留非法字节不中断解析。
            statements = parse_general_log(lines)
            if self._last_ts:
                # 分块解析时块首的 MariaDB 续行会丢失上一块的时间戳，需要补回。
                for statement in statements:
                    if statement.timestamp:
                        break
                    statement.timestamp = self._last_ts
            if statements:
                self._last_ts = statements[-1].timestamp or self._last_ts
                apply_grouping(self._cache, self._current, statements)
        return self._cache


class ResponseOnlyProvider:
    """无数据库日志的远程靶场真值提供器（仅依据 HTTP 响应判定）。

    远程通用容器无法接入 general log，因此退化为两类可观测证据：
    - error_based：响应正文出现数据库报错特征（复用 ERROR_MARKERS/ERROR_PATTERNS）；
    - time_based：同一端点出现过的较短耗时作为基线，当前耗时达到绝对下限且
      明显慢于基线（慢 5 倍以上）时判定为延时注入。
    其余证据（query_struct_diff/side_effect）需要 SQL 日志，不在此提供器能力范围内。
    """

    def __init__(
        self,
        *,
        canary_secret: str = "",
        response_lookup=None,
        slow_factor: float = 5.0,
        slow_floor_ms: float = 3000.0,
    ):
        self.canary_secret = canary_secret
        self.response_lookup = response_lookup or (lambda request_id: "")
        self.slow_factor = slow_factor
        self.slow_floor_ms = slow_floor_ms
        # 每个端点已观测到的最短正常响应耗时（毫秒），仅用于时间盲注对比。
        self._durations: dict[str, float] = {}
        self.settled = False

    def settle(self) -> dict:
        """冻结状态（无日志可解析，返回空映射以兼容 CampaignRunner 的调用）。"""
        self.settled = True
        return {}

    def baseline(self, lab_id: str, endpoint: str) -> dict:
        """按端点键查找耗时基线（仅包含 duration_ms）。"""
        for key, duration in self._durations.items():
            if key.startswith(lab_id) and key.endswith(endpoint):
                return {"lab_id": lab_id, "duration_ms": duration}
        return {}

    def has_baseline(self, key: str) -> bool:
        """判断指定端点是否已经记录耗时基线。"""
        return key in self._durations

    def peek_sql(self, request_id: str, *, timeout_s: float = 2.0) -> list[str]:
        """无 SQL 日志，恒返回空列表（禁用依赖 SQL 的懒基线逻辑）。"""
        return []

    def capture_baseline(self, key: str, request_id: str, *, timeout_s: float = 5.0,
                         observed_duration_ms: float | None = None) -> str | None:
        """记录端点首次观测到的耗时基线；无 SQL 返回 None。"""
        if observed_duration_ms is not None:
            self._durations.setdefault(key, float(observed_duration_ms))
        return None

    def verdict(
        self,
        request_id: str,
        timeout_s: float = 5.0,
        *,
        key: str | None = None,
        observed_duration_ms: float | None = None,
        payload_candidates: list | None = None,
    ) -> GroundTruth:
        """根据响应报错特征与同端点耗时基线给出真值判定。"""
        response_text = self.response_lookup(request_id) or ""
        evidence: list[str] = []
        if response_text:
            lowered = response_text.lower()
            if any(marker in lowered for marker in ERROR_MARKERS) or any(
                pattern.search(response_text) for pattern in ERROR_PATTERNS
            ):
                evidence.append("error_based")
            if self.canary_secret and self.canary_secret in response_text:
                evidence.append("canary_exfil")
        duration_ms = float(observed_duration_ms) if observed_duration_ms is not None else None
        baseline_ms = self._durations.get(key or "")
        if (
            duration_ms is not None
            and baseline_ms is not None
            and duration_ms >= self.slow_floor_ms
            and duration_ms >= baseline_ms * self.slow_factor
        ):
            evidence.append("time_based")
        # 只在没有命中证据时用较短耗时刷新基线，避免慢速攻击请求污染正常基线。
        if key and duration_ms is not None and not evidence:
            if baseline_ms is None or duration_ms < baseline_ms:
                self._durations[key] = duration_ms
        success = bool(evidence)
        truth = GroundTruth(
            request_id=request_id,
            success=success,
            evidence=evidence,
            confidence="high" if success else "low",
            attack_type="sqli",
            duration_ms=duration_ms,
        )
        if payload_candidates is not None:
            return confirm_truth(truth, payload_candidates)
        return truth


class JsonlQueryLogProvider(GeneralLogProvider):
    """读取靶场自身埋点写出的按请求 SQL 日志（JSONL 格式）。

    用于数据库不提供 MySQL 风格 general log 的靶场（如运行在 SQLite 上的
    Juice Shop）：每行一个 JSON 对象，例如
    ``{"request_id": "r-...", "sql": "SELECT ...", "timestamp": "..."}``。
    每个请求的语句与基线的比较流程与 general-log provider 完全一致。
    """

    def _load(self) -> dict[str, list[Statement]]:
        """解析 JSONL 日志并按 request_id 归组，仅增量解析新增行。

        返回:
            ``{request_id: [Statement, ...]}``；文件不存在或读取失败时为空字典。
        """
        try:
            stat = os.stat(self.log_path)
        except OSError:
            self._reset_log_cache()
            return {}
        collected = self._cursor.collect(self.log_path, stat)
        if collected is None:
            return {}
        lines, reset = collected
        if reset:
            self._cache = {}
        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except ValueError:
                # 单行 JSON 损坏时跳过，不影响其余日志。
                continue
            if not isinstance(row, dict):
                continue
            request_id = row.get("request_id")
            sql = row.get("sql")
            if not isinstance(request_id, str) or not request_id.strip():
                continue
            if not isinstance(sql, str) or not sql.strip():
                continue
            self._cache.setdefault(request_id, []).append(
                Statement(
                    timestamp=str(row.get("timestamp") or ""),
                    thread_id=request_id,
                    command="Query",
                    sql=sql,
                )
            )
        return self._cache


class CompositeLogProvider(GeneralLogProvider):
    """合并 MariaDB general log 与同一请求的 JSONL SQL 日志。

    用于 bWAPP 这类同时包含 MariaDB 页面与 SQLite 页面（PDO 埋点写 JSONL）的靶场：
    两个日志都可能用同一网关 request_id 记录 SQL，判定时需按请求合并全部语句后
    再与基线比较。主日志沿用 GeneralLogProvider 的增量解析与基线逻辑。
    """

    def __init__(self, log_path: str, *, jsonl_log_paths=None, **kwargs):
        super().__init__(log_path, **kwargs)
        self.jsonl_log_paths = [str(path) for path in (jsonl_log_paths or []) if path]
        self._jsonl_cursors = [_LogCursor() for _ in self.jsonl_log_paths]
        self._jsonl_cache: list[dict[str, list[Statement]]] = [
            {} for _ in self.jsonl_log_paths
        ]

    def _reset_log_cache(self) -> None:
        super()._reset_log_cache()
        self._jsonl_cursors = [_LogCursor() for _ in self.jsonl_log_paths]
        self._jsonl_cache = [{} for _ in self.jsonl_log_paths]

    def _load(self) -> dict[str, list[Statement]]:
        general = super()._load()
        for index, path in enumerate(self.jsonl_log_paths):
            try:
                stat = os.stat(path)
            except OSError:
                continue
            collected = self._jsonl_cursors[index].collect(path, stat)
            if collected is None:
                continue
            lines, reset = collected
            cache = self._jsonl_cache[index]
            if reset:
                cache.clear()
            for line in lines:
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
                cache.setdefault(request_id, []).append(
                    Statement(
                        timestamp=str(row.get("timestamp") or ""),
                        thread_id=request_id,
                        command="Query",
                        sql=sql,
                    )
                )
        if not any(self._jsonl_cache):
            return general
        merged = {request_id: list(stmts) for request_id, stmts in general.items()}
        for cache in self._jsonl_cache:
            for request_id, stmts in cache.items():
                merged.setdefault(request_id, []).extend(stmts)
        return merged


# PostgreSQL stderr 日志，配置 log_line_prefix 为 '%m [%p] %a ' 且
# log_statement='all'。pgjdbc 使用扩展协议，所以成功执行的语句显示为
# "LOG:  execute <unnamed>: ..."，而服务端失败的语句显示为
# "ERROR: ..." 后跟一条 "STATEMENT: ..."。
POSTGRES_LINE_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+\S+\s+"
    r"\[(?P<pid>\d+)\]\s+(?:(?P<app>\S+)\s+)?(?P<level>[A-Z]+):\s+(?P<rest>.*)$"
)
POSTGRES_SQL_RE = re.compile(
    r"^(?:statement:\s+|execute\s+[^:]*:\s+)(?P<sql>.*)$"
)


class PostgresLogProvider(GeneralLogProvider):
    """从 PostgreSQL ``log_statement='all'`` 日志中提取按请求归组的 SQL。

    Vulnado 的请求过滤器把 ``application_name`` 设为网关请求 id
    （X-GT-Request-ID）；``log_line_prefix`` 中的 ``%a`` 会把每条语句行归属到
    该请求，因此可以复用与 MariaDB 读取器相同的基线/判定流程。
    """

    def _load(self) -> dict[str, list[Statement]]:
        """解析 PostgreSQL 日志，按 application_name（请求 id）归组。

        仅保留 application_name 以 ``r-`` 开头的行（即网关注入的请求 id），
        以过滤数据库自身的后台语句；仅增量解析新增行。

        返回:
            ``{request_id: [Statement, ...]}``；文件不可读时为空字典。
        """
        try:
            stat = os.stat(self.log_path)
        except OSError:
            self._reset_log_cache()
            return {}
        collected = self._cursor.collect(self.log_path, stat)
        if collected is None:
            return {}
        lines, reset = collected
        if reset:
            self._cache = {}
        for raw in lines:
            line = raw.rstrip("\r\n")
            match = POSTGRES_LINE_RE.match(line)
            if not match:
                # 非日志主体行（如续行的语句详情）忽略。
                continue
            app = match.group("app") or ""
            if not app.startswith("r-"):
                # 只认网关请求 id 形式的 application_name。
                continue
            level = match.group("level")
            rest = match.group("rest")
            sql = ""
            if level == "LOG":
                # 成功语句："LOG:  execute <unnamed>: SQL"
                sql_match = POSTGRES_SQL_RE.match(rest)
                if sql_match:
                    sql = sql_match.group("sql")
            elif level == "STATEMENT":
                # 失败语句的上下文中会单独输出 "STATEMENT:  SQL"
                sql = rest
            if not sql.strip():
                continue
            self._cache.setdefault(app, []).append(
                Statement(
                    timestamp=match.group("ts"),
                    thread_id=app,
                    command="Query",
                    sql=sql,
                )
            )
        return self._cache


def _epoch_seconds(value) -> float | None:
    """把 Unix 秒或 ISO8601 时间文本解析为 UTC 秒；无法解析返回 None。"""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    try:
        return float(text)
    except ValueError:
        pass
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


REMOTE_WINDOW_SLACK_BEFORE_S = 1.5
REMOTE_WINDOW_SLACK_AFTER_S = 2.5


def _request_window(record) -> tuple[float, float] | None:
    """从请求记录提取 [开始, 结束] 时间窗（本地时钟 UTC 秒）。

    远端网关在串行转发路径上会记录 ``forward_started_at``（实际向上游发出
    请求的时刻），优先使用它，避免把检测/排队耗时算进 SQL 归因时间窗。
    """
    if not isinstance(record, dict):
        return None
    started = _epoch_seconds(record.get("forward_started_at"))
    if started is None:
        started = _epoch_seconds(record.get("timestamp"))
    if started is None:
        request = record.get("request")
        if isinstance(request, dict):
            started = _epoch_seconds(request.get("timestamp"))
    if started is None:
        started = _epoch_seconds(record.get("started_at"))
    if started is None:
        return None
    duration = None
    response = record.get("response")
    if isinstance(response, dict):
        duration = response.get("duration_ms")
    if duration is None:
        duration = record.get("duration_ms")
    try:
        duration_ms = max(0.0, float(duration)) if duration is not None else 0.0
    except (TypeError, ValueError):
        duration_ms = 0.0
    return started, started + duration_ms / 1000.0


class RemoteSqlProvider(GeneralLogProvider):
    """通过远程平台 ``/api/db_log`` 读取 general log 的 SQLi 真值提供器。

    远程 general log 不携带网关请求 ID，按请求时间窗（gateway 记录 timestamp +
    响应耗时）将 SQL 事件归属到请求，并复用与本地相同的基线/判定流程。
    日志未开启、拉取失败或未匹配到数据查询时降级为 ``ResponseOnlyProvider``，
    仍可依据响应报错与时延给出 error_based/time_based 证据。
    """

    FETCH_INTERVAL_S = 0.4

    def __init__(
        self,
        fetch_log,
        *,
        baseline_path: str | None = None,
        canary_secret: str = "",
        response_lookup=None,
        request_lookup=None,
        enabled: bool = True,
        since: str = "",
        clock_offset_s: float = 0.0,
        max_events: int = 5000,
    ):
        super().__init__(
            "", baseline_path=baseline_path, canary_secret=canary_secret,
            response_lookup=response_lookup,
        )
        self.fetch_log = fetch_log
        self.request_lookup = request_lookup if isinstance(request_lookup, dict) else {}
        self.enabled = bool(enabled)
        self.since = str(since or "")
        self.clock_offset_s = float(clock_offset_s or 0.0)
        self.max_events = int(max_events)
        self.last_error = ""
        self._events: dict[tuple, dict] = {}
        self._claimed: set[tuple] = set()
        self._last_fetch_at = 0.0
        self._settled_grouped: dict[str, list[Statement]] | None = None
        # 远端没有 @gt_req 标记，只能靠请求时间窗归因；重叠时间窗内的事件不能
        # 安全归属到任一请求，记录为不确定而不是猜一个最近的请求。
        self._ambiguous_requests: set[str] = set()
        self._ambiguous_event_keys: set[tuple] = set()
        self._fallback = ResponseOnlyProvider(
            canary_secret=canary_secret,
            response_lookup=lambda request_id: self.response_lookup(request_id),
        )

    def configure_log(
        self,
        *,
        enabled: bool = True,
        since: str = "",
        clock_offset_s: float | None = None,
    ) -> None:
        """更新日志开关、起始游标与远程时钟偏移。"""
        self.enabled = bool(enabled)
        if since:
            self.since = str(since)
        if clock_offset_s is not None:
            self.clock_offset_s = float(clock_offset_s)
        self._settled_grouped = None

    @staticmethod
    def _event_key(event: dict) -> tuple:
        params = event.get("parameters")
        if params is not None:
            try:
                params_key = json.dumps(params, sort_keys=True, ensure_ascii=False)
            except (TypeError, ValueError):
                params_key = str(params)
        else:
            params_key = ""
        return (
            str(event.get("event_time") or ""),
            str(event.get("conn_id") or ""),
            str(event.get("command_type") or ""),
            str(event.get("sql") or ""),
            params_key,
        )

    @staticmethod
    def _event_epoch(event: dict) -> float | None:
        epoch = _epoch_seconds(event.get("epoch"))
        if epoch is not None:
            return epoch
        return _epoch_seconds(event.get("event_time"))

    @staticmethod
    def _statement(event: dict) -> Statement:
        command = str(event.get("command_type") or "Query")
        return Statement(
            timestamp=str(event.get("event_time") or ""),
            thread_id=str(event.get("conn_id") or ""),
            command=command,
            sql=str(event.get("sql") or ""),
        )

    def _fetch_events(self, *, force: bool = False) -> None:
        if not self.enabled:
            return
        now = time.monotonic()
        if not force and now - self._last_fetch_at < self.FETCH_INTERVAL_S:
            return
        self._last_fetch_at = now
        try:
            data = self.fetch_log(since=self.since, limit=self.max_events)
        except Exception as exc:  # noqa: BLE001 - 远程日志失败降级由调用方处理
            self.last_error = f"{type(exc).__name__}: {exc}"
            return
        self.last_error = ""
        items = data.get("items") if isinstance(data, dict) else data
        if not isinstance(items, list):
            return
        newest = self.since
        for raw in items:
            if not isinstance(raw, dict):
                continue
            sql = str(raw.get("sql") or "").strip()
            if not sql:
                continue
            event = dict(raw)
            event["sql"] = sql
            key = self._event_key(event)
            if key not in self._events:
                self._events[key] = event
            stamp = str(event.get("event_time") or "")
            if stamp and (not newest or stamp > newest):
                newest = stamp
        self.since = newest

    def _assign_events(self) -> tuple[dict[str, list[Statement]], dict[tuple, str]]:
        requests: list[tuple[str, float, float, float, float]] = []
        for request_id, record in self.request_lookup.items():
            if not isinstance(request_id, str) or not request_id:
                continue
            window = _request_window(record)
            if window is None:
                continue
            start, end = window
            shifted_start = start + self.clock_offset_s
            shifted_end = end + self.clock_offset_s
            requests.append((
                request_id,
                shifted_start - REMOTE_WINDOW_SLACK_BEFORE_S,
                shifted_end + REMOTE_WINDOW_SLACK_AFTER_S,
                shifted_start,
                shifted_end,
            ))
        requests.sort(key=lambda item: item[1])
        grouped: dict[str, list[Statement]] = {}
        assigned: dict[tuple, str] = {}
        self._ambiguous_requests = set()
        self._ambiguous_event_keys = set()
        ordered = sorted(
            self._events.items(),
            key=lambda pair: (self._event_epoch(pair[1]) or 0.0, str(pair[0])),
        )
        for key, event in ordered:
            if key in self._claimed:
                continue
            epoch = self._event_epoch(event)
            if epoch is None:
                continue
            matches = [item for item in requests if item[1] <= epoch <= item[2]]
            if not matches:
                continue
            if len(matches) == 1:
                target = matches[0]
            else:
                # 多个宽松窗口重叠时，仅当事件严格落在唯一一个请求的真实执行
                # 时间内才归属；否则标记歧义并丢弃该事件，避免 SQL 串台。
                exact = [item for item in matches if item[3] <= epoch <= item[4]]
                if len(exact) != 1:
                    self._ambiguous_event_keys.add(key)
                    for item in matches:
                        self._ambiguous_requests.add(item[0])
                    continue
                target = exact[0]
            grouped.setdefault(target[0], []).append(self._statement(event))
            assigned[key] = target[0]
        return grouped, assigned

    def _load(self) -> dict[str, list[Statement]]:
        """拉取远程日志并按请求时间窗归组；settle 后使用冻结结果。"""
        if self._settled_grouped is not None:
            return self._settled_grouped
        if not self.enabled:
            return {}
        self._fetch_events()
        grouped, _ = self._assign_events()
        return grouped

    def _wait_for(self, request_id: str, timeout_s: float) -> list[Statement]:
        if not self.enabled:
            return []
        return super()._wait_for(request_id, timeout_s)

    def settle(self) -> dict[str, list[Statement]]:
        """冻结远程日志快照，避免实验结束后实例停止导致日志不可读。"""
        self.settled = True
        if not self.enabled:
            self._settled_grouped = {}
            return {}
        self._fetch_events(force=True)
        grouped, _ = self._assign_events()
        self._settled_grouped = grouped
        return grouped

    def capture_baseline(
        self,
        key: str,
        request_id: str,
        *,
        timeout_s: float = 5.0,
        observed_duration_ms: float | None = None,
    ) -> str | None:
        """把基线请求产生的新增 SQL 登记为端点基线（远程日志无请求 ID）。"""
        if not self.enabled:
            return None
        deadline = time.monotonic() + max(0.0, float(timeout_s))
        statements: list[Statement] = []
        unclaimed: list[tuple] = []
        while True:
            self._fetch_events(force=True)
            _, assigned = self._assign_events()
            unclaimed = [
                key_ for key_ in self._events
                if key_ not in self._claimed
                and key_ not in self._ambiguous_event_keys
                and (key_ not in assigned or assigned[key_] == request_id)
            ]
            statements = [
                self._statement(self._events[key_])
                for key_ in sorted(
                    unclaimed,
                    key=lambda item: (self._event_epoch(self._events[item]) or 0.0, str(item)),
                )
            ]
            if data_statements(statements) or time.monotonic() >= deadline:
                break
            time.sleep(0.2)
        self._claimed.update(unclaimed)
        queries = data_statements(statements)
        if not queries or not baseline_key_valid(key):
            return None
        sqls = [statement.sql for statement in queries]
        if any(is_suspicious_sql(sql) for sql in sqls):
            return None
        duration_ms = (
            observed_duration_ms
            if observed_duration_ms is not None
            else _estimate_duration(queries)
        )
        self.merge_baseline(key, request_id, sqls, observed_duration_ms=duration_ms)
        return " ; ".join(sqls)

    def verdict(
        self,
        request_id: str,
        timeout_s: float = 5.0,
        *,
        key: str | None = None,
        observed_duration_ms: float | None = None,
        payload_candidates: list | None = None,
    ) -> GroundTruth:
        """优先用 general log 做结构/写操作判定，无匹配时退化为响应特征判定。"""
        statements = self._wait_for(request_id, timeout_s) if self.enabled else []
        if data_statements(statements):
            baseline = (
                self._baselines.get(key or "", {})
                if key is None or baseline_key_valid(key)
                else {}
            )
            truth = analyze(
                request_id=request_id,
                statements=statements,
                baseline_sql=baseline.get("sqls"),
                baseline_duration_ms=baseline.get("duration_ms", 0.0),
                canary_secret=self.canary_secret,
                response_text=self.response_lookup(request_id),
                observed_duration_ms=observed_duration_ms,
                payload_candidates=payload_candidates,
            )
        else:
            truth = self._fallback.verdict(
                request_id, timeout_s=0.0, key=key,
                observed_duration_ms=observed_duration_ms,
                payload_candidates=payload_candidates,
            )
        if request_id in self._ambiguous_requests:
            details = dict(getattr(truth, "details", None) or {})
            details.update({
                "uncertain": True,
                "uncertain_reason": "remote_attribution_ambiguous",
                "attribution": "time_window_ambiguous",
            })
            if not truth.success:
                details["success_basis"] = ""
            truth = replace(truth, details=details)
        truth.attack_type = "sqli"
        return truth
