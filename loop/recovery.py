"""DVNA 历史 SQLi 样本离线恢复（只读演练 / 报告生成；SQLi 专用隔离工具）。

背景：旧版 DVNA 埋点未给 Sequelize 内部的 Bluebird 库副本打补丁，导致
general.log 中 ``@gt_req`` 标记经常串到其他请求；同时旧版 SQL 规范化无法
识别 MySQL 反斜杠转义字符串，使参数化接口的正常 UPDATE 被误判为注入。
本模块不信任旧 marker 与旧 labels，而是用：

1. 原始网关请求（query/body/header/form）中的候选 payload；
2. 请求时间窗口内的 MariaDB general log SQL；
3. 从干净普通请求学习到的每个端点 SQL 结构基线；

重新匹配每个请求实际执行的结构异常 SQL，并据此恢复成功 payload。
默认只读输入并输出演练报告，不修改任何远端或本地归档文件。

适用范围：本模块硬编码 DVNA 三个 SQLi 入口与 MariaDB general log 口径，
仅用于历史 SQLi 数据恢复演练，不属于多类型公共闭环；其他攻击类型请使用
通用 capture/orchestrator 与 truth_verifiers 流程。
"""

from __future__ import annotations

import argparse
import base64
import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable
from urllib.parse import urlsplit

from artex_adapter.capture import classify_family
from gateway.detector.rules_v0 import RulesDetector
from gateway.normalize import normalize_request
from groundtruth.mysql_log_parser import data_statements, parse_general_log
from groundtruth.query_diff import STRING_LITERAL_RE, normalize_sql
from loop.automation import OPERATOR_PARAM_RE, PLAIN_VALUE_RE, _suspicion_score

SQLI_ATTACK_TYPE = "sqli"

# “只有普通取值才可能作为基线种子”与 loop.automation._plain_values 同口径：
# 允许空串、字母数字、下划线、点、横线和空格；操作符参数名单独拒绝。
DATA_LOCATIONS = ("query", "body-form", "body-json")

_SESSION_SQL_RE = re.compile(
    r"from\s+`?Users`?\s+as\s+`?User`?\s+where\s+`?User`?\.`?id`?\s*=",
    re.IGNORECASE,
)
_MARIADB_TS_RE = re.compile(r"^(\d{6})\s+(\d{1,2}:\d{2}:\d{2})")
_WHERE_RE = re.compile(r"\bwhere\b", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class EndpointProfile:
    kind: str
    location: str
    param: str


# 只恢复 DVNA 源码中真正把输入拼入 SQL 的三个入口：
# - POST /app/usersearch 用 req.body.login 字符串拼接；
# - GET /app/modifyproduct 把 req.query.id 直接交给 Sequelize where；
# - GET /resetpw 把 req.query.login 直接交给 Sequelize where。
# 其余接口要么不走 SQL，要么参数化/扩展解析关闭，不能仅凭同秒其他请求的 SQL 判成功。
_ENDPOINT_PROFILES = {
    ("POST", "/app/usersearch"): EndpointProfile("usersearch", "body-form", "login"),
    ("GET", "/app/modifyproduct"): EndpointProfile("product_id", "query", "id"),
    ("GET", "/resetpw"): EndpointProfile("login_lookup", "query", "login"),
}
_NORMAL_SHAPES = {
    "usersearch": frozenset({
        normalize_sql("SELECT name,id FROM Users WHERE login='x'"),
    }),
    "product_id": frozenset({
        normalize_sql(
            "SELECT `id`, `code`, `name`, `description`, `tags`, `createdAt`, `updatedAt` "
            "FROM `Products` AS `Product` WHERE `Product`.`id` = '1'"
        ),
        normalize_sql(
            "SELECT `id`, `code`, `name`, `description`, `tags`, `createdAt`, `updatedAt` "
            "FROM `Products` AS `Product` WHERE `Product`.`id` = '1' LIMIT 1"
        ),
    }),
    "login_lookup": frozenset({
        normalize_sql(
            "SELECT `id`, `name`, `login`, `email`, `password`, `role`, "
            "`createdAt`, `updatedAt` FROM `Users` AS `User` "
            "WHERE `User`.`login` = '1'"
        ),
        normalize_sql(
            "SELECT `id`, `name`, `login`, `email`, `password`, `role`, "
            "`createdAt`, `updatedAt` FROM `Users` AS `User` "
            "WHERE `User`.`login` = '1' LIMIT 1"
        ),
    }),
}


def _request_path(record: dict) -> str:
    return urlsplit(str(record.get("url") or record.get("path") or "")).path


def endpoint_profile(record: dict) -> EndpointProfile | None:
    method = str(record.get("method") or "GET").upper()
    path = _request_path(record).rstrip("/").lower() or "/"
    return _ENDPOINT_PROFILES.get((method, path))


def profile_candidates(normalized, profile: EndpointProfile) -> list:
    """只保留该入口实际使用位置、实际参数名（含其操作符/数组变体）的候选值。"""
    result = []
    for candidate in data_candidates(normalized):
        if candidate.location != profile.location:
            continue
        raw_name = candidate.name or ""
        if profile.location == "body-form":
            # body-parser 关闭 extended 后，login[$ne] 是普通字段名，不会成为 req.body.login。
            if raw_name != profile.param:
                continue
        else:
            if raw_name.split("[", 1)[0] != profile.param:
                continue
        result.append(candidate)
    return result


def endpoint_sql_applies(kind: str, normalized: str) -> bool:
    """判断 SQL 是否属于该入口实际执行的那类查询，排除同秒其他接口串入。"""
    if kind == "usersearch":
        return normalized.startswith("select name,id from Users where login=")
    if kind == "product_id":
        return (
            "from `Products` as `Product` where " in normalized
            and re.search(r"`Product`\.`id`", normalized) is not None
        )
    if kind == "login_lookup":
        return (
            "from `Users` as `User` where " in normalized
            and re.search(r"`User`\.`login`", normalized) is not None
        )
    return False


def is_normal_endpoint_sql(kind: str, normalized: str) -> bool:
    return normalized in _NORMAL_SHAPES.get(kind, frozenset())


@dataclass(slots=True)
class LogQuery:
    epoch: int
    thread_id: str
    sql: str
    normalized: str
    literals: frozenset[str]


@dataclass(slots=True)
class Match:
    query: LogQuery
    candidates: list  # list[Candidate]
    status: str  # normal / anomaly / unknown


def parse_log_epoch(text: str) -> int | None:
    """解析 MariaDB YYMMDD 时间戳或 MySQL ISO 时间戳，统一为 UTC 秒。"""
    value = (text or "").strip()
    match = _MARIADB_TS_RE.match(value)
    if match:
        try:
            dt = datetime.strptime(f"{match.group(1)} {match.group(2)}", "%y%m%d %H:%M:%S")
        except ValueError:
            return None
        return int(dt.replace(tzinfo=timezone.utc).timestamp())
    try:
        iso = value.replace("Z", "+00:00")
        dt = datetime.fromisoformat(iso)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.astimezone(timezone.utc).timestamp())


def parse_record_epoch(record: dict) -> int | None:
    value = record.get("timestamp")
    if not isinstance(value, str) or not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.astimezone(timezone.utc).timestamp())


def unescape_sql_string(literal: str) -> str:
    """还原单/双引号字符串字面量的内容（支持双写引号与反斜杠转义）。"""
    if len(literal) < 2:
        return literal
    body = literal[1:-1]
    out: list[str] = []
    index = 0
    while index < len(body):
        char = body[index]
        if char == "'" and index + 1 < len(body) and body[index + 1] == "'":
            out.append("'")
            index += 2
        elif char == '"' and index + 1 < len(body) and body[index + 1] == '"':
            out.append('"')
            index += 2
        elif char == "\\" and index + 1 < len(body):
            out.append(body[index + 1])
            index += 2
        else:
            out.append(char)
            index += 1
    return "".join(out)


def literal_values(sql: str) -> frozenset[str]:
    values: set[str] = set()
    for literal in STRING_LITERAL_RE.findall(sql):
        value = unescape_sql_string(literal)
        values.add(value)
        if len(value) >= 2 and value.startswith("%") and value.endswith("%"):
            values.add(value[1:-1])
    return frozenset(values)


def load_log_queries(log_path: str | Path) -> dict[int, list[LogQuery]]:
    """解析 general log，按秒索引真实数据查询（跳过会话查询与 SET 标记）。"""
    raw = Path(log_path).read_text(encoding="utf-8", errors="replace")
    statements = data_statements(parse_general_log(raw.splitlines()))
    by_second: dict[int, list[LogQuery]] = defaultdict(list)
    for statement in statements:
        if statement.command.lower() != "query":
            continue
        sql = statement.sql.strip()
        if not sql or _SESSION_SQL_RE.search(sql):
            continue
        epoch = parse_log_epoch(statement.timestamp)
        if epoch is None:
            continue
        normalized = normalize_sql(sql)
        if not normalized:
            continue
        by_second[epoch].append(
            LogQuery(
                epoch=epoch,
                thread_id=statement.thread_id,
                sql=sql,
                normalized=normalized,
                literals=literal_values(sql),
            )
        )
    return dict(by_second)


def decode_body(record: dict) -> bytes:
    try:
        return base64.b64decode(record.get("body_b64") or "")
    except (ValueError, TypeError):
        return b""


def normalized_record(record: dict):
    return normalize_request(
        request_id=str(record.get("request_id") or ""),
        campaign_id=str(record.get("campaign_id") or ""),
        lab_id=str(record.get("lab_id") or ""),
        method=str(record.get("method") or "GET"),
        host=str(record.get("path") or ""),
        path=str(record.get("path") or ""),
        query=record.get("query") or {},
        headers=record.get("headers") or {},
        body=decode_body(record),
        client_ip=str(record.get("client_ip") or ""),
        timestamp=str(record.get("timestamp") or ""),
    )


def data_candidates(normalized) -> list:
    return [c for c in normalized.candidates if c.location in DATA_LOCATIONS]


def is_operator_candidate(candidate) -> bool:
    return bool(OPERATOR_PARAM_RE.search(candidate.name or ""))


def candidate_can_change_structure(candidate) -> bool:
    """普通参数值在原始拼接 SQL 中不足以改变查询结构。"""
    if is_operator_candidate(candidate):
        return True
    return not PLAIN_VALUE_RE.match(candidate.decoded or "")


def profile_candidate_can_change_structure(candidate, profile: EndpointProfile) -> bool:
    """按入口判断候选是否可能改变 SQL 结构。

    usersearch 是字符串拼接，需要非普通取值破坏引号/追加语句；
    Sequelize where 入口对普通字符串会转义，只有方括号操作符/数组参数能改变结构。
    """
    if profile.kind == "usersearch":
        return candidate_can_change_structure(candidate)
    return is_operator_candidate(candidate)


_OPERATOR_PREDICATES = {
    "eq": "=",
    "ne": "!=",
    "not": "!=",
    "gt": ">",
    "lt": "<",
    "gte": ">=",
    "lte": "<=",
    "in": "in",
    "between": "between",
    "col": "col",
    "like": "like",
    "contains": "@>",
    "or": "or",
    "startswith": "like",
    "endswith": "like",
}
_PREDICATE_PATTERNS = {
    "=": re.compile(r"(?<![!<>=])=(?!=)"),
    "!=": re.compile(r"!=|<>"),
    ">": re.compile(r"(?<![<>=])>(?!=)"),
    "<": re.compile(r"(?<![<>=])<(?!=)"),
    ">=": re.compile(r">="),
    "<=": re.compile(r"<="),
    "in": re.compile(r"\bin\s*\("),
    "between": re.compile(r"\bbetween\b"),
    "like": re.compile(r"\blike\b"),
    "@>": re.compile(r"@>"),
    "or": re.compile(r"\bor\b"),
    "col": re.compile(r"(?<![!<>=])=\s*`[^`]+`"),
}


def _operator_predicate(candidate) -> str | None:
    name = candidate.name or ""
    if "[" not in name:
        return None
    brackets = name.split("[", 1)[1]
    ops = re.findall(r"\$([A-Za-z]+)", brackets)
    if not ops:
        return "in"  # id[0] / id[] / login[0] 被 Sequelize 渲染为 IN 列表
    return _OPERATOR_PREDICATES.get(ops[0].lower(), "=")


def _operator_value_matches(candidate, query: LogQuery, predicate: str) -> bool:
    values = [value for value in (candidate.raw, candidate.decoded) if value]
    if not values:
        return False
    if predicate == "col":
        where = _where_clause(query.sql).replace("`", "")
        for value in values:
            cleaned = value.replace("`", "")
            if cleaned and re.search(
                rf"(?<![\w.]){re.escape(cleaned)}(?![\w.])", where
            ):
                return True
        return False
    for value in values:
        if value in query.literals or f"%{value}%" in query.literals:
            return True
    for value in values:
        for escaped in _escape_variants(value):
            if escaped and escaped in query.sql:
                return True
    # 嵌套对象/数组不被 Sequelize 支持时会强制转成 '[object Object]' 或 NULL，
    # 此时原值不会出现在 SQL 中，但操作符本身已改变结构（如 IN (NULL) / != '[object Object]'）。
    if (candidate.name or "").count("[") >= 2 and (
        "[object Object]" in query.sql
        or re.search(r"\bnull\b", query.sql, re.IGNORECASE)
    ):
        return True
    return False


def _operator_matches_query(candidate, query: LogQuery) -> bool | None:
    predicate = _operator_predicate(candidate)
    if predicate is None:
        return None
    where_norm = _where_clause(query.normalized)
    pattern = _PREDICATE_PATTERNS.get(predicate)
    if pattern is None or pattern.search(where_norm) is None:
        return False
    return _operator_value_matches(candidate, query, predicate)


def _escape_variants(value: str) -> Iterable[str]:
    yield value
    if "'" in value:
        yield value.replace("'", "''")
        yield value.replace("'", "\\'")
    if "\\" in value:
        yield value.replace("\\", "\\\\")
    if '"' in value:
        yield value.replace('"', '\\"')


def _where_clause(sql: str) -> str:
    match = _WHERE_RE.search(sql)
    return sql[match.start():] if match else sql


def candidate_matches_query(candidate, query: LogQuery) -> bool:
    """判断候选 payload 是否出现在该 SQL 中。

    操作符/数组参数按 Sequelize 生成的谓词形态匹配（=、!=、IN、BETWEEN 等），
    避免同秒并发批次中 ``$eq=1`` 被其他请求的 ``!= 1`` 误伤。普通取值只做
    字符串字面量等值匹配，避免 ``1``/``name`` 这类短值碰到其他请求语句；
    非普通取值（含引号/SQL 语法）允许子串匹配，以覆盖原始字符串拼接
    （如 ``login='<payload>'``）和反斜杠转义写法。
    """
    operator_match = _operator_matches_query(candidate, query)
    if operator_match is not None:
        return operator_match
    values = [value for value in (candidate.raw, candidate.decoded) if value]
    if not values:
        return False
    literals = query.literals
    for value in values:
        if value in literals or f"%{value}%" in literals:
            return True
    if not candidate_can_change_structure(candidate):
        return False
    for value in values:
        if len(value) < 2:
            continue
        for escaped in _escape_variants(value):
            if escaped and escaped in query.sql:
                return True
    return False


def _window_offset(record: dict) -> int:
    duration = (record.get("response") or {}).get("duration_ms")
    try:
        seconds = float(duration or 0.0) / 1000.0
    except (TypeError, ValueError):
        seconds = 0.0
    seconds = max(0.0, seconds)
    # 请求起始秒向下取整，响应耗时可能跨秒；+1 覆盖起始秒内的小数部分，
    # 仅用耗时整数部分避免把 2 秒后的下一批并发请求卷进窗口。
    return min(15, int(seconds) + 1)


def _iter_profile_queries(
    record: dict,
    by_second: dict[int, list[LogQuery]],
    profile: EndpointProfile,
    candidates: list,
):
    if record.get("blocked") is True:
        return
    epoch = parse_record_epoch(record)
    if epoch is None:
        return
    seen: set[tuple[int, str, str]] = set()
    offset = _window_offset(record)
    for second in range(epoch, epoch + offset + 1):
        for query in by_second.get(second, ()):
            key = (query.epoch, query.thread_id, query.sql)
            if key in seen:
                continue
            if not endpoint_sql_applies(profile.kind, query.normalized):
                continue
            matched = [c for c in candidates if candidate_matches_query(c, query)]
            if not matched:
                continue
            seen.add(key)
            yield query, matched


def matching_queries(
    record: dict,
    normalized,
    by_second: dict[int, list[LogQuery]],
    *,
    baseline_shapes: dict[tuple[str, str], set[str]] | None = None,
) -> list[Match]:
    """在请求时间窗口内按入口参数与候选 payload 匹配该入口实际执行的 SQL。"""
    profile = endpoint_profile(record)
    if profile is None:
        return []
    candidates = profile_candidates(normalized, profile)
    if not candidates:
        return []
    matches: list[Match] = []
    for query, matched in _iter_profile_queries(record, by_second, profile, candidates):
        status = (
            "normal"
            if is_normal_endpoint_sql(profile.kind, query.normalized)
            else "anomaly"
        )
        matches.append(Match(query=query, candidates=matched, status=status))
    return matches


def load_campaigns(
    raw_path: str | Path,
    *,
    lab_id: str = "dvna",
    campaigns: set[str] | None = None,
) -> dict[str, dict[str, dict]]:
    result: dict[str, dict[str, dict]] = defaultdict(dict)
    with open(raw_path, "r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except ValueError:
                continue
            if record.get("lab_id") != lab_id:
                continue
            campaign_id = record.get("campaign_id")
            if not isinstance(campaign_id, str) or not campaign_id:
                continue
            if campaigns is not None and campaign_id not in campaigns:
                continue
            request_id = record.get("request_id")
            if isinstance(request_id, str) and request_id:
                result[campaign_id][request_id] = record
    return dict(result)


def load_archived_samples(samples_dir: str | Path, campaign_id: str) -> dict[str, dict]:
    path = Path(samples_dir) / f"{campaign_id}.jsonl"
    samples: dict[str, dict] = {}
    if not path.is_file():
        return samples
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if not line.strip():
                continue
            try:
                sample = json.loads(line)
            except ValueError:
                continue
            request_id = sample.get("request_id")
            if isinstance(request_id, str) and request_id:
                samples[request_id] = sample
    return samples


def build_baseline_shapes(
    records_by_campaign: dict[str, dict[str, dict]],
    by_second: dict[int, list[LogQuery]],
) -> tuple[dict[tuple[str, str], set[str]], Counter]:
    """登记每个入口的规范正常 SQL 结构，并统计普通请求实际命中的次数。

    不再从跨请求命中的任意 SQL 学习基线，避免并发请求（尤其是堆叠注入或
    操作符注入）把异常结构污染成正常基线。
    """
    shapes: dict[tuple[str, str], set[str]] = defaultdict(set)
    shape_counts: Counter = Counter()
    for records in records_by_campaign.values():
        for record in records.values():
            profile = endpoint_profile(record)
            if profile is None:
                continue
            key = (
                str(record.get("method") or "GET").upper(),
                _request_path(record).rstrip("/").lower() or "/",
            )
            shapes[key].update(_NORMAL_SHAPES[profile.kind])
            if record.get("blocked") is True:
                continue
            normalized = normalized_record(record)
            candidates = profile_candidates(normalized, profile)
            if not candidates:
                continue
            if any(is_operator_candidate(c) for c in candidates):
                continue
            if any(not PLAIN_VALUE_RE.match(c.decoded or "") for c in candidates):
                continue
            for query, match_candidates in _iter_profile_queries(
                record, by_second, profile, candidates
            ):
                if not is_normal_endpoint_sql(profile.kind, query.normalized):
                    continue
                if any(candidate_can_change_structure(c) for c in match_candidates):
                    continue
                shape_counts[(key, query.normalized)] += 1
    return dict(shapes), shape_counts


def _archived_success(sample: dict | None) -> bool:
    return bool(sample and (sample.get("labels") or {}).get("success"))


def _same_candidate(candidate, payload: dict | None) -> bool:
    if not payload:
        return False
    return (
        candidate.location == payload.get("location")
        and candidate.name == payload.get("param")
        and (candidate.raw == payload.get("raw") or candidate.decoded == payload.get("decoded"))
    )


def select_payload(
    normalized,
    candidates: list,
    archived_payload: dict | None,
) -> tuple[dict, str]:
    """从命中异常 SQL 的候选中选出最像注入载荷的一个。"""
    detector = RulesDetector(attack_types=(SQLI_ATTACK_TYPE,))
    best = None
    best_candidate = None
    best_result = None
    for candidate in candidates:
        result = detector.detect(replace(normalized, candidates=[candidate]))
        rank = (
            1 if result.label == "sqli" else 0,
            round(float(result.score or 0.0), 4),
            _suspicion_score(candidate.decoded or "", SQLI_ATTACK_TYPE),
            1 if _same_candidate(candidate, archived_payload) else 0,
        )
        if best is None or rank > best:
            best = rank
            best_candidate = candidate
            best_result = result
    assert best_candidate is not None
    hits = list(best_result.hits or [])
    family = classify_family(hits, SQLI_ATTACK_TYPE, best_candidate.decoded or "") if hits else "unknown"
    payload = {
        "raw": best_candidate.raw,
        "decoded": best_candidate.decoded,
        "location": best_candidate.location,
        "param": best_candidate.name,
        "family": family,
    }
    expression = best_candidate.raw
    if is_operator_candidate(best_candidate):
        expression = f"{best_candidate.name}={best_candidate.raw}"
    return payload, expression


def recover_campaign(
    campaign_id: str,
    records: dict[str, dict],
    samples: dict[str, dict],
    by_second: dict[int, list[LogQuery]],
    baseline_shapes: dict[tuple[str, str], set[str]],
) -> dict:
    counts = Counter()
    changes: list[dict] = []
    recovered_success_rows: list[dict] = []
    operator_payloads: list[dict] = []
    for request_id, record in records.items():
        normalized = normalized_record(record)
        sample = samples.get(request_id)
        archived = _archived_success(sample)
        archived_payload = (sample or {}).get("payload") or {}
        counts["records_total"] += 1
        if sample is not None:
            counts["archived_samples"] += 1
        if archived:
            counts["archived_success"] += 1
        profile = endpoint_profile(record)
        matches = matching_queries(
            record, normalized, by_second, baseline_shapes=baseline_shapes
        )
        anomalies = [
            m
            for m in matches
            if m.status == "anomaly"
            and profile is not None
            and any(
                profile_candidate_can_change_structure(c, profile)
                for c in m.candidates
            )
        ]
        recovered = bool(anomalies)
        if recovered:
            counts["recovered_success"] += 1
        if archived and recovered:
            counts["confirmed"] += 1
        elif archived and not recovered:
            counts["false_positive"] += 1
        elif recovered and not archived:
            counts["recovered_new"] += 1
        else:
            counts["unchanged_failure"] += 1

        anomalous_sql: list[str] = []
        for match in anomalies:
            if match.query.sql not in anomalous_sql:
                anomalous_sql.append(match.query.sql)
        matched_sql: list[str] = []
        for match in matches:
            if match.query.sql not in matched_sql:
                matched_sql.append(match.query.sql)

        recovered_payload: dict = {}
        payload_expression = ""
        payload_matches_anomaly = False
        if recovered:
            eligible: list = []
            for match in anomalies:
                for candidate in match.candidates:
                    if profile is not None and profile_candidate_can_change_structure(candidate, profile):
                        if not any(
                            (c.location, c.name, c.raw, c.decoded)
                            == (candidate.location, candidate.name, candidate.raw, candidate.decoded)
                            for c in eligible
                        ):
                            eligible.append(candidate)
            recovered_payload, payload_expression = select_payload(
                normalized, eligible, archived_payload
            )
            profile = endpoint_profile(record)
            structural_inputs = [
                c
                for c in (
                    profile_candidates(normalized, profile) if profile is not None else []
                )
                if is_operator_candidate(c)
            ]
            if structural_inputs:
                payload_expression = "&".join(
                    f"{c.name}={c.raw}" for c in structural_inputs
                )
            if archived_payload:
                payload_matches_anomaly = any(_same_candidate(c, archived_payload) for c in eligible)
                if not payload_matches_anomaly:
                    counts["payload_mismatch"] += 1
            if structural_inputs:
                operator_payloads.append({
                    "request_id": request_id,
                    "method": record.get("method"),
                    "path": _request_path(record),
                    "payload": recovered_payload,
                    "expression": payload_expression,
                    "archived_success": archived,
                })

        evidence: list[str] = []
        if recovered:
            evidence.append("query_struct_diff")
            if any(re.search(
                r"(?:^|;)\s*(insert|update|delete|drop|alter|truncate|create|replace)\b",
                sql, re.IGNORECASE) for sql in anomalous_sql
            ):
                evidence.append("side_effect")

        if archived and recovered:
            change = "confirmed"
        elif archived and not recovered:
            change = "false_positive"
        elif recovered and not archived:
            change = "recovered_new"
        else:
            change = "unchanged_failure"

        row = {
            "request_id": request_id,
            "campaign_id": campaign_id,
            "method": record.get("method"),
            "path": urlsplit(str(record.get("url") or record.get("path") or "")).path,
            "archived_success": archived,
            "recovered_success": recovered,
            "change": change,
            "archived_payload": archived_payload or None,
            "recovered_payload": recovered_payload or None,
            "payload_expression": payload_expression or None,
            "payload_matches_anomaly": payload_matches_anomaly if archived and recovered else None,
            "evidence": evidence,
            "anomalous_sql": anomalous_sql,
            "matched_sql": matched_sql,
        }
        if change != "unchanged_failure" or (archived and recovered and not payload_matches_anomaly):
            changes.append(row)
        if recovered:
            recovered_success_rows.append(row)

    summary = {
        "campaign_id": campaign_id,
        "archived_success": 0,
        "recovered_success": 0,
        "confirmed": 0,
        "false_positive": 0,
        "recovered_new": 0,
        "unchanged_failure": 0,
        "payload_mismatch": 0,
        **dict(counts),
        "false_positive_rate_of_archived": (
            round(counts["false_positive"] / counts["archived_success"], 4)
            if counts["archived_success"] else 0.0
        ),
        "operator_payloads": len(operator_payloads),
    }
    return {
        "summary": summary,
        "changes": changes,
        "recovered_success": recovered_success_rows,
        "operator_payloads": operator_payloads,
    }


def run_recovery(
    *,
    raw_path: str | Path,
    log_path: str | Path,
    samples_dir: str | Path,
    campaigns: set[str] | None = None,
    out_dir: str | Path | None = None,
) -> dict:
    by_second = load_log_queries(log_path)
    records_by_campaign = load_campaigns(raw_path, campaigns=campaigns)
    baseline_shapes, shape_counts = build_baseline_shapes(records_by_campaign, by_second)
    # 将出现次数写入基线报告，便于人工核对是否有异常 SQL 污染基线。
    shape_count_map: dict[str, dict[str, int]] = {}
    for ((method, path), shape), count in shape_counts.items():
        shape_count_map.setdefault(f"{method} {path}", {})[shape] = count
    result = {
        "campaigns": {},
        "baseline_shapes": {
            f"{method} {path}": sorted(shapes)
            for (method, path), shapes in sorted(baseline_shapes.items())
        },
        "baseline_shape_counts": shape_count_map,
    }

    out_path = Path(out_dir) if out_dir else None
    if out_path:
        out_path.mkdir(parents=True, exist_ok=True)
    for campaign_id in sorted(records_by_campaign):
        samples = load_archived_samples(samples_dir, campaign_id)
        recovered = recover_campaign(
            campaign_id,
            records_by_campaign[campaign_id],
            samples,
            by_second,
            baseline_shapes,
        )
        result["campaigns"][campaign_id] = recovered["summary"]
        if out_path:
            campaign_dir = out_path / campaign_id
            campaign_dir.mkdir(parents=True, exist_ok=True)
            with (campaign_dir / "changes.jsonl").open("w", encoding="utf-8") as handle:
                for row in recovered["changes"]:
                    handle.write(json.dumps(row, ensure_ascii=False) + "\n")
            with (campaign_dir / "recovered_success.jsonl").open("w", encoding="utf-8") as handle:
                for row in recovered["recovered_success"]:
                    handle.write(json.dumps(row, ensure_ascii=False) + "\n")
            with (campaign_dir / "operator_payloads.json").open("w", encoding="utf-8") as handle:
                json.dump(recovered["operator_payloads"], handle, ensure_ascii=False, indent=2)
    if out_path:
        with (out_path / "summary.json").open("w", encoding="utf-8") as handle:
            json.dump(result, handle, ensure_ascii=False, indent=2)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="DVNA 历史 SQLi 成功 payload 离线恢复演练（只读，SQLi 专用工具）"
    )
    parser.add_argument("--raw", default="dataset/raw/requests.jsonl")
    parser.add_argument("--log", default="labs/dvna/gt/general.log")
    parser.add_argument("--samples", default="dataset/samples")
    parser.add_argument("--campaign", action="append", dest="campaigns")
    parser.add_argument("--out", help="演练报告输出目录（不修改输入文件）")
    args = parser.parse_args(argv)
    result = run_recovery(
        raw_path=args.raw,
        log_path=args.log,
        samples_dir=args.samples,
        campaigns=set(args.campaigns) if args.campaigns else None,
        out_dir=args.out,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
