"""请求级真值判定口径与基线卫生规则。

本模块集中维护两类与“注入是否真正成功”直接相关的规则：

1. 基线种子/基线文件卫生：普通输入判定、操作符参数拒绝、可疑 SQL 拒绝；
2. 请求级成功口径：把 ``GroundTruth`` 中的 SQL 证据与本次请求实际携带的
   参数值绑定，只有可归因于该请求的注入证据才算成功。

SQL 结构差异本身不足以证明注入成功：旧的/不完整基线、旧版 DVNA 埋点的
跨请求 SQL 串扰、参数化查询转义后的引号，都会产生结构差异但并未改变 SQL。
因此这里要求至少存在一个“可改变 SQL 结构”的候选（非普通输入或操作符参数），
并且观测 SQL 中确实出现该候选的未转义内容（或操作符谓词结构）。
"""

from __future__ import annotations

import re
from dataclasses import replace
from typing import Any

from gateway.normalize import record_candidates
from groundtruth.query_diff import (
    MULTIBYTE_ESCAPE_CHARSETS,
    STRING_LITERAL_RE,
    decode_sql_for_charset,
    expand_executable_comments,
    normalize_sql,
)
from groundtruth.side_channel import (
    looks_like_command_injection,
    looks_like_csrf_candidate,
    looks_like_file_upload,
    looks_like_nosql,
    looks_like_open_redirect,
    looks_like_path_traversal,
    looks_like_ssrf,
    looks_like_ssti,
    looks_like_xxe,
)
from groundtruth.xss import extract_markers, looks_like_xss

# 方括号形式的操作符/数组参数名（如 id[$col]、name[$ne]、id[$or][0][$gt]）。
OPERATOR_PARAM_RE = re.compile(r"\[")
# 旧版单值白名单保留给调用方兼容；新的普通值判定见 plain_value_ok。
PLAIN_VALUE_RE = re.compile(r"^[A-Za-z0-9_.@+\- ]{0,32}$")

# 普通参数值里出现这些元字符/注释/逻辑连接符就不可能是干净基线种子。
SQL_META_RE = re.compile(r"['\"`;#\\()=<>]|--|/\*|\|\||&&")
SQL_KEYWORD_RE = re.compile(
    r"(?i)\b(?:or|and|xor|union|select|sleep|benchmark|pg_sleep|waitfor|"
    r"extractvalue|updatexml|load_file|information_schema|insert|update|"
    r"delete|drop|alter|truncate|create|replace|outfile|exec|call|show|"
    r"regexp)\b|\bcase\s+when\b|\binto\s+(?:outfile|dumpfile)\b"
)
SQL_FUNC_RE = re.compile(
    r"(?i)\b(?:sleep|benchmark|pg_sleep|extractvalue|updatexml|load_file|"
    r"concat|group_concat|floor|rand|exp|ascii|substr|substring|mid|length|"
    r"char_length|left|right|ord|if|ifnull|coalesce|cast|convert|database|"
    r"version|user|current_user|schema|strcmp|locate|position|md5|sha1|hex|"
    r"unhex|unix_timestamp|now|sysdate|connection_id|master_gtid_wait|"
    r"get_lock)\s*\("
)
SQL_BOOL_RE = re.compile(
    r"(?i)\d\s*(?:=|<>|!=|>|<|&&|\|\|)\s*[!\d']|"
    r"['\"`)]\s*(?:or|and|xor)\b|\|\||&&"
)
SQL_COMMENT_RE = re.compile(r"--|#|/\*")
# 数字上下文中的算术/位运算表达式（如 2-1、1^2、8%3、~1）；单纯的负数、数字、
# 日期与科学计数法不算注入表达式，避免普通参数误报。
_NUMERIC_SIMPLE_RE = re.compile(r"^\s*-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?\s*$")
_NUMERIC_DATE_RE = re.compile(
    r"^\s*\d{4}[-/]\d{1,2}[-/]\d{1,2}(?:[ T]\d{1,2}:\d{2}(?::\d{2})?)?\s*$"
)
_NUMERIC_ARITH_RE = re.compile(
    r"^\s*~?\s*-?\d+(?:\.\d+)?"
    r"(?:\s*(?:[+\-*/%^&|]|<<|>>)\s*~?\s*-?\d+(?:\.\d+)?)+\s*$"
)
_NUMERIC_UNARY_RE = re.compile(r"^\s*~\s*-?\d+(?:\.\d+)?\s*$")
TIME_SQL_RE = re.compile(
    r"(?i)\b(?:sleep|benchmark|pg_sleep|master_gtid_wait|get_lock)\s*\(|"
    r"\bwaitfor\s+delay\b"
)
TIME_PAYLOAD_RE = re.compile(
    r"(?i)\b(?:sleep|benchmark|pg_sleep|master_gtid_wait|get_lock)\s*\(|"
    r"\bwaitfor\s+delay\b"
)
WRITE_RE = re.compile(
    r"(?:^|;)\s*(insert|update|delete|drop|alter|truncate|create|replace)\b",
    re.IGNORECASE,
)

_SUSPICIOUS_SQL_TOKENS = (
    "union",
    "sleep(",
    "benchmark(",
    "pg_sleep(",
    "waitfor delay",
    "information_schema",
    "or 1=1",
    "extractvalue",
    "updatexml",
    "load_file",
    "into outfile",
    "into dumpfile",
)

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


def plain_value_ok(value: str) -> bool:
    """判断参数值是否足够普通，可用于登记正常基线。

    不再使用狭窄的字符白名单（正常密码里的 ``!`` 等符号会让端点永远采不到
    基线），改为拒绝 SQL 元字符、注释、逻辑/比较表达式和 SQL 关键字/函数。
    """
    if not isinstance(value, str):
        return False
    if any(ord(ch) < 32 for ch in value):
        return False
    if SQL_META_RE.search(value):
        return False
    if SQL_KEYWORD_RE.search(value) or SQL_FUNC_RE.search(value):
        return False
    if SQL_BOOL_RE.search(value):
        return False
    return True


def looks_like_sqli(value: str) -> bool:
    """值中是否包含可改变 SQL 结构的 SQLi 信号（不是单纯的引号探测）。"""
    if not isinstance(value, str) or not value:
        return False
    return bool(
        SQL_KEYWORD_RE.search(value)
        or SQL_FUNC_RE.search(value)
        or SQL_BOOL_RE.search(value)
        or SQL_COMMENT_RE.search(value)
    )


_QUOTE_PROBE_RE = re.compile(r"['\"`\\]")


def looks_like_numeric_expression(value: str) -> bool:
    """判断值是否为数字上下文中的算术/位运算表达式（不把普通数字/日期当注入）。"""
    if not isinstance(value, str):
        return False
    text = value.strip()
    if not text or not any(ch.isdigit() for ch in text):
        return False
    if _NUMERIC_SIMPLE_RE.match(text) or _NUMERIC_DATE_RE.match(text):
        return False
    return bool(_NUMERIC_ARITH_RE.match(text) or _NUMERIC_UNARY_RE.match(text))


def looks_like_quote_probe(value: str) -> bool:
    """判断值是否为仅含引号/反斜杠的探测载荷（需配合报错证据才可采纳）。"""
    if not isinstance(value, str) or not value.strip():
        return False
    return bool(_QUOTE_PROBE_RE.search(value))


def is_suspicious_sql(sql: str) -> bool:
    """拒绝包含注入语法特征的 SQL，避免污染基线文件。"""
    lowered = (sql or "").lower()
    return any(token in lowered for token in _SUSPICIOUS_SQL_TOKENS)


def baseline_key_valid(key: Any) -> bool:
    """基线键必须包含四段，且参数名列表里不能出现方括号操作符。"""
    if not isinstance(key, str):
        return False
    parts = key.split("|", 3)
    if len(parts) < 4:
        return False
    params = parts[3]
    names = [name for name in params.split(",") if name]
    return not any(OPERATOR_PARAM_RE.search(name) for name in names)


# 单条基线 SQL 的合理长度上限；超过该长度的正常查询通常是探测输入产生的超长字面量。
MAX_BASELINE_SQL_CHARS = 4096


def compact_baseline_sqls(sqls: list[str]) -> list[str]:
    """按归一化结构去重基线 SQL，同一结构只保留一条代表语句。

    同一端点的正常请求只会在字面量上不同（如不同的登录名）；若把每条原始
    SQL 都保留下来，基线文件会被大量相似语句和超长探测值撑大，展示“基线
    SQL”时还可能挑中异常长值。比较时本就按 ``normalize_sql`` 的结构形态，
    因此这里每个结构只保留最先出现的正常长度语句；若先前只有超长探测值，
    则让位于后续的正常长度语句。
    """
    by_shape: dict[str, tuple[str, bool]] = {}
    order: list[str] = []
    for sql in sqls:
        try:
            shape = normalize_sql(sql)
        except Exception:  # noqa: BLE001 - 解析失败时按原文去重
            shape = sql
        oversized = len(sql) > MAX_BASELINE_SQL_CHARS
        previous = by_shape.get(shape)
        if previous is None:
            order.append(shape)
            by_shape[shape] = (sql, oversized)
        elif previous[1] and not oversized:
            by_shape[shape] = (sql, oversized)
    return [by_shape[shape][0] for shape in order]


def sanitize_baselines(data: Any) -> dict[str, dict]:
    """过滤基线字典，移除操作符键、空 SQL 以及被污染的可疑 SQL。"""
    if not isinstance(data, dict):
        return {}
    cleaned: dict[str, dict] = {}
    for key, value in data.items():
        if not baseline_key_valid(key) or not isinstance(value, dict):
            continue
        sqls = value.get("sqls")
        if not isinstance(sqls, list) or not sqls:
            continue
        if any(
            not isinstance(sql, str) or not sql.strip() or is_suspicious_sql(sql)
            for sql in sqls
        ):
            continue
        entry = dict(value)
        entry["sqls"] = compact_baseline_sqls([sql for sql in sqls])
        duration = entry.get("duration_ms")
        if (
            not isinstance(duration, (int, float))
            or isinstance(duration, bool)
            or duration < 0
        ):
            entry["duration_ms"] = 0.0
        cleaned[key] = entry
    return cleaned


def request_candidates(record: dict) -> list:
    """重建网关记录经过归一化后的候选参数列表（含 cookie/header 与原始 wire 编码）。"""
    return record_candidates(record)


def record_plain_values(record: dict) -> bool:
    """记录里所有 query/form/json 参数都普通、且不含操作符参数名。"""
    for candidate in request_candidates(record):
        if candidate.location not in ("query", "body-form", "body-json"):
            continue
        if OPERATOR_PARAM_RE.search(candidate.name or ""):
            return False
        if not plain_value_ok(candidate.decoded or ""):
            return False
    return True


def candidate_can_change_structure(candidate: Any) -> bool:
    """判断候选值是否可能真正改变 SQL 结构，而非普通输入或孤立引号探测。"""
    name = str(_field(candidate, "name") or "")
    value = str(_field(candidate, "decoded") or "")
    if OPERATOR_PARAM_RE.search(name):
        return True
    if not value.strip():
        return False
    return looks_like_sqli(value) or looks_like_numeric_expression(value)


def _field(candidate: Any, name: str, default: str = "") -> str:
    if isinstance(candidate, dict):
        return candidate.get(name, default)
    return getattr(candidate, name, default)


def _operator_predicate(candidate: Any) -> str | None:
    name = str(_field(candidate, "name") or "")
    if "[" not in name:
        return None
    brackets = name.split("[", 1)[1]
    ops = re.findall(r"\$([A-Za-z]+)", brackets)
    if not ops:
        return "in"
    return _OPERATOR_PREDICATES.get(ops[0].lower(), "=")


# SQL 词法分类使用的关键字集合：用于区分真正的 SQL 结构与普通标识符，
# 避免候选仅命中表名/列名（如 login 命中 phome_enewsloginfail）就被当成注入。
_SQL_KEYWORDS = frozenset("""
    select from where union all or and xor not insert into update set delete drop
    alter truncate create replace values value order by group having limit offset
    join on as case when then else end null true false is like in between exists
    distinct sleep benchmark pg_sleep extractvalue updatexml load_file
    information_schema outfile dumpfile waitfor delay exec call show regexp rlike
    if ifnull coalesce cast convert concat group_concat floor rand ascii substr
    substring mid length char_length left right ord database version user
    current_user schema strcmp locate position md5 sha1 hex unhex unix_timestamp
    now sysdate connection_id master_gtid_wait get_lock
""".split())

_QUOTE_PROBE_CHARS = "'\"`\\"


def _tokenize_sql(sql: str) -> list[tuple[str, int, int]]:
    """把 SQL 切成 (kind, start, end) 词法片段，供结构/字面量匹配使用。

    支持单/双引号字符串（含反斜杠转义与双写引号）、反引号标识符、
    ``--`` / ``#`` / ``/* */`` 注释、裸单词与运算符。字符串和注释内部
    的引号、分号、关键字不会参与结构判断。
    """
    tokens: list[tuple[str, int, int]] = []
    i, n = 0, len(sql)
    while i < n:
        ch = sql[i]
        if ch.isspace():
            i += 1
            continue
        if sql.startswith("--", i) or ch == "#":
            j = sql.find("\n", i)
            j = n if j < 0 else j
            tokens.append(("comment", i, j))
            i = j
            continue
        if sql.startswith("/*", i):
            j = sql.find("*/", i + 2)
            j = n if j < 0 else j + 2
            tokens.append(("comment", i, j))
            i = j
            continue
        if ch in ("'", '"'):
            quote = ch
            j = i + 1
            while j < n:
                c = sql[j]
                if c == "\\" and j + 1 < n:
                    j += 2
                    continue
                if c == quote:
                    if j + 1 < n and sql[j + 1] == quote:
                        j += 2
                        continue
                    j += 1
                    break
                j += 1
            tokens.append(("string", i, j))
            i = j
            continue
        if ch == "`":
            j = i + 1
            while j < n:
                if sql[j] == "`":
                    if j + 1 < n and sql[j + 1] == "`":
                        j += 2
                        continue
                    j += 1
                    break
                j += 1
            tokens.append(("ident", i, j))
            i = j
            continue
        if ch.isdigit():
            j = i + 1
            while j < n and (sql[j].isdigit() or sql[j] == "."):
                j += 1
            tokens.append(("number", i, j))
            i = j
            continue
        if ch.isalpha() or ch in ("_", "$"):
            j = i + 1
            while j < n and (sql[j].isalnum() or sql[j] in ("_", "$")):
                j += 1
            word = sql[i:j].lower()
            tokens.append(("keyword" if word in _SQL_KEYWORDS else "word", i, j))
            i = j
            continue
        tokens.append(("op", i, i + 1))
        i += 1
    return tokens


def _masked_sql(sql: str, tokens: list[tuple[str, int, int]]) -> str:
    """把字符串与注释替换为空格（长度不变），仅保留可执行的 SQL 结构。"""
    chars = list(sql)
    for kind, start, end in tokens:
        if kind in ("string", "comment"):
            for index in range(start, end):
                chars[index] = " "
    return "".join(chars)


def _is_word_char(ch: str) -> bool:
    return ch.isalnum() or ch in ("_", "$")


def _match_value_in_sql(
    sql: str, tokens: list[tuple[str, int, int]], value: str,
) -> str | None:
    """在 SQL 中查找候选值，返回 ``structure`` / ``literal`` / None。

    - 命中的 span 必须对齐词边界，排除标识符内部子串；
    - span 完全落在一个字符串字面量内时只返回 ``literal``（不会被当作注入结构）；
    - span 完全落在一个注释内时返回 None；
    - 只命中普通单词/反引号标识符（表名、列名）时返回 None。
    """
    if len(value) < 1:
        return None
    lowered = sql.lower()
    needle = value.lower()
    if not needle:
        return None
    starts_word = _is_word_char(needle[0])
    ends_word = _is_word_char(needle[-1])
    pos = 0
    while True:
        start = lowered.find(needle, pos)
        if start < 0:
            break
        pos = start + 1
        end = start + len(needle)
        if starts_word and start > 0 and _is_word_char(sql[start - 1]):
            continue
        if ends_word and end < len(sql) and _is_word_char(sql[end]):
            continue
        overlapping = [
            (kind, tok_start, tok_end)
            for kind, tok_start, tok_end in tokens
            if tok_end > start and tok_start < end
        ]
        if not overlapping:
            continue
        # 完全处于一个注释内：不参与执行，不能作为注入证据。
        if any(kind == "comment" and tok_start <= start and end <= tok_end
               for kind, tok_start, tok_end in overlapping):
            continue
        # 完全处于一个字符串字面量内：只算字面量命中，不算结构注入。
        if any(kind == "string" and tok_start <= start and end <= tok_end
               for kind, tok_start, tok_end in overlapping):
            return "literal"
        # 只命中普通单词或反引号标识符：表名/列名不算 payload。
        if all(kind in ("word", "ident") for kind, _, _ in overlapping):
            continue
        return "structure"
    return None


def _operator_matches_sql(candidate: Any, sql: str, tokens) -> bool:
    """操作符参数（如 id[$ne]）按基础参数名 + 谓词结构匹配活跃 SQL。"""
    lowered = sql.lower()
    masked = _masked_sql(sql, tokens).lower()
    name = str(_field(candidate, "name") or "")
    raw = str(_field(candidate, "raw") or "")
    decoded = str(_field(candidate, "decoded") or "")
    values = {value.lower() for value in (raw, decoded) if len(value) >= 2}
    base = name.split("[", 1)[0].lower()
    if not base:
        return False
    if not re.search(r"(?<![\w])" + re.escape(base) + r"(?![\w])", masked):
        return False
    predicate = _operator_predicate(candidate) or "="
    pattern = _PREDICATE_PATTERNS.get(predicate)
    if pattern is not None:
        return pattern.search(masked) is not None
    if values and any(value in lowered for value in values):
        return True
    if name.count("[") >= 2 and (
        "[object object]" in lowered or re.search(r"\bnull\b", masked)
    ):
        return True
    return False


def _quote_probe_matches_sql(candidate: Any, sql: str, tokens) -> bool:
    """引号探测仅在响应报错证据存在时作为兜底：SQL 中需出现未转义引号。"""
    raw, decoded = _candidate_texts(candidate)
    probe = decoded or raw
    if not probe or len(probe) > 2:
        return False
    if not any(ch in _QUOTE_PROBE_CHARS for ch in probe):
        return False
    masked = _masked_sql(sql, tokens)
    return any(ch in masked for ch in _QUOTE_PROBE_CHARS)


def _normalize_charset_escapes(text: str, charset: str) -> str:
    """多字节字符集下，紧跟在非 ASCII 字符后的反斜杠会被服务端吞掉。

    例如 UTF-8 字节按 GBK 解释时 ``丁\'`` 的双字节字符吞掉反斜杠，引号实际
    闭合了字符串；匹配前去掉这类反斜杠，避免仍把它当作转义引号。
    """
    name = (charset or "").strip().strip("'\"").lower()
    if name not in MULTIBYTE_ESCAPE_CHARSETS:
        return text
    return re.sub(r"(?<=[^\x00-\x7f])\\(?=['\"`\\])", "", text)


def _candidate_sql_match_text(
    candidate: Any, sql: str, *, allow_quote_probe: bool = False,
) -> str | None:
    """在单份 SQL 文本上匹配候选（内部辅助，调用方已处理 charset）。"""
    tokens = _tokenize_sql(sql)
    name = str(_field(candidate, "name") or "")
    if "[" in name:
        return "operator" if _operator_matches_sql(candidate, sql, tokens) else None
    raw, decoded = _candidate_texts(candidate)
    values: list[str] = []
    for value in (decoded, raw):
        if value and len(value) >= 2 and value not in values:
            values.append(value)
    for value in values:
        kind = _match_value_in_sql(sql, tokens, value)
        if kind == "structure":
            return "structure"
        # literal 暂存：若后续片段/其他表示能形成结构匹配则优先结构。
    for value in values:
        for fragment in re.split(r";", value):
            fragment = re.sub(r"(?:--|#|/\*).*$", "", fragment, flags=re.DOTALL).strip()
            if len(fragment) < 4:
                continue
            if not (
                SQL_KEYWORD_RE.search(fragment)
                or SQL_FUNC_RE.search(fragment)
                or SQL_BOOL_RE.search(fragment)
            ):
                continue
            if _match_value_in_sql(sql, tokens, fragment) == "structure":
                return "stacked"
    literal_hit = any(
        _match_value_in_sql(sql, tokens, value) == "literal" for value in values
    )
    if literal_hit:
        return "literal"
    if allow_quote_probe and _quote_probe_matches_sql(candidate, sql, tokens):
        return "quote_probe"
    return None


def _candidate_sql_match(
    candidate: Any, sql: str, *, allow_quote_probe: bool = False, charset: str = "",
) -> str | None:
    """判断候选与实际执行 SQL 的匹配类型。

    返回 ``structure`` / ``stacked`` / ``operator`` / ``literal`` / ``quote_probe``，
    未匹配返回 None。只有 structure/stacked/operator/quote_probe 可作为注入证据。
    对可执行注释同时尝试原始 SQL 与展开后的 SQL：候选包含 ``/*!...*/`` 包装时
    可靠原始文本匹配，候选只含内部表达式时靠展开文本匹配。
    """
    if charset:
        sql = _normalize_charset_escapes(sql, charset)
        if isinstance(candidate, dict):
            candidate = {
                **candidate,
                "raw": _normalize_charset_escapes(str(candidate.get("raw") or ""), charset),
                "decoded": _normalize_charset_escapes(str(candidate.get("decoded") or ""), charset),
            }
        else:
            candidate = {
                "name": getattr(candidate, "name", ""),
                "raw": _normalize_charset_escapes(str(getattr(candidate, "raw", "") or ""), charset),
                "decoded": _normalize_charset_escapes(str(getattr(candidate, "decoded", "") or ""), charset),
            }
    variants = [sql]
    expanded = expand_executable_comments(sql)
    if expanded != sql:
        variants.append(expanded)
    literal = None
    for variant in variants:
        kind = _candidate_sql_match_text(
            candidate, variant, allow_quote_probe=allow_quote_probe,
        )
        if kind is not None and kind != "literal":
            return kind
        if kind == "literal":
            literal = "literal"
    return literal


def _candidate_matches_sql(
    candidate: Any, sql: str, *, allow_quote_probe: bool = False,
) -> bool:
    """判断候选是否以结构/抛错形式出现在观测 SQL 中（兼容旧调用方）。"""
    kind = _candidate_sql_match(candidate, sql, allow_quote_probe=allow_quote_probe)
    if kind is None:
        return False
    return kind != "literal"


def _candidate_matches_sqls(
    candidate: Any, sqls: list[str], *, allow_quote_probe: bool = False,
    charset: str = "",
) -> bool:
    """判断候选是否与任一观测 SQL 相关（兼容堆叠语句被驱动拆分/截断）。"""
    for sql in sqls:
        kind = _candidate_sql_match(
            candidate, sql, allow_quote_probe=allow_quote_probe, charset=charset,
        )
        if kind is not None and kind != "literal":
            return True
    return False


def matched_sql_candidates(
    candidates: list, sqls: list[str], *, sql_charset: str = "",
    allow_quote_probe: bool = False,
) -> list:
    """返回与任意观测 SQL 形成结构匹配（或操作符/堆叠/引号兜底）的候选。

    纯字面量命中（候选只出现在字符串字面量里）不算，供真值确认和唯一 payload
    选择共同使用。
    """
    matched: list = []
    for candidate in candidates:
        if any(
            (_candidate_sql_match(
                candidate, sql, allow_quote_probe=allow_quote_probe, charset=sql_charset,
            ) or "literal") != "literal"
            for sql in sqls
        ):
            matched.append(candidate)
    return matched


def _strip_sql_literals(sql: str, *, charset: str = "") -> str:
    return STRING_LITERAL_RE.sub("?", decode_sql_for_charset(sql, charset))


def _candidate_texts(candidate: Any) -> tuple[str, str]:
    return (
        str(_field(candidate, "raw") or ""),
        str(_field(candidate, "decoded") or ""),
    )


def confirm_xss_truth(truth: Any, candidates: list | None) -> Any:
    """按请求级口径收敛 XSS 真值：必须存在可执行载荷且与本次请求绑定。

    - 请求候选里至少有一个包含可执行 XSS 结构；
    - 证据必须包含 ``xss_reflected``；
    - 若真值携带唯一标记 / 载荷片段，请求候选中必须包含同一标记 / 载荷。
    """
    if candidates is None or truth is None or not getattr(truth, "success", False):
        return truth
    evidence = list(getattr(truth, "evidence", None) or [])
    if "xss_reflected" not in evidence:
        return replace(truth, success=False, evidence=[], confidence="low")
    structural = [
        candidate for candidate in candidates
        if looks_like_xss(_candidate_texts(candidate)[1] or _candidate_texts(candidate)[0])
    ]
    if not structural:
        return replace(truth, success=False, evidence=[], confidence="low")
    details = getattr(truth, "details", None) or {}
    marker = str(details.get("marker") or "") if isinstance(details, dict) else ""
    payload = str(details.get("payload") or "") if isinstance(details, dict) else ""
    if marker:
        matched = any(
            marker in raw or marker in decoded
            for candidate in structural
            for raw, decoded in (_candidate_texts(candidate),)
        )
    elif payload:
        matched = any(
            payload.strip() in raw or payload.strip() in decoded
            for candidate in structural
            for raw, decoded in (_candidate_texts(candidate),)
        )
    else:
        matched = True
    if not matched:
        return replace(truth, success=False, evidence=[], confidence="low")
    return replace(truth, success=True, evidence=["xss_reflected"], confidence="high")


def _confirm_side_channel_truth(
    truth: Any,
    candidates: list | None,
    *,
    allowed_evidence: set[str],
    structural_predicate,
) -> Any:
    """按请求级口径收敛侧信道/文件写入证据：证据类型、载荷结构与标记都必须匹配。"""
    if candidates is None or truth is None or not getattr(truth, "success", False):
        return truth
    evidence = list(getattr(truth, "evidence", None) or [])
    matched_evidence = [item for item in evidence if item in allowed_evidence]
    if not matched_evidence:
        return replace(truth, success=False, evidence=[], confidence="low")
    structural = [
        candidate for candidate in candidates
        if structural_predicate(_candidate_texts(candidate)[1] or _candidate_texts(candidate)[0])
    ]
    if not structural:
        return replace(truth, success=False, evidence=[], confidence="low")
    details = getattr(truth, "details", None) or {}
    marker = str(details.get("marker") or "") if isinstance(details, dict) else ""
    payload = str(details.get("payload") or "") if isinstance(details, dict) else ""
    if marker:
        matched = any(
            marker in raw or marker in decoded
            for candidate in structural
            for raw, decoded in (_candidate_texts(candidate),)
        )
    elif payload:
        matched = any(
            payload.strip() in raw or payload.strip() in decoded
            for candidate in structural
            for raw, decoded in (_candidate_texts(candidate),)
        )
    else:
        matched = True
    if not matched:
        return replace(truth, success=False, evidence=[], confidence="low")
    kept: list[str] = []
    for item in matched_evidence:
        if item not in kept:
            kept.append(item)
    return replace(truth, success=True, evidence=kept, confidence="high")


def confirm_command_injection_truth(truth: Any, candidates: list | None) -> Any:
    """命令注入真值确认：证据须为 canary_file/oast_callback 且载荷具备命令执行结构。"""
    return _confirm_side_channel_truth(
        truth, candidates,
        allowed_evidence={"canary_file", "oast_callback"},
        structural_predicate=looks_like_command_injection,
    )


def confirm_ssrf_truth(truth: Any, candidates: list | None) -> Any:
    """SSRF 真值确认：证据须为 oast_callback/canary_file 且载荷包含 SSRF 目标。"""
    return _confirm_side_channel_truth(
        truth, candidates,
        allowed_evidence={"oast_callback", "canary_file"},
        structural_predicate=looks_like_ssrf,
    )


def confirm_xxe_truth(truth: Any, candidates: list | None) -> Any:
    """XXE 真值确认：证据须为 oast_callback/canary_file/error_based 且载荷包含外部实体构造。"""
    return _confirm_side_channel_truth(
        truth, candidates,
        allowed_evidence={"oast_callback", "canary_file", "error_based"},
        structural_predicate=looks_like_xxe,
    )


def confirm_path_traversal_truth(truth: Any, candidates: list | None) -> Any:
    """路径穿越真值确认：证据须为 file_marker/canary_file 且载荷包含 traversal 结构。"""
    return _confirm_side_channel_truth(
        truth, candidates,
        allowed_evidence={"file_marker", "canary_file"},
        structural_predicate=looks_like_path_traversal,
    )


def confirm_file_upload_truth(truth: Any, candidates: list | None) -> Any:
    """文件上传真值确认：证据须为 upload_marker 且请求携带危险上传文件结构。"""
    return _confirm_side_channel_truth(
        truth, candidates,
        allowed_evidence={"upload_marker"},
        structural_predicate=looks_like_file_upload,
    )


def confirm_nosql_truth(truth: Any, candidates: list | None) -> Any:
    """NoSQL 真值确认：证据须为 nosql_log 且载荷包含操作符/JS 谓词结构。"""
    return _confirm_side_channel_truth(
        truth, candidates,
        allowed_evidence={"nosql_log"},
        structural_predicate=looks_like_nosql,
    )


def confirm_ssti_truth(truth: Any, candidates: list | None) -> Any:
    """SSTI 真值确认：证据须为 template_marker 且载荷包含模板表达式结构。"""
    return _confirm_side_channel_truth(
        truth, candidates,
        allowed_evidence={"template_marker"},
        structural_predicate=looks_like_ssti,
    )


def confirm_open_redirect_truth(truth: Any, candidates: list | None) -> Any:
    """开放重定向真值确认：证据须为 redirect_location 且载荷包含外部 URL 结构。"""
    return _confirm_side_channel_truth(
        truth, candidates,
        allowed_evidence={"redirect_location"},
        structural_predicate=looks_like_open_redirect,
    )


def confirm_csrf_truth(truth: Any, candidates: list | None) -> Any:
    """CSRF 真值确认：证据须为 state_change 且请求包含敏感状态变更字段。"""
    if candidates is None or truth is None or not getattr(truth, "success", False):
        return truth
    evidence = list(getattr(truth, "evidence", None) or [])
    if "state_change" not in evidence:
        return replace(truth, success=False, evidence=[], confidence="low")
    structural = [candidate for candidate in candidates if looks_like_csrf_candidate(candidate)]
    if not structural:
        return replace(truth, success=False, evidence=[], confidence="low")
    details = getattr(truth, "details", None) or {}
    marker = str(details.get("marker") or "") if isinstance(details, dict) else ""
    payload = str(details.get("payload") or "") if isinstance(details, dict) else ""
    if marker:
        matched = any(
            marker in raw or marker in decoded
            for candidate in structural
            for raw, decoded in (_candidate_texts(candidate),)
        )
    elif payload:
        matched = any(
            payload.strip() in raw or payload.strip() in decoded
            for candidate in structural
            for raw, decoded in (_candidate_texts(candidate),)
        )
    else:
        matched = True
    if not matched:
        return replace(truth, success=False, evidence=[], confidence="low")
    return replace(truth, success=True, evidence=["state_change"], confidence="high")


_SQLI_SUCCESS_BASIS = (
    ("query_struct_diff", "structure_change"),
    ("side_effect", "side_effect"),
    ("time_based", "time_based"),
    ("error_based", "error_based"),
    ("canary_exfil", "canary_exfil"),
)


def sql_success_basis(evidence: list[str] | None) -> str:
    """由最终保留的 SQL 证据生成 success_basis；无成功证据时为空串。

    ``query_struct_diff`` 映射为 ``structure_change``，其他 SQL 证据映射为
    对应证据名，避免成功来自 error_based/time_based 时仍声称 structure_change。
    """
    items = [item for item in (evidence or []) if isinstance(item, str) and item]
    for key, basis in _SQLI_SUCCESS_BASIS:
        if key in items:
            return basis
    return items[0] if items else ""


def _mark_sql_uncertain(truth: Any, evidence: list[str], reason: str) -> Any:
    """保留被请求级绑定拒绝的结构差异，避免静默降级为普通失败。"""
    details = dict(getattr(truth, "details", None) or {})
    if evidence:
        rejected = details.get("rejected_evidence")
        merged = list(rejected) if isinstance(rejected, list) else []
        for item in evidence:
            if item not in merged:
                merged.append(item)
        details["rejected_evidence"] = merged
    details["uncertain"] = True
    details["uncertain_reason"] = reason
    details["success_basis"] = ""
    return replace(truth, success=False, evidence=[], confidence="low", details=details)


def confirm_truth(truth: Any, candidates: list | None) -> Any:
    """按请求级口径收敛 GroundTruth 的 success/evidence。

    参数:
        truth: ``GroundTruth`` 实例。
        candidates: 本次请求的候选参数列表（为空列表时代表纯页面/空输入请求，
            不会判定成功）。为 None 时保持原有低层分析结果不变。
    返回:
        收敛后的 ``GroundTruth``（原对象不可变，返回 replace 副本）。
    """
    if truth is None:
        return truth
    from groundtruth.attack_types import normalize_attack_type

    attack_type = normalize_attack_type(getattr(truth, "attack_type", None))
    if candidates is None:
        return truth
    if not getattr(truth, "success", False):
        if attack_type == "sqli":
            details = dict(getattr(truth, "details", None) or {})
            if (
                details.get("baseline_status") == "no_baseline"
                and any(candidate_can_change_structure(candidate) for candidate in candidates)
            ):
                details["uncertain"] = True
                details["uncertain_reason"] = "no_baseline"
                details["success_basis"] = ""
                return replace(truth, details=details)
        return truth
    if attack_type == "xss":
        return confirm_xss_truth(truth, candidates)
    if attack_type == "command_injection":
        return confirm_command_injection_truth(truth, candidates)
    if attack_type == "ssrf":
        return confirm_ssrf_truth(truth, candidates)
    if attack_type == "xxe":
        return confirm_xxe_truth(truth, candidates)
    if attack_type == "path_traversal":
        return confirm_path_traversal_truth(truth, candidates)
    if attack_type == "file_upload":
        return confirm_file_upload_truth(truth, candidates)
    if attack_type == "nosql":
        return confirm_nosql_truth(truth, candidates)
    if attack_type == "ssti":
        return confirm_ssti_truth(truth, candidates)
    if attack_type == "open_redirect":
        return confirm_open_redirect_truth(truth, candidates)
    if attack_type == "csrf":
        return confirm_csrf_truth(truth, candidates)
    evidence = list(getattr(truth, "evidence", None) or [])
    details = dict(getattr(truth, "details", None) or {})
    order_by_changed = bool(details.get("order_by_changed"))
    structural = [
        candidate for candidate in candidates if candidate_can_change_structure(candidate)
    ]
    quote_probe_fallback = False
    if not structural and "error_based" in evidence:
        # 孤立引号探测本身不算结构信号；只有数据库报错证据才允许其参与判定。
        structural = [
            candidate for candidate in candidates
            if looks_like_quote_probe(_candidate_texts(candidate)[1] or _candidate_texts(candidate)[0])
        ]
        quote_probe_fallback = bool(structural)
    if not structural:
        if evidence:
            reason = "order_by_change_unconfirmed" if order_by_changed else "no_structural_candidate"
            return _mark_sql_uncertain(truth, evidence, reason)
        return replace(truth, success=False, evidence=[], confidence="low")

    sqls = list(getattr(truth, "queries", None) or [])
    if not sqls and not evidence:
        # 调用方/桩只给出 success=True 时仍要求存在结构候选；不伪造证据。
        return truth
    charset = getattr(truth, "sql_charset", "")
    correlated = bool(
        matched_sql_candidates(
            structural, sqls, sql_charset=charset,
            allow_quote_probe=quote_probe_fallback,
        )
    )
    kept: list[str] = []
    if not sqls:
        # 仅响应类提供器（或测试桩）没有 SQL 明细：只能确认 payload 具备
        # 可改变 SQL 结构的信号，不能把普通输入/普通 UA 当作成功。
        kept = evidence
    else:
        if "query_struct_diff" in evidence and correlated:
            kept.append("query_struct_diff")
        if "side_effect" in evidence:
            # 逐 SQL 归因：只有写语句本身与候选形成非字面量结构匹配（或
            # 堆叠写语句片段命中）时，才把 side_effect 作为本次请求的成功证据。
            write_sqls = [sql for sql in sqls if WRITE_RE.search(sql)]
            if write_sqls and matched_sql_candidates(
                structural, write_sqls, sql_charset=charset,
                allow_quote_probe=quote_probe_fallback,
            ):
                kept.append("side_effect")
        if "time_based" in evidence:
            active_time = any(
                TIME_SQL_RE.search(_strip_sql_literals(sql, charset=charset)) for sql in sqls
            )
            if correlated and active_time:
                kept.append("time_based")
        if "error_based" in evidence and correlated:
            kept.append("error_based")
        if "canary_exfil" in evidence and correlated:
            kept.append("canary_exfil")
    if not kept:
        if evidence:
            reason = "order_by_change_unconfirmed" if order_by_changed else "candidate_not_correlated_with_sql"
            return _mark_sql_uncertain(truth, evidence, reason)
        return replace(truth, success=False, evidence=[], confidence="low")
    details["success_basis"] = sql_success_basis(kept)
    confidence = "medium" if order_by_changed and kept == ["query_struct_diff"] else "high"
    return replace(truth, success=True, evidence=kept, confidence=confidence, details=details)


def payload_candidates_from_sample(payload: dict | None) -> list[dict]:
    """从样本 payload 字段构造最小候选结构，供回填/模拟模式复用口径。"""
    if not isinstance(payload, dict):
        return []
    raw = str(payload.get("raw") or "")
    decoded = str(payload.get("decoded") or raw)
    location = payload.get("location") or ""
    if location == "file-upload":
        parts = [
            str(payload.get("filename") or ""),
            f"content-type: {payload.get('content_type')}" if payload.get("content_type") else "",
            str(payload.get("content") or raw),
        ]
        combined = "\n".join(part for part in parts if part)
        raw = decoded = combined or raw or decoded
    if not raw and not decoded:
        return []
    return [
        {
            "location": location,
            "name": payload.get("param") or "",
            "raw": raw,
            "decoded": decoded,
        }
    ]
