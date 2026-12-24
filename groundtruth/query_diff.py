"""SQL 规范化与结构性差异比较工具。

服务端真值判定需要把一次请求实际执行的 SQL 与基线 SQL 做比较。本模块通过
把字面量（字符串/数字）统一替换为占位符、统一关键字小写并压缩空白，得到
"结构形态"，从而区分“攻击者改变了查询结构”（注入）与“仅参数值变化”
（正常业务请求）。
"""

from __future__ import annotations

import re

import sqlparse

# 连续空白（空格、换行、制表符等）压缩为单个空格。
WHITESPACE_RE = re.compile(r"\s+")
# 匹配单引号或双引号字符串字面量；同时支持 SQL 双写引号与 MySQL 反斜杠转义写法，开启 DOTALL。
# 例如 'I112n\'' 必须在反斜杠处跳过被转义的引号，不能把它误当作字符串结束。
STRING_LITERAL_RE = re.compile(r"'(?:\\.|''|[^'\\])*'|\"(?:\\.|\"\"|[^\"\\])*\"", re.S)
# 匹配独立数字字面量（可带负号、小数部分与科学计数法），前后不能紧邻单词字符或点号，
# 避免误伤标识符中的数字（如 col1）或点号分隔符。
NUMBER_LITERAL_RE = re.compile(r"(?<![\w.])-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?(?![\w.])")
# 简单单列 ORDER BY 排序键：列名/数字/科学计数法（如 id、1、1e0）分别规范化为
# ?ord_col(...)/?ord_num(...)，保留排序位置变化而不把列名与数字索引完全抹平；
# 括号表达式、函数、子查询等复杂排序键不受影响。
ORDER_BY_KEY_RE = re.compile(
    r"(?i)(\border\s+by\s+)(`?[A-Za-z_][\w.]*`?|\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)(?![(\w.])"
)
# 变量长度 IN 列表：`IN (1, 2, 3)` 与 `IN (1)` 在正常业务中可能来自动态 SQL，
# 字面量替换后应折叠为同一形状，避免列表长度变化被误报为结构注入。
IN_LIST_RE = re.compile(r"(?i)\b(in)\s*\(\s*(?:\?lit\s*,\s*)*\?lit\s*\)")
# ORDER BY 子句范围：截到 LIMIT/OFFSET/FOR UPDATE/分号/结尾（粗略但足够归类）。
ORDER_BY_CLAUSE_RE = re.compile(
    r"(?is)\border\s+by\s+(.+?)(?=\blimit\b|\boffset\b|\bfor\s+update\b|;|$)"
)
# 这些多字节字符集的尾字节范围包含 0x5C（反斜杠）；GBK 等连接下
# `丁\'` 的原始字节 `E4 B8 81 5C 27` 会被服务端解析为“涓乗'”，引号已闭合。
MULTIBYTE_ESCAPE_CHARSETS = {
    "gbk", "gb2312", "gb18030", "big5", "cp932", "shift_jis", "sjis", "euckr",
}


def decode_sql_for_charset(sql: str, charset: str = "") -> str:
    """按连接的字符集重新解释日志中的 SQL 文本，还原服务端实际解析结果。"""
    name = charset.strip().strip("'\"").lower()
    if name not in MULTIBYTE_ESCAPE_CHARSETS:
        return sql
    codec = "cp932" if name in {"sjis", "shift_jis"} else name
    raw = sql.encode("utf-8", errors="surrogateescape")
    try:
        return raw.decode(codec, errors="replace")
    except (LookupError, UnicodeError):
        return sql


def expand_executable_comments(sql: str) -> str:
    """展开 MySQL/MariaDB 可执行注释 ``/*!...*/`` 的内容。

    MySQL 会执行 ``/*!50000 OR 1=1*/`` 中版本号之后的内容；若像普通注释一样
    丢弃，归一化结构会与基线相同而漏报。这里只展开可执行注释，保留字符串、
    反引号标识符和普通注释中的文本不处理。
    """
    out: list[str] = []
    i, n = 0, len(sql)
    while i < n:
        ch = sql[i]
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
            out.append(sql[i:j])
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
            out.append(sql[i:j])
            i = j
            continue
        if sql.startswith("--", i) or ch == "#":
            j = sql.find("\n", i)
            j = n if j < 0 else j
            out.append(sql[i:j])
            i = j
            continue
        if sql.startswith("/*!", i):
            end = sql.find("*/", i + 3)
            if end < 0:
                out.append(sql[i:])
                break
            inner = sql[i + 3:end]
            # 版本号（如 50000/40101）只决定该片段是否执行，展开时去掉。
            inner = re.sub(r"^\d{5,6}", "", inner, count=1)
            out.append(" " + inner + " ")
            i = end + 2
            continue
        if sql.startswith("/*", i):
            end = sql.find("*/", i + 2)
            j = n if end < 0 else end + 2
            out.append(sql[i:j])
            i = j
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _order_by_placeholder(match: re.Match) -> str:
    """把简单 ORDER BY 键归一化为带类别和取值的占位符。"""
    prefix, key = match.group(1), match.group(2)
    raw = key.strip()
    if raw[:1].isdigit():
        try:
            value = float(raw)
        except ValueError:
            canonical = raw.lower()
        else:
            canonical = str(int(value)) if value.is_integer() else f"{value:g}"
        # 用十六进制编码避免后续 NUMBER_LITERAL_RE 把占位符内的数字再次替换。
        encoded = canonical.encode("utf-8").hex()
        return f"{prefix}?ord_num(h{encoded})"
    column = raw.strip("`").lower()
    return f"{prefix}?ord_col({column})"


def order_by_clause(sql: str) -> str:
    """提取 ORDER BY 子句文本（小写、空白压缩），用于排序变化归类。"""
    match = ORDER_BY_CLAUSE_RE.search(sql or "")
    if not match:
        return ""
    return WHITESPACE_RE.sub(" ", match.group(1)).strip().lower()


def normalize_sql(sql: str, *, charset: str = "") -> str:
    """把 SQL 归一化为用于基线对比的规范结构形式。

    处理步骤：
    1. 按连接字符集解码，并展开 MySQL 可执行注释（``/*!...*/``）；
    2. 用 ``sqlparse`` 去除普通注释并把关键字转成小写；
    3. 压缩空白并去掉首尾空白和末尾分号；
    4. 保留 ORDER BY 的简单排序列类别与取值（列名 / 数字索引分别占位）；
    5. 将字符串与数字字面量统一替换为 ``?lit`` 占位符（兼容 id='1' 与 id=1，
       并正确处理 MySQL 反斜杠转义的单/双引号字面量）；
    6. 折叠变量长度的 ``IN (?lit, ?lit, ...)`` 列表；
    7. 再次压缩替换后可能产生的多余空白。

    参数:
        sql: 原始 SQL 文本。
        charset: 数据库连接字符集；非 ASCII 多字节字符集会吞掉反斜杠时按该字符集解码。

    返回:
        规范化后的 SQL 字符串；两条仅字面量不同的等价查询会得到相同结果。
    """
    decoded = decode_sql_for_charset(sql, charset)
    formatted = sqlparse.format(
        expand_executable_comments(decoded), strip_comments=True, keyword_case="lower",
    )
    formatted = WHITESPACE_RE.sub(" ", formatted).strip().rstrip(";")
    formatted = ORDER_BY_KEY_RE.sub(_order_by_placeholder, formatted)
    # 先替换字符串再替换数字，避免字符串内部数字被单独替换。
    # 字符串与数字统一使用 ?lit：同一参数以 '1' 或 1 传入不应被视为结构注入。
    formatted = STRING_LITERAL_RE.sub(" ?lit ", formatted)
    formatted = NUMBER_LITERAL_RE.sub(" ?lit ", formatted)
    formatted = IN_LIST_RE.sub(r"\1 (?lit)", formatted)
    return WHITESPACE_RE.sub(" ", formatted).strip()


def structurally_differs(baseline_sql: str | None, observed_sql: str) -> bool:
    """判断观测 SQL 是否与基线 SQL 在结构上不同。

    参数:
        baseline_sql: 基线 SQL；为 None 表示没有基线，此时返回 False
            （无法比较，不视为差异）。
        observed_sql: 实际观测到的 SQL。

    返回:
        规范化后不相等返回 True；基线缺失或两者结构一致返回 False。
    """
    if baseline_sql is None:
        return False
    return normalize_sql(baseline_sql) != normalize_sql(observed_sql)


def first_difference(baseline_sql: str | None, observed_sql: str) -> dict:
    """生成基线/观测 SQL 的规范化对比结果，用于报告与调试。

    参数:
        baseline_sql: 基线 SQL，可为 None。
        observed_sql: 观测到的 SQL。

    返回:
        字典，包含 ``baseline_normalized``（基线缺失时为 None）、
        ``observed_normalized`` 以及布尔字段 ``changed``（是否结构不同）。
    """
    return {
        "baseline_normalized": normalize_sql(baseline_sql) if baseline_sql else None,
        "observed_normalized": normalize_sql(observed_sql),
        "changed": structurally_differs(baseline_sql, observed_sql),
    }
