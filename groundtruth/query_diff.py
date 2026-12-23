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
# 简单单列 ORDER BY 排序键：列名/数字/科学计数法（如 id、1、1e0）在语义上都只是
# 指定排序列，归一化到同一个占位符，避免把 sort=1 或 sort=1e0 误判为结构注入；
# 括号表达式、函数、子查询等复杂排序键不受影响。
ORDER_BY_KEY_RE = re.compile(
    r"(?i)(\border\s+by\s+)([A-Za-z_][\w.]*|\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)(?![(\w.])"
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


def normalize_sql(sql: str, *, charset: str = "") -> str:
    """把 SQL 归一化为用于基线对比的规范结构形式。

    处理步骤：
    1. 用 ``sqlparse`` 去除注释并把关键字转成小写；
    2. 压缩空白并去掉首尾空白和末尾分号；
    3. 简化 ORDER BY 的单列排序列（id/1/1e0 视为同一结构）；
    4. 将字符串与数字字面量统一替换为 ``?lit`` 占位符（兼容 id='1' 与 id=1，
       并正确处理 MySQL 反斜杠转义的单/双引号字面量）；
    5. 再次压缩替换后可能产生的多余空白。

    参数:
        sql: 原始 SQL 文本。
        charset: 数据库连接字符集；非 ASCII 多字节字符集会吞掉反斜杠时按该字符集解码。

    返回:
        规范化后的 SQL 字符串；两条仅字面量不同的等价查询会得到相同结果。
    """
    formatted = sqlparse.format(
        decode_sql_for_charset(sql, charset), strip_comments=True, keyword_case="lower",
    )
    formatted = WHITESPACE_RE.sub(" ", formatted).strip().rstrip(";")
    formatted = ORDER_BY_KEY_RE.sub(r"\1?ord", formatted)
    # 先替换字符串再替换数字，避免字符串内部数字被单独替换。
    # 字符串与数字统一使用 ?lit：同一参数以 '1' 或 1 传入不应被视为结构注入。
    formatted = STRING_LITERAL_RE.sub(" ?lit ", formatted)
    formatted = NUMBER_LITERAL_RE.sub(" ?lit ", formatted)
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
