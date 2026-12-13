from __future__ import annotations

import re

import sqlparse

WHITESPACE_RE = re.compile(r"\s+")
STRING_LITERAL_RE = re.compile(r"'(?:[^']|'')*'|\"(?:[^\"]|\"\")*\"", re.S)
NUMBER_LITERAL_RE = re.compile(r"(?<![\w.])-?\d+(?:\.\d+)?(?![\w.])")


def normalize_sql(sql: str) -> str:
    """Canonical structural form used to compare a query against its baseline."""
    formatted = sqlparse.format(sql, strip_comments=True, keyword_case="lower")
    formatted = WHITESPACE_RE.sub(" ", formatted).strip().rstrip(";")
    formatted = STRING_LITERAL_RE.sub(" ?str ", formatted)
    formatted = NUMBER_LITERAL_RE.sub(" ?num ", formatted)
    return WHITESPACE_RE.sub(" ", formatted).strip()


def structurally_differs(baseline_sql: str | None, observed_sql: str) -> bool:
    if baseline_sql is None:
        return False
    return normalize_sql(baseline_sql) != normalize_sql(observed_sql)


def first_difference(baseline_sql: str | None, observed_sql: str) -> dict:
    return {
        "baseline_normalized": normalize_sql(baseline_sql) if baseline_sql else None,
        "observed_normalized": normalize_sql(observed_sql),
        "changed": structurally_differs(baseline_sql, observed_sql),
    }
