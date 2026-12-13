from __future__ import annotations

from loop.automation import _plain_values, _suspicious_sql


def _record(value: str) -> dict:
    return {"query": {"id": [value]}}


def test_ordinary_values_can_seed_a_baseline():
    assert _plain_values(_record("1"))
    assert _plain_values(_record("admin"))


def test_injected_values_never_seed_a_baseline():
    for value in ("1'", "1' OR 1=1-- ", "1 union select 1,2", "1%27"):
        assert not _plain_values(_record(value)), value


def test_plain_query_is_a_valid_baseline():
    assert not _suspicious_sql("SELECT * FROM users WHERE id='1' LIMIT 0,1")


def test_injected_queries_are_rejected_as_baselines():
    for sql in (
        "SELECT * FROM users WHERE id='1' OR 1=1-- ' LIMIT 0,1",
        "SELECT * FROM users WHERE id='1' UNION SELECT 1,2,3-- ' LIMIT 0,1",
        "SELECT * FROM users WHERE id='1' AND SLEEP(5)-- '",
        "SELECT * FROM users WHERE id='1' AND extractvalue(1,concat(0x7e,database()))-- '",
    ):
        assert _suspicious_sql(sql), sql
