from __future__ import annotations

from groundtruth.collector import analyze
from groundtruth.mysql_log_parser import Statement


def _stmts(*sqls: str) -> list[Statement]:
    return [
        Statement(timestamp="261211 23:00:00", thread_id="1", command="Query", sql=sql)
        for sql in sqls
    ]


BASE = [
    "SELECT first_name, last_name FROM users WHERE user_id = '1'",
    "SELECT COUNT(*) FROM users",
]


def test_baseline_set_covers_every_page_query():
    # The page runs a normal lookup plus a COUNT; neither is an injection.
    truth = analyze(
        request_id="r-1",
        statements=_stmts(
            "SELECT first_name, last_name FROM users WHERE user_id = '1'",
            "SELECT COUNT(*) FROM users",
        ),
        baseline_sql=BASE,
    )
    assert not truth.success


def test_extra_query_beyond_baseline_is_an_injection():
    truth = analyze(
        request_id="r-2",
        statements=_stmts(
            "SELECT first_name, last_name FROM users WHERE user_id = '0' UNION SELECT user, password FROM users",
            "SELECT COUNT(*) FROM users",
        ),
        baseline_sql=BASE,
    )
    assert truth.success
    assert "query_struct_diff" in truth.evidence


def test_single_string_baseline_still_works():
    truth = analyze(
        request_id="r-3",
        statements=_stmts("SELECT * FROM users WHERE id = '1' OR 1=1-- '"),
        baseline_sql="SELECT * FROM users WHERE id = '1'",
    )
    assert truth.success
