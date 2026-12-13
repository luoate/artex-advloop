from __future__ import annotations

from groundtruth.collector import analyze
from groundtruth.mysql_log_parser import Statement


def _stmts(*sqls: str) -> list[Statement]:
    return [
        Statement(timestamp="261211 23:00:00", thread_id="1", command="Query", sql=sql)
        for sql in sqls
    ]


def test_column_named_created_at_is_not_a_write():
    truth = analyze(
        request_id="r-1",
        statements=_stmts(
            "SELECT `id`, `name`, `createdAt`, `updatedAt` FROM `Users` WHERE `id` = 1"
        ),
        baseline_sql=None,
    )
    assert "side_effect" not in truth.evidence


def test_real_update_statement_is_a_write():
    truth = analyze(
        request_id="r-2",
        statements=_stmts("UPDATE `Users` SET `role` = 'admin' WHERE `id` = 1"),
        baseline_sql=None,
    )
    assert "side_effect" in truth.evidence


def test_stacked_drop_after_semicolon_is_a_write():
    truth = analyze(
        request_id="r-3",
        statements=_stmts("SELECT 1; DROP TABLE users"),
        baseline_sql=None,
    )
    assert "side_effect" in truth.evidence


def test_injected_where_clause_is_structurally_different():
    truth = analyze(
        request_id="r-4",
        statements=_stmts("SELECT name,id FROM Users WHERE login='admin' OR '1'='1'"),
        baseline_sql="SELECT name,id FROM Users WHERE login='admin@example.com'",
    )
    assert truth.success
    assert "query_struct_diff" in truth.evidence
    assert "side_effect" not in truth.evidence
