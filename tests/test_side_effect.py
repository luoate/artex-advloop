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


def test_expected_insert_is_not_a_side_effect():
    # Registration writes by design; only the literal changes.
    baseline = ["SELECT `id` FROM `Users` WHERE `email` = 'a@example.com'",
                "INSERT INTO `Users` (`name`,`login`) VALUES ('A','a')"]
    truth = analyze(
        request_id="r-5",
        statements=_stmts(
            "SELECT `id` FROM `Users` WHERE `email` = 'b@example.com'",
            "INSERT INTO `Users` (`name`,`login`) VALUES ('B','b')",
        ),
        baseline_sql=baseline,
    )
    assert "side_effect" not in truth.evidence
    assert "query_struct_diff" not in truth.evidence
    assert truth.success is False


def test_unexpected_write_is_still_a_side_effect():
    truth = analyze(
        request_id="r-6",
        statements=_stmts("SELECT 1", "INSERT INTO `Audit` (`note`) VALUES ('x')"),
        baseline_sql="SELECT 1",
    )
    assert "side_effect" in truth.evidence
    assert truth.success
