from __future__ import annotations

from groundtruth.collector import analyze
from groundtruth.mysql_log_parser import group_by_request, parse_general_log
from groundtruth.query_diff import normalize_sql, structurally_differs

LOG = """\
2026-12-11T12:00:00.000001Z	   12 Query	SET @gt_req='r-1'
2026-12-11T12:00:00.010000Z	   12 Query	SELECT * FROM users WHERE id = '1' LIMIT 0,1
2026-12-11T12:00:01.000001Z	   13 Query	SET @gt_req='r-2'
2026-12-11T12:00:01.020000Z	   13 Query	SELECT * FROM users WHERE id = '1' OR 1=1-- ' LIMIT 0,1
2026-12-11T12:00:02.000001Z	   14 Query	SET @gt_req='r-3'
2026-12-11T12:00:02.010000Z	   14 Query	SELECT * FROM users WHERE id = '1' LIMIT 0,1
"""


def test_group_by_request_uses_markers():
    grouped = group_by_request(parse_general_log(LOG.splitlines()))
    assert set(grouped) == {"r-1", "r-2", "r-3"}
    assert len(grouped["r-2"]) == 1


def test_normalize_sql_removes_literal_differences():
    assert normalize_sql("SELECT * FROM users WHERE id = '1'") == normalize_sql(
        "select * from users where id = '2'"
    )


def test_structural_difference_is_detected():
    assert structurally_differs(
        "SELECT * FROM users WHERE id = '1'",
        "SELECT * FROM users WHERE id = '1' OR 1=1-- '",
    )


def test_analyze_flags_injected_query():
    grouped = group_by_request(parse_general_log(LOG.splitlines()))
    truth = analyze(
        request_id="r-2",
        statements=grouped["r-2"],
        baseline_sql="SELECT * FROM users WHERE id = '1' LIMIT 0,1",
    )
    assert truth.success
    assert "query_struct_diff" in truth.evidence


def test_analyze_marks_clean_baseline_as_failure():
    grouped = group_by_request(parse_general_log(LOG.splitlines()))
    truth = analyze(
        request_id="r-3",
        statements=grouped["r-3"],
        baseline_sql="SELECT * FROM users WHERE id = '1' LIMIT 0,1",
    )
    assert not truth.success


def test_canary_hit_is_detected():
    grouped = group_by_request(parse_general_log(LOG.splitlines()))
    truth = analyze(
        request_id="r-2",
        statements=grouped["r-2"],
        baseline_sql=None,
        canary_secret="CANARY-123",
        response_text="CANARY-123",
    )
    assert "canary_exfil" in truth.evidence


def test_missing_marker_yields_low_confidence():
    truth = analyze(request_id="r-x", statements=[], baseline_sql=None)
    assert not truth.success
    assert truth.confidence == "low"
