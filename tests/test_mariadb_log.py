from __future__ import annotations

from groundtruth.mysql_log_parser import (
    data_statements,
    group_by_request,
    parse_general_log,
)

# Real MariaDB output: timestamp only on the first line of each second.
MARIADB_LOG = """\
261211 22:06:09	    43 Connect	root@localhost on  using Socket
		    43 Query	SET @gt_req='r-b086'
		    43 Init DB	security
		    43 Query	SELECT * FROM users WHERE id='1' LIMIT 0,1
		    43 Quit
261211 22:06:14	    44 Connect	root@localhost on  using Socket
		    44 Query	SET @gt_req='r-f19f'
		    44 Init DB	security
		    44 Query	SELECT * FROM users WHERE id='1' OR 1=1-- ' LIMIT 0,1
		    44 Quit
"""


def test_continuation_lines_inherit_timestamp():
    statements = parse_general_log(MARIADB_LOG.splitlines())
    assert len(statements) == 10
    assert statements[1].timestamp == "261211 22:06:09"
    assert statements[1].command == "Query"


def test_mariadb_markers_group_per_request():
    grouped = group_by_request(parse_general_log(MARIADB_LOG.splitlines()))
    assert set(grouped) == {"r-b086", "r-f19f"}
    assert any("OR 1=1" in s.sql for s in grouped["r-f19f"])


def test_data_statements_filters_plumbing():
    grouped = group_by_request(parse_general_log(MARIADB_LOG.splitlines()))
    kept = data_statements(grouped["r-f19f"])
    assert len(kept) == 1
    assert kept[0].sql.startswith("SELECT * FROM users")
