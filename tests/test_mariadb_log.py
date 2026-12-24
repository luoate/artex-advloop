from __future__ import annotations

# 测试目标：验证 MariaDB general log 解析器（groundtruth.mysql_log_parser）对真实日志格式的处理。
# 覆盖：
#   - MariaDB 仅在每秒第一行输出时间戳，后续续行需继承该时间戳；
#   - 依据日志中 SET @gt_req='...' 标记把语句归组到对应请求；
#   - data_statements 需过滤掉连接/设置/选库/退出等“管道类”语句，仅保留真正的数据查询。

from groundtruth.mysql_log_parser import (
    data_statements,
    group_by_request,
    parse_general_log,
)

# 真实的 MariaDB 输出：时间戳只出现在每一秒的第一行（续行以制表符缩进）。
# 日志包含两段会话（线程 43 与 44），各自带 gt_req 请求标记与一条查询。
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
    """测试续行时间戳继承与解析条数。

    输入：上方的 MARIADB_LOG 文本按行切分。
    预期：
      - 两个会话各 5 条（Connect/Query/Init DB/Query/Quit），共解析出 10 条语句；
      - 第 2 条语句（线程 43 的 SET @gt_req）没有自己的时间戳行，应继承首行的 "261211 22:06:09"；
      - 其命令类型应正确解析为 "Query"。
    """
    statements = parse_general_log(MARIADB_LOG.splitlines())
    # 两条会话各 5 条语句，共 10 条
    assert len(statements) == 10
    # 续行（非首行）继承所在秒的时间戳
    assert statements[1].timestamp == "261211 22:06:09"
    # 命令列被正确解析为 Query
    assert statements[1].command == "Query"


def test_mariadb_markers_group_per_request():
    """测试按 @gt_req 标记归组请求。

    输入：解析后的 MARIADB_LOG 语句列表。
    预期：分组键恰为 {"r-b086", "r-f19f"} 两个请求；
          其中 r-f19f 组内应包含注入语句 "OR 1=1"。
    """
    grouped = group_by_request(parse_general_log(MARIADB_LOG.splitlines()))
    # 日志中出现过的两个请求标记
    assert set(grouped) == {"r-b086", "r-f19f"}
    # 注入载荷应被归属到 r-f19f 请求组
    assert any("OR 1=1" in s.sql for s in grouped["r-f19f"])


def test_data_statements_filters_plumbing():
    """测试数据语句过滤：剔除连接设置类管道语句，仅保留数据查询。

    输入：r-f19f 分组下的全部语句（Connect、SET @gt_req、Init DB、Query、Quit 等）。
    预期：过滤后仅剩 1 条，且是以 "SELECT * FROM users" 开头的注入查询。
    """
    grouped = group_by_request(parse_general_log(MARIADB_LOG.splitlines()))
    kept = data_statements(grouped["r-f19f"])
    # Connect / SET / Init DB / Quit 等管道语句都被过滤
    assert len(kept) == 1
    # 唯一保留的是真正的业务查询语句
    assert kept[0].sql.startswith("SELECT * FROM users")


def test_single_digit_hour_lines_are_parsed():
    """MariaDB 在凌晨会把小时输出为一位数字（如 ``261222  2:32:55``）。

    预期：带单数字小时的完整日志行能正确解析，而不是被当作噪声丢弃。
    """
    log = (
        "261222  2:32:55\t    48 Connect\tsqli@host on security using TCP/IP\n"
        "\t    48 Query\tSET @gt_req='r-94ed'\n"
        "\t    48 Init DB\tsecurity\n"
        "261222  2:32:55\t    48 Query\tSELECT * FROM users WHERE id=('1') LIMIT 0,1\n"
        "\t    48 Quit\t\n"
    )
    grouped = group_by_request(parse_general_log(log.splitlines()))
    kept = data_statements(grouped["r-94ed"])
    assert [stmt.sql for stmt in kept] == ["SELECT * FROM users WHERE id=('1') LIMIT 0,1"]


# 真实 bWAPP MariaDB general log 中的 Prepared Statement 片段（261218 12:56:02）：
# Prepare 记录带 ? 占位符的模板，Execute 记录服务端代入实际参数后的语句。
PREPARED_LOG = """\
261218 12:56:02\t  1917 Connect\tbwapp@172.27.0.3 on bWAPP using TCP/IP
\t  1917 Query\tSET @gt_req='r-prep'
\t  1917 Query\tselect * from movies
\t  1917 Prepare\tSELECT title, release_year, genre, main_character, imdb FROM movies WHERE id =?
\t  1917 Execute\tSELECT title, release_year, genre, main_character, imdb FROM movies WHERE id ='2-1'
\t  1917 Close stmt\t
\t  1917 Quit\t
"""


def test_prepared_statement_prepare_and_close_are_filtered():
    """Prepare/Close stmt 是协议准备命令，data_statements 只应保留 Query 与 Execute。"""
    grouped = group_by_request(parse_general_log(PREPARED_LOG.splitlines()))
    kept = data_statements(grouped["r-prep"])
    assert [stmt.command for stmt in kept] == ["Query", "Execute"]
    assert kept[1].sql.endswith("WHERE id ='2-1'")
    assert all(stmt.command != "Prepare" for stmt in kept)


def test_prepared_statement_execute_shape_does_not_false_positive():
    """真实 Execute 行代入的字面量归一化后与正常基线一致，不能误报为注入。"""
    from groundtruth.collector import analyze
    from groundtruth.query_diff import normalize_sql

    grouped = group_by_request(parse_general_log(PREPARED_LOG.splitlines()))
    statements = data_statements(grouped["r-prep"])
    normal_sql = "SELECT title, release_year, genre, main_character, imdb FROM movies WHERE id ='1'"
    attack_sql = statements[1].sql
    assert normalize_sql(normal_sql) == normalize_sql(attack_sql)

    baseline = ["select * from movies", normal_sql]
    truth = analyze(
        request_id="r-prep",
        statements=statements,
        baseline_sql=baseline,
    )
    assert truth.success is False
    assert truth.evidence == []
    assert truth.status == "fail"
