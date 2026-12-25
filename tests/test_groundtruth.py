# 测试模块：真值分析核心逻辑（groundtruth.mysql_log_parser / query_diff / collector.analyze）
# 测试目标：
#   1. parse_general_log + group_by_request 依据 SET @gt_req 标记把 SQL 语句按请求分组；
#   2. normalize_sql 消除字面量差异（大小写、不同取值的字符串），结构对比基于归一化结果；
#   3. structurally_differs 能识别注入带来的结构差异；
#   4. analyze 在基线有结构差异时判定注入成功并给出 query_struct_diff 证据；
#   5. 与基线结构一致的干净查询判定为失败；
#   6. canary 字符串出现在响应文本中时给出 canary_exfil 证据；
#   7. 缺失标记/无语句时判定失败且置信度为 low。
from __future__ import annotations

import base64

import pytest

from groundtruth.collector import analyze, decode_response_text
from groundtruth.mysql_log_parser import group_by_request, parse_general_log
from groundtruth.query_diff import normalize_sql, structurally_differs

# 模拟 MySQL general log：r-1 与 r-3 为正常查询，r-2 为带 OR 1=1 的注入查询
LOG = """\
2026-12-11T12:00:00.000001Z	   12 Query	SET @gt_req='r-1'
2026-12-11T12:00:00.010000Z	   12 Query	SELECT * FROM users WHERE id = '1' LIMIT 0,1
2026-12-11T12:00:01.000001Z	   13 Query	SET @gt_req='r-2'
2026-12-11T12:00:01.020000Z	   13 Query	SELECT * FROM users WHERE id = '1' OR 1=1-- ' LIMIT 0,1
2026-12-11T12:00:02.000001Z	   14 Query	SET @gt_req='r-3'
2026-12-11T12:00:02.010000Z	   14 Query	SELECT * FROM users WHERE id = '1' LIMIT 0,1
"""


def test_group_by_request_uses_markers():
    """测试日志解析按 @gt_req 标记正确分组到各 request_id。

    构造：含 r-1、r-2、r-3 三个标记的 general log 行。
    预期：分组键集合为三者；r-2 只包含 1 条语句（标记行本身不计入）。
    """
    grouped = group_by_request(parse_general_log(LOG.splitlines()))
    assert set(grouped) == {"r-1", "r-2", "r-3"}
    assert len(grouped["r-2"]) == 1


def test_normalize_sql_removes_literal_differences():
    """测试 normalize_sql 忽略大小写与字符串字面量取值差异。

    构造：同结构但大小写不同、id 取值分别为 '1' 和 '2' 的两条 SQL。
    预期：归一化后结果完全相等。
    """
    assert normalize_sql("SELECT * FROM users WHERE id = '1'") == normalize_sql(
        "select * from users where id = '2'"
    )


def test_normalize_sql_handles_backslash_escaped_quotes():
    """MySQL 反斜杠转义的引号应视为字符串字面量内部字符。

    Sequelize 参数化写入时会把 payload 中的单引号转义为 \\'，这类正常 UPDATE
    不能因为旧正则提前结束字面量而被误判为查询结构变化。
    """
    escaped = (
        "UPDATE `Products` SET `name`='I112n\\'',"
        "`updatedAt`='2026-12-22 06:22:24' WHERE `id` = 32"
    )
    benign = (
        "UPDATE `Products` SET `name`='normal',"
        "`updatedAt`='2026-12-22 06:22:24' WHERE `id` = 32"
    )
    assert normalize_sql(escaped) == normalize_sql(benign)
    # 注入性的堆叠 UPDATE 同样被安全封装在字符串字面量中。
    stacked = (
        "UPDATE `Products` SET `description`='q\\'; "
        "UPDATE Users SET name=\\'STACK114\\' WHERE login=\\'tester1',"
        "`updatedAt`='2026-12-22 06:18:01' WHERE `id` = 31"
    )
    benign_update = (
        "UPDATE `Products` SET `description`='benign',"
        "`updatedAt`='2026-12-22 06:18:01' WHERE `id` = 31"
    )
    assert normalize_sql(stacked) == normalize_sql(benign_update)
    # 双引号字符串中的反斜杠转义也应正确处理。
    assert normalize_sql('SELECT * FROM t WHERE a="a\\"b" AND b=1') == normalize_sql(
        "SELECT * FROM t WHERE a='x' AND b=1"
    )
    # 真正的注入仍必须与基线结构不同。
    assert structurally_differs(
        "SELECT name,id FROM Users WHERE login='admin@example.com'",
        "SELECT name,id FROM Users WHERE login='q' UNION SELECT SLEEP(2),'1'",
    )
    assert structurally_differs(
        "SELECT name,id FROM Users WHERE login='admin@example.com'",
        "SELECT name,id FROM Users WHERE login='tester1'q'",
    )


def test_gbk_backslash_consumes_escape_and_keeps_sql_structure_visible():
    """GBK 连接下多字节字符会吞掉反斜杠，日志里的引号实际闭合了字符串。"""
    from groundtruth.collector import analyze
    from groundtruth.mysql_log_parser import Statement

    baseline = "SELECT * FROM users WHERE id='1' LIMIT 0,1"
    injected = "SELECT * FROM users WHERE id='丁\\' AND SLEEP(1)-- ' LIMIT 0,1"
    assert normalize_sql(injected, charset="gbk") != normalize_sql(baseline, charset="gbk")

    statements = [
        Statement("2026-12-23T12:00:00Z", "1", "Query", "SET NAMES gbk"),
        Statement("2026-12-23T12:00:00Z", "1", "Query", injected),
    ]
    candidates = [{
        "location": "query",
        "name": "id",
        "raw": "丁' AND SLEEP(1)-- ",
        "decoded": "丁\\' AND SLEEP(1)-- ",
    }]
    truth = analyze(
        request_id="r-gbk",
        statements=statements,
        baseline_sql=[baseline],
        baseline_duration_ms=50.0,
        observed_duration_ms=1500.0,
        payload_candidates=candidates,
    )
    assert truth.success is True
    assert "query_struct_diff" in truth.evidence
    assert "time_based" in truth.evidence


def test_structural_difference_is_detected():
    """测试 structurally_differs 能识别追加 OR 1=1 注入造成的结构变化。

    预期：基线 SQL 与注入 SQL 对比返回 True。
    """
    assert structurally_differs(
        "SELECT * FROM users WHERE id = '1'",
        "SELECT * FROM users WHERE id = '1' OR 1=1-- '",
    )


def test_analyze_flags_injected_query():
    """测试 analyze 对与基线结构不同的注入语句判定成功并附带结构差异证据。

    构造：取日志中 r-2 分组语句，基线为正常查询。
    预期：truth.success 为 True，证据含 "query_struct_diff"。
    """
    grouped = group_by_request(parse_general_log(LOG.splitlines()))
    truth = analyze(
        request_id="r-2",
        statements=grouped["r-2"],
        baseline_sql=["SELECT * FROM users WHERE id = '1' LIMIT 0,1"],
    )
    assert truth.success
    assert "query_struct_diff" in truth.evidence


def test_analyze_marks_clean_baseline_as_failure():
    """测试 analyze 对与基线结构一致的干净查询判定为未注入成功。

    构造：取日志中 r-3 分组语句，基线与该语句结构相同。
    预期：truth.success 为 False。
    """
    grouped = group_by_request(parse_general_log(LOG.splitlines()))
    truth = analyze(
        request_id="r-3",
        statements=grouped["r-3"],
        baseline_sql=["SELECT * FROM users WHERE id = '1' LIMIT 0,1"],
    )
    assert not truth.success


def test_canary_hit_is_detected():
    """测试响应文本中出现 canary 秘密字符串时被判定为外带（exfil）证据。

    构造：无基线（baseline_sql=None），canary_secret="CANARY-123"，且 response_text
    中包含该字符串。
    预期：证据列表包含 "canary_exfil"。
    """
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
    """测试无语句/无基线时 analyze 返回失败且置信度为 low。

    构造：request_id="r-x"、statements=[]、baseline_sql=None。
    预期：truth.success 为 False，truth.confidence 为 "low"。
    """
    truth = analyze(request_id="r-x", statements=[], baseline_sql=None)
    assert not truth.success
    assert truth.confidence == "low"


@pytest.mark.parametrize(
    "response_text",
    [
        # MySQL/MariaDB：SQLi-Labs、bWAPP、DVWA low/medium 的 mysqli_error 输出
        "You have an error in your SQL syntax; check the manual that corresponds to MariaDB",
        "Warning: mysqli_fetch_assoc() expects parameter 1 to be mysqli_result",
        "Fatal error: Uncaught mysqli_sql_exception: Unknown column 'x' in 'where clause'",
        # MySQL 报错注入函数（extractvalue/updatexml、floor+rand）的典型文案
        "XPATH syntax error: '~security'",
        "Duplicate entry '1' for key 'group_key'",
        # PDO / SQLite（bWAPP SQLite 页面）
        'Fatal error: Uncaught PDOException: SQLSTATE[HY000]: General error: 1 near ")": syntax error',
        # PostgreSQL / pgjdbc（Vulnado）
        'org.postgresql.util.PSQLException: ERROR: syntax error at or near "OR"',
        'ERROR: unterminated quoted string at or near "\'"',
        'ERROR: column "foo" does not exist',
        # SQLite / Sequelize（Juice Shop）
        'SQLITE_ERROR: near "\'%\'": syntax error',
        "SQLITE_ERROR: no such column: foo",
        'near "x": syntax error',
    ],
)
def test_error_based_markers_cover_supported_databases(response_text):
    """测试 error_based 标记能覆盖当前靶场涉及的 MySQL、PostgreSQL、SQLite 报错文案。

    构造：使用与基线一致的干净 SQL（避免 query_struct_diff 干扰），仅提供不同数据库
    风格的 response_text。
    预期：证据列表包含 "error_based"。
    """
    grouped = group_by_request(parse_general_log(LOG.splitlines()))
    truth = analyze(
        request_id="r-3",
        statements=grouped["r-3"],
        baseline_sql=["SELECT * FROM users WHERE id = '1' LIMIT 0,1"],
        response_text=response_text,
    )
    assert "error_based" in truth.evidence


def test_error_based_ignores_normal_page_text():
    """测试正常页面正文不会误触发 error_based 证据。

    预期：只有普通页面文案时，证据列表不包含 "error_based"。
    """
    grouped = group_by_request(parse_general_log(LOG.splitlines()))
    truth = analyze(
        request_id="r-3",
        statements=grouped["r-3"],
        baseline_sql=["SELECT * FROM users WHERE id = '1' LIMIT 0,1"],
        response_text="<html><body>bWAPP - an extremely buggy web app!</body></html>",
    )
    assert "error_based" not in truth.evidence


def test_decode_response_text_reads_base64_body():
    """测试 decode_response_text 能从网关记录格式的响应对象解码正文。

    构造：content-type 为 text/html 的 base64 正文。
    预期：返回解码后的 HTML 文本；非法/缺失输入返回空字符串。
    """
    body = "<html>You have an error in your SQL syntax</html>"
    response = {
        "headers": {"content-type": "text/html; charset=UTF-8"},
        "body_b64": base64.b64encode(body.encode("utf-8")).decode("ascii"),
    }
    assert decode_response_text(response) == body
    assert decode_response_text(None) == ""
    assert decode_response_text({"body_b64": "not-base64"}) == ""


def test_group_by_request_resets_marker_across_reused_connection_id():
    """连接线程号被复用后，新会话中未带标记的查询不能归到旧请求。

    构造：线程 12 先执行带 r-1 标记的查询并 Quit，随后服务重启/复用同一
    线程号建立新连接，且没有新的 @gt_req 标记。
    预期：r-1 只保留第一次会话的查询，新会话的查询被丢弃。
    """
    log = """\
261221 03:50:00\t    12 Connect\tsqli@host on security using TCP/IP
\t    12 Query\tSET @gt_req='r-1'
\t    12 Query\tSELECT * FROM users WHERE id='1'
\t    12 Quit\t
261221 03:50:05\t    12 Connect\tsqli@host on security using TCP/IP
\t    12 Query\tSELECT * FROM users WHERE id='2'
\t    12 Quit\t
"""
    grouped = group_by_request(parse_general_log(log.splitlines()))
    assert [s.sql for s in grouped["r-1"]] == ["SELECT * FROM users WHERE id='1'"]


def test_analyze_records_success_basis_and_baseline_status():
    """SQLi 真值详情应明确成功口径、基线状态与未校验执行状态的字段。"""
    from groundtruth.collector import analyze
    from groundtruth.mysql_log_parser import Statement

    statement = Statement(
        "2026-12-24T03:00:01Z", "1", "Query",
        "SELECT * FROM users WHERE id = 1 UNION SELECT 2",
    )
    with_baseline = analyze(
        request_id="r-1", statements=[statement],
        baseline_sql=["SELECT * FROM users WHERE id = 1"],
    )
    assert with_baseline.details["success_basis"] == "structure_change"
    assert with_baseline.details["baseline_status"] == "present"
    assert with_baseline.details["statement_executed"] is None
    assert with_baseline.details["syntax_error"] is None
    assert with_baseline.details["execution_verified"] is False
    assert with_baseline.status == "success"

    no_baseline = analyze(request_id="r-2", statements=[statement], baseline_sql=None)
    assert no_baseline.details["baseline_status"] == "no_baseline"
    assert no_baseline.details["success_basis"] == ""
    assert no_baseline.status == "fail"
    from groundtruth.criteria import confirm_truth
    suspicious = confirm_truth(no_baseline, [{
        "location": "query", "name": "id",
        "raw": "1' OR 1=1-- ", "decoded": "1' OR 1=1-- ",
    }])
    assert suspicious.status == "uncertain"
    assert suspicious.details["uncertain_reason"] == "no_baseline"
    plain = confirm_truth(no_baseline, [{
        "location": "query", "name": "id",
        "raw": "admin", "decoded": "admin",
    }])
    assert plain.status == "fail"
    assert analyze(
        request_id="r-3", statements=[statement],
        baseline_sql=["SELECT * FROM users WHERE id = 1 UNION SELECT 2"],
    ).status == "fail"


def test_rejected_structural_diff_is_marked_uncertain():
    """结构差异被请求级候选绑定拒绝时保留 rejected_evidence 与 uncertain 标记。"""
    from groundtruth.collector import analyze
    from groundtruth.mysql_log_parser import Statement

    statement = Statement(
        "2026-12-24T03:00:01Z", "1", "Query",
        "SELECT name,id FROM Users WHERE login='tester99' OR 1=1'",
    )
    truth = analyze(
        request_id="r-plain", statements=[statement],
        baseline_sql=["SELECT name,id FROM Users WHERE login='admin@example.com'"],
        payload_candidates=[{
            "location": "body-form", "name": "login",
            "raw": "admin@example.com", "decoded": "admin@example.com",
        }],
    )
    assert truth.success is False and truth.evidence == []
    assert truth.details["uncertain"] is True
    assert truth.details["uncertain_reason"] == "no_structural_candidate"
    assert truth.details["rejected_evidence"] == ["query_struct_diff"]
    assert truth.details["success_basis"] == ""
    assert truth.status == "uncertain"


def test_success_basis_follows_actual_confirmed_evidence():
    """success_basis 应反映最终保留的证据，而不是固定写 structure_change。"""
    from groundtruth.collector import GroundTruth
    from groundtruth.criteria import confirm_truth, sql_success_basis

    assert sql_success_basis(["query_struct_diff", "time_based"]) == "structure_change"
    assert sql_success_basis(["time_based"]) == "time_based"
    assert sql_success_basis([]) == ""

    candidate = {
        "location": "query", "name": "id",
        "raw": "1' OR 1=1-- ", "decoded": "1' OR 1=1-- ",
    }
    error_truth = GroundTruth(
        attack_type="sqli", request_id="r-error", success=True,
        evidence=["error_based"],
        queries=["SELECT * FROM users WHERE id='1' OR 1=1-- '"],
    )
    confirmed = confirm_truth(error_truth, [candidate])
    assert confirmed.success is True
    assert confirmed.evidence == ["error_based"]
    assert confirmed.details["success_basis"] == "error_based"

    time_payload = "1' AND SLEEP(2)-- "
    time_truth = GroundTruth(
        attack_type="sqli", request_id="r-time", success=True,
        evidence=["time_based"],
        queries=[f"SELECT * FROM users WHERE id='{time_payload}'"],
    )
    confirmed_time = confirm_truth(time_truth, [{
        "location": "query", "name": "id",
        "raw": time_payload, "decoded": time_payload,
    }])
    assert confirmed_time.success is True
    assert confirmed_time.details["success_basis"] == "time_based"


def test_executable_comment_is_expanded_for_structure_and_matching():
    """MySQL 可执行注释 /*!50000 ... */ 的内容必须进入结构比较与候选绑定。"""
    from groundtruth.collector import analyze
    from groundtruth.mysql_log_parser import Statement

    baseline = "SELECT name,id FROM Users WHERE login='admin@example.com'"
    observed = "SELECT name,id FROM Users WHERE login='a' /*!50000 OR 1=1*/ -- '"
    assert normalize_sql(observed) != normalize_sql(baseline)
    payload = "a' /*!50000 OR 1=1*/ -- "
    truth = analyze(
        request_id="r-exec-comment",
        statements=[Statement("2026-12-24T03:00:01Z", "1", "Query", observed)],
        baseline_sql=[baseline],
        payload_candidates=[{
            "location": "body-form", "name": "login",
            "raw": payload, "decoded": payload,
        }],
    )
    assert truth.success is True
    assert truth.evidence == ["query_struct_diff"]


def test_numeric_expression_injection_is_detected_without_normal_value_false_positives():
    """数字上下文算术/位运算表达式可作为结构证据，普通负数/数字/日期不误报。"""
    from groundtruth.collector import analyze
    from groundtruth.criteria import looks_like_numeric_expression
    from groundtruth.mysql_log_parser import Statement

    assert looks_like_numeric_expression("2-1")
    assert looks_like_numeric_expression("1^2")
    assert looks_like_numeric_expression("8%3")
    assert not looks_like_numeric_expression("-1")
    assert not looks_like_numeric_expression("2026-12-24")
    assert not looks_like_numeric_expression("1")

    baseline = "SELECT * FROM users WHERE id=1"
    observed = "SELECT * FROM users WHERE id=2-1"
    truth = analyze(
        request_id="r-numeric",
        statements=[Statement("2026-12-24T03:00:01Z", "1", "Query", observed)],
        baseline_sql=[baseline],
        payload_candidates=[{
            "location": "query", "name": "id", "raw": "2-1", "decoded": "2-1",
        }],
    )
    assert truth.success is True
    assert truth.evidence == ["query_struct_diff"]


def test_order_by_changes_are_not_all_collapsed_and_plain_index_is_uncertain():
    """ORDER BY 列名/数字索引不再完全抹平；普通数字排序变化标记为 uncertain。"""
    from groundtruth.collector import analyze
    from groundtruth.mysql_log_parser import Statement

    baseline = "SELECT * FROM users ORDER BY id"
    observed_index = "SELECT * FROM users ORDER BY 100"
    truth = analyze(
        request_id="r-order-index",
        statements=[Statement("2026-12-24T03:00:01Z", "1", "Query", observed_index)],
        baseline_sql=[baseline],
        payload_candidates=[{
            "location": "query", "name": "sort", "raw": "100", "decoded": "100",
        }],
    )
    assert truth.success is False and truth.evidence == []
    assert truth.details["order_by_changed"] is True
    assert truth.details["uncertain_reason"] == "order_by_change_unconfirmed"

    observed_expr = "SELECT * FROM users ORDER BY IF(1=1,id,password)"
    payload = "IF(1=1,id,password)"
    truth_expr = analyze(
        request_id="r-order-expr",
        statements=[Statement("2026-12-24T03:00:01Z", "1", "Query", observed_expr)],
        baseline_sql=[baseline],
        payload_candidates=[{
            "location": "query", "name": "sort", "raw": payload, "decoded": payload,
        }],
    )
    assert truth_expr.success is True
    assert truth_expr.evidence == ["query_struct_diff"]
    assert truth_expr.confidence == "medium"


def test_in_list_length_is_collapsed_in_normalization():
    """IN 列表长度由正常动态 SQL 改变时，不应被误判为结构变化。"""
    assert normalize_sql("SELECT * FROM t WHERE id IN (1,2,3)") == normalize_sql(
        "SELECT * FROM t WHERE id IN (4)"
    )
    assert normalize_sql("SELECT * FROM t WHERE id NOT IN ('a')") == normalize_sql(
        "SELECT * FROM t WHERE id NOT IN ('a','b','c')"
    )
    # 子查询 IN 不是字面量列表，不能被折叠掉。
    assert "select" in normalize_sql("SELECT * FROM t WHERE id IN (SELECT id FROM u)")
