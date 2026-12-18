from __future__ import annotations

# 测试目标：验证 groundtruth.collector.analyze 对“写操作副作用”和“查询结构差异”的判定。
# 覆盖：
#   - 列名中含 createdAt/updatedAt 等近似“写”字样的 SELECT 不应被误判为写操作；
#   - 真正的 UPDATE 语句判定为写操作（evidence 含 side_effect）；
#   - 分号后堆叠的 DROP TABLE 判定为写操作；
#   - WHERE 条件被注入改造造成结构差异，判为注入成功但不算写副作用；
#   - 基线中本就存在的 INSERT（如注册流程）不算副作用，也不算结构差异；
#   - 基线之外的意外 INSERT（如写入审计表）应判为副作用并视为注入成功。

from groundtruth.collector import analyze
from groundtruth.mysql_log_parser import Statement


def _stmts(*sqls: str) -> list[Statement]:
    """把 SQL 字符串列表包装为固定元信息的 Statement 对象列表，便于分析函数处理。"""
    return [
        Statement(timestamp="261211 23:00:00", thread_id="1", command="Query", sql=sql)
        for sql in sqls
    ]


def test_column_named_created_at_is_not_a_write():
    """测试列名误报控制：SELECT 中选择 createdAt/updatedAt 列不代表写操作。

    输入：SELECT `id`, `name`, `createdAt`, `updatedAt` ...（无 baseline）。
    预期：evidence 中不包含 "side_effect"。
    """
    truth = analyze(
        request_id="r-1",
        statements=_stmts(
            "SELECT `id`, `name`, `createdAt`, `updatedAt` FROM `Users` WHERE `id` = 1"
        ),
        baseline_sql=None,
    )
    assert "side_effect" not in truth.evidence


def test_real_update_statement_is_a_write():
    """测试真实 UPDATE 语句：将用户 role 改为 admin。

    输入：UPDATE `Users` SET `role` = 'admin' WHERE `id` = 1（无 baseline）。
    预期：evidence 中包含 "side_effect"。
    """
    truth = analyze(
        request_id="r-2",
        statements=_stmts("UPDATE `Users` SET `role` = 'admin' WHERE `id` = 1"),
        baseline_sql=None,
    )
    assert "side_effect" in truth.evidence


def test_stacked_drop_after_semicolon_is_a_write():
    """测试堆叠语句写副作用：一条语句中 SELECT 1; 后跟 DROP TABLE users。

    预期：即使语句以 SELECT 开头，分号后的 DROP 也应被识别并记录 "side_effect"。
    """
    truth = analyze(
        request_id="r-3",
        statements=_stmts("SELECT 1; DROP TABLE users"),
        baseline_sql=None,
    )
    assert "side_effect" in truth.evidence


def test_injected_where_clause_is_structurally_different():
    """测试 WHERE 子句注入导致查询结构差异。

    输入：实际语句为 "... WHERE login='admin' OR '1'='1'"，基线为 "... WHERE login='admin@example.com'"。
    预期：
      - success 为 True；
      - evidence 包含 "query_struct_diff"；
      - 不含 "side_effect"（只是结构差异，不涉及写操作）。
    """
    truth = analyze(
        request_id="r-4",
        statements=_stmts("SELECT name,id FROM Users WHERE login='admin' OR '1'='1'"),
        baseline_sql=["SELECT name,id FROM Users WHERE login='admin@example.com'"],
    )
    assert truth.success
    assert "query_struct_diff" in truth.evidence
    assert "side_effect" not in truth.evidence


def test_expected_insert_is_not_a_side_effect():
    """测试基线内预期 INSERT：注册流程本就写库，仅字面量变化不应视为注入。

    构造：基线含一条 SELECT 与一条 INSERT（值 'A','a'）；实际语句同结构，值变为 'b@example.com' 与 'B','b'。
    预期：
      - 不出现 "side_effect"（写操作在基线内，属于预期行为）；
      - 不出现 "query_struct_diff"（结构一致）；
      - success 为 False。
    """
    # 注册操作本身就会写库；这里只是写入的字面量值不同。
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
    """测试基线外的意外写操作：向 Audit 表插入记录不属于基线。

    构造：基线仅 "SELECT 1"；实际执行 "SELECT 1" 与向 Audit 表的 INSERT。
    预期：evidence 包含 "side_effect"，且 success 为 True（判定为注入成功）。
    """
    truth = analyze(
        request_id="r-6",
        statements=_stmts("SELECT 1", "INSERT INTO `Audit` (`note`) VALUES ('x')"),
        baseline_sql=["SELECT 1"],
    )
    assert "side_effect" in truth.evidence
    assert truth.success
