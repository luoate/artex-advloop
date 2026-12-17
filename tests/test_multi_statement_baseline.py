from __future__ import annotations

# 测试目标：验证 groundtruth.collector.analyze 在“多语句 + 基线 SQL 列表”场景下的判定逻辑。
# 覆盖：
#   - 实际执行的语句集合与基线完全匹配时，不应判定为注入成功；
#   - 出现基线之外的额外查询（例如 UNION 拖库）时，应判定成功并给出 query_struct_diff 证据；
#   - baseline_sql 仍可退化为单个字符串形式工作（向后兼容的回归场景）。

from groundtruth.collector import analyze
from groundtruth.mysql_log_parser import Statement


def _stmts(*sqls: str) -> list[Statement]:
    """把若干条 SQL 字符串包装成统一的日志 Statement 对象列表。

    时间戳、线程号、命令类型使用固定占位值，便于 analyze 只关注 SQL 内容本身。
    """
    return [
        Statement(timestamp="261211 23:00:00", thread_id="1", command="Query", sql=sql)
        for sql in sqls
    ]


# 页面正常执行时的基线 SQL 集合：一条正常查询 + 一条 COUNT 统计
BASE = [
    "SELECT first_name, last_name FROM users WHERE user_id = '1'",
    "SELECT COUNT(*) FROM users",
]


def test_baseline_set_covers_every_page_query():
    """测试基线覆盖：当页面实际语句与基线集合一致时不算注入。

    构造：两条语句与 BASE 完全相同（正常查询 + COUNT）。
    预期：analyze 返回的 success 为 False（没有检测到注入成功）。
    """
    # 页面会执行一条普通查询加一条 COUNT；两者都不是注入。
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
    """测试超出基线的额外查询会被识别为注入。

    构造：第一条语句被改造成 UNION 查询（SELECT user, password FROM users），第二条仍在基线内。
    预期：success 为 True，且 evidence 中包含 "query_struct_diff"（结构差异证据）。
    """
    truth = analyze(
        request_id="r-2",
        statements=_stmts(
            "SELECT first_name, last_name FROM users WHERE user_id = '0' UNION SELECT user, password FROM users",
            "SELECT COUNT(*) FROM users",
        ),
        baseline_sql=BASE,
    )
    assert truth.success
    # 结构差异证据应被记录
    assert "query_struct_diff" in truth.evidence


def test_single_string_baseline_still_works():
    """测试基线为单个字符串时的兼容路径。

    构造：实际执行一条带 "OR 1=1--" 的注入语句，baseline_sql 直接传单个字符串（而非列表）。
    预期：仍能识别为注入成功（truth.success 为 True）。
    """
    truth = analyze(
        request_id="r-3",
        statements=_stmts("SELECT * FROM users WHERE id = '1' OR 1=1-- '"),
        baseline_sql="SELECT * FROM users WHERE id = '1'",
    )
    assert truth.success
