# 测试模块：基线守卫（loop.automation._plain_values / _suspicious_sql）
# 测试目标：
#   1. 只有普通取值才能用于初始化基线，避免用已被注入的参数“污染”基线；
#   2. 常见的 SQL 注入形态（引号闭合、OR 永真、UNION、URL 编码引号等）都不能作为基线种子；
#   3. 普通 SQL 语句可以作为基线，而含永真/UNION/时间盲注/报错盲注等特征的 SQL
#      必须被判定为可疑并拒绝作为基线。
from __future__ import annotations

import base64

from loop.automation import _plain_values, _suspicious_sql


def _record(value: str) -> dict:
    # 构造只带单个查询参数 id 的最小请求记录
    return {"query": {"id": [value]}}


def test_ordinary_values_can_seed_a_baseline():
    """测试普通参数值（数字、普通字符串）可作为基线种子。

    构造：id=1 与 id=admin。
    预期：_plain_values 返回真值（非空/True）。
    """
    assert _plain_values(_record("1"))
    assert _plain_values(_record("admin"))


def test_injected_values_never_seed_a_baseline():
    """测试含注入特征的值绝不能被当作基线种子。

    构造：单引号闭合、OR 1=1 永真、UNION SELECT、百分号编码单引号四种值。
    预期：每种情况下 _plain_values 均为假。
    """
    for value in ("1'", "1' OR 1=1-- ", "1 union select 1,2", "1%27"):
        assert not _plain_values(_record(value)), value


def test_injected_body_values_never_seed_a_baseline():
    """测试表单/JSON 请求体中的注入值同样不能作为基线种子。"""
    body = base64.b64encode(b"login=q%27").decode("ascii")
    record = {
        "method": "POST",
        "path": "/app/usersearch",
        "query": {},
        "headers": {"content-type": "application/x-www-form-urlencoded"},
        "body_b64": body,
    }
    assert not _plain_values(record)

    benign = base64.b64encode(b'{"name":"apple"}').decode("ascii")
    record["headers"] = {"content-type": "application/json"}
    record["body_b64"] = benign
    assert _plain_values(record)


def test_operator_parameters_never_seed_a_baseline():
    """Sequelize 操作符参数即使取值普通，也会改变 SQL 结构，不能作为基线种子。"""
    assert not _plain_values({"query": {"id[$col]": ["name"]}})
    assert not _plain_values({"query": {"id[$ne]": ["1"]}})
    assert not _plain_values({"query": {"id[$or][0][$gt]": ["0"]}})
    assert not _plain_values({"query": {"id[0]": ["1"]}})
    assert not _plain_values({"query": {"id[]": ["1"]}})
    assert _plain_values({"query": {"id": ["1"]}})


def test_plain_query_is_a_valid_baseline():
    """测试普通参数化风格的 SELECT 语句不被判定为可疑 SQL。

    构造：SELECT * FROM users WHERE id='1' LIMIT 0,1。
    预期：_suspicious_sql 返回假（合法基线）。
    """
    assert not _suspicious_sql("SELECT * FROM users WHERE id='1' LIMIT 0,1")


def test_injected_queries_are_rejected_as_baselines():
    """测试带注入特征的 SQL 语句被判定为可疑，拒绝作为基线。

    构造：覆盖 OR 永真、UNION 查询、SLEEP 时间盲注、extractvalue 报错盲注四类语句。
    预期：每条语句 _suspicious_sql 均返回真值。
    """
    for sql in (
        "SELECT * FROM users WHERE id='1' OR 1=1-- ' LIMIT 0,1",
        "SELECT * FROM users WHERE id='1' UNION SELECT 1,2,3-- ' LIMIT 0,1",
        "SELECT * FROM users WHERE id='1' AND SLEEP(5)-- '",
        "SELECT * FROM users WHERE id='1' AND extractvalue(1,concat(0x7e,database()))-- '",
    ):
        assert _suspicious_sql(sql), sql
