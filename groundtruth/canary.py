"""金丝雀标记（canary token）真值辅助模块。

“canary”一词源自“煤矿里的金丝雀”：这里指在目标数据库中预先植入的一段
唯一标记值（canary token，中文常译“金丝雀标记”或“哨兵标记”），并在注入
之后检查该标记是否出现在执行过的 SQL 语句或 HTTP 响应正文中，从而作为
``canary_exfil`` 类服务端真值证据（说明攻击者把预置标记外带出来了）。

注意：当前实验流程默认不会调用 ``canary_sql`` 植入标记，也不会设置
``canary_secret``（保持空字符串），因此实时实验不会产生 ``canary_exfil`` 证据；
该能力目前是预留的可选机制，仅有单元测试用 ``CANARY-123`` 验证过命中逻辑。
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(slots=True)
class Canary:
    """金丝雀表/列/秘密值的配置描述。

    属性:
        table: 存放金丝雀标记数据的表名，默认 ``gt_canary``。
        column: 表中保存标记值的列名，默认 ``secret``。
        secret: 植入的唯一标记值（canary token）；为空字符串时视为未配置金丝雀。
            它不是靶场数据库里真实存在的业务数据，而是由测试方主动植入的诱饵标记。
    """

    table: str = "gt_canary"
    column: str = "secret"
    secret: str = ""


def canary_sql(canary: Canary) -> str:
    """生成用于初始化金丝雀表和写入标记值的 SQL 脚本。

    参数:
        canary: 金丝雀配置。

    返回:
        包含两条语句的字符串：先 ``CREATE TABLE IF NOT EXISTS`` 建表，
        再 ``REPLACE INTO`` 写入 ``id=1`` 的那一行标记值。标记值中的单引号
        会被转义为两个单引号，避免拼接出的 SQL 被语法破坏。
    """
    # 使用 SQL 标准做法双写单引号来转义标记值中的单引号。
    escaped = canary.secret.replace("'", "''")
    return (
        f"CREATE TABLE IF NOT EXISTS {canary.table} (id INT PRIMARY KEY, {canary.column} VARCHAR(128));\n"
        f"REPLACE INTO {canary.table} (id, {canary.column}) VALUES (1, '{escaped}');"
    )


def hit(secret: str, *blobs: str) -> bool:
    """判断金丝雀标记值是否泄露到任一文本片段中。

    参数:
        secret: 金丝雀标记值；为空时不认为命中（避免空字符串匹配一切）。
        *blobs: 需要检查的文本（如 SQL 语句、响应正文等）。

    返回:
        只要有一个 ``blob`` 包含 ``secret`` 即返回 True，否则返回 False。
    """
    # 未配置标记值时直接判定未命中，防止空串被任何文本包含。
    if not secret:
        return False
    return any(secret in blob for blob in blobs)
