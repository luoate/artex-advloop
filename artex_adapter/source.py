"""ARTEX 任务/成功记录来源的抽象与实现。

定义了循环与 ARTEX 交互所需的最小接口 ``ArtexSource``，以及两个具体实现：
- ``NullSource``：默认空实现，任务由用户在 ARTEX UI 手动启动；
- ``PostgresArtexSource``：可选的只读数据库视图，用于拉取成功记录（当前实现
  使用 pymysql 连接，失败时静默退化为空列表）。
"""

from __future__ import annotations

import os
from typing import Protocol


class ArtexSource(Protocol):
    """ARTEX 数据源的协议接口。"""

    def start_campaign(self, target: str, objective: str, scope: dict) -> str:
        """启动一次活动/任务并返回其标识。

        参数:
            target: 目标地址。
            objective: 任务目标描述。
            scope: 范围约束字典。
        """
        ...

    def status(self, campaign_id: str) -> dict:
        """查询指定活动的状态。"""
        ...

    def success_records(self, campaign_id: str) -> list[dict]:
        """获取指定活动下被标记为成功的记录列表。"""
        ...


class NullSource:
    """默认数据源：ARTEX 通过其 UI 人工驱动，流量来自网关。"""

    def start_campaign(self, target: str, objective: str, scope: dict) -> str:
        """拒绝程序化启动活动，提示用户在 ARTEX UI 中手动操作。

        异常:
            NotImplementedError: 始终抛出，因为目前活动控制是手动的。
        """
        raise NotImplementedError(
            "ARTEX campaign control is manual for now; start it in the ARTEX UI "
            "with the target pointing at the detection gateway."
        )

    def status(self, campaign_id: str) -> dict:
        """空状态：默认数据源不提供活动状态。"""
        return {}

    def success_records(self, campaign_id: str) -> list[dict]:
        """空结果：默认数据源不提供成功记录。"""
        return []


class PostgresArtexSource:
    """可选的 ARTEX 数据存储只读视图。

    表名/列名在不同 ARTEX 分支之间会变化，因此查询语句可配置，且失败
    不影响主流程：循环会退回到使用网关捕获的流量。
    """

    def __init__(self, dsn: str, query: str | None = None):
        """保存连接串与查询语句。

        参数:
            dsn: 数据源标识（保留字段；实际连接参数从环境变量读取）。
            query: 自定义查询；为 None 时读取环境变量 ``ARTEX_SUCCESS_QUERY``。
        """
        self.dsn = dsn
        self.query = query or os.getenv("ARTEX_SUCCESS_QUERY", "")

    def _connect(self):
        """根据 ``ARTEX_PG_*`` 环境变量建立数据库连接。

        返回:
            带有 ``DictCursor`` 的 pymysql 连接对象（with 语句退出时关闭）。
        """
        import pymysql

        # DSN 形式：pymysql 不支持 postgres:// URL；调用方应通过
        # ARTEX_PG_* 环境变量传入 host/user/password/database 等参数。
        return pymysql.connect(
            host=os.getenv("ARTEX_PG_HOST", "127.0.0.1"),
            port=int(os.getenv("ARTEX_PG_PORT", "5432")),
            user=os.getenv("ARTEX_PG_USER", "artex"),
            password=os.getenv("ARTEX_PG_PASSWORD", ""),
            database=os.getenv("ARTEX_PG_DATABASE", "artex"),
            charset="utf8mb4",
            cursorclass=pymysql.cursors.DictCursor,
        )

    def start_campaign(self, target: str, objective: str, scope: dict) -> str:
        """不支持通过数据库视图启动活动，提示使用 UI。

        异常:
            NotImplementedError: 始终抛出。
        """
        raise NotImplementedError("use the ARTEX UI to start a campaign")

    def status(self, campaign_id: str) -> dict:
        """数据库视图不提供实时状态，返回空字典。"""
        return {}

    def success_records(self, campaign_id: str) -> list[dict]:
        """执行配置的查询，按 campaign_id 获取成功记录。

        参数:
            campaign_id: 活动标识，作为查询参数 ``:campaign_id`` 传入。

        返回:
            记录字典列表；未配置查询、连接失败或执行异常时返回空列表（非致命）。
        """
        if not self.query:
            return []
        try:
            with self._connect() as conn, conn.cursor() as cursor:
                # pymysql 支持 dict 形式的命名参数（:campaign_id）。
                cursor.execute(self.query, {"campaign_id": campaign_id})
                return list(cursor.fetchall())
        except Exception:
            # 表结构漂移或数据库不可用时静默退化，调用方回退到网关流量。
            return []
