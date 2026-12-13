from __future__ import annotations

import os
from typing import Protocol


class ArtexSource(Protocol):
    def start_campaign(self, target: str, objective: str, scope: dict) -> str: ...

    def status(self, campaign_id: str) -> dict: ...

    def success_records(self, campaign_id: str) -> list[dict]: ...


class NullSource:
    """Default source: ARTEX is driven through its UI, traffic comes from the gateway."""

    def start_campaign(self, target: str, objective: str, scope: dict) -> str:
        raise NotImplementedError(
            "ARTEX campaign control is manual for now; start it in the ARTEX UI "
            "with the target pointing at the detection gateway."
        )

    def status(self, campaign_id: str) -> dict:
        return {}

    def success_records(self, campaign_id: str) -> list[dict]:
        return []


class PostgresArtexSource:
    """Optional read-only view of ARTEX's PostgreSQL store.

    Table/column names drift between ARTEX branches, so the query is configurable
    and failure is non-fatal: the loop falls back to gateway-captured traffic.
    """

    def __init__(self, dsn: str, query: str | None = None):
        self.dsn = dsn
        self.query = query or os.getenv("ARTEX_SUCCESS_QUERY", "")

    def _connect(self):
        import pymysql

        # DSN form: postgres:// is not supported by pymysql; callers should pass
        # host=...,user=...,password=...,database=... via ARTEX_PG_* variables.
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
        raise NotImplementedError("use the ARTEX UI to start a campaign")

    def status(self, campaign_id: str) -> dict:
        return {}

    def success_records(self, campaign_id: str) -> list[dict]:
        if not self.query:
            return []
        try:
            with self._connect() as conn, conn.cursor() as cursor:
                cursor.execute(self.query, {"campaign_id": campaign_id})
                return list(cursor.fetchall())
        except Exception:
            return []
