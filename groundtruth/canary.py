from __future__ import annotations

from dataclasses import dataclass


@dataclass(slots=True)
class Canary:
    table: str = "gt_canary"
    column: str = "secret"
    secret: str = ""


def canary_sql(canary: Canary) -> str:
    escaped = canary.secret.replace("'", "''")
    return (
        f"CREATE TABLE IF NOT EXISTS {canary.table} (id INT PRIMARY KEY, {canary.column} VARCHAR(128));\n"
        f"REPLACE INTO {canary.table} (id, {canary.column}) VALUES (1, '{escaped}');"
    )


def hit(secret: str, *blobs: str) -> bool:
    if not secret:
        return False
    return any(secret in blob for blob in blobs)
