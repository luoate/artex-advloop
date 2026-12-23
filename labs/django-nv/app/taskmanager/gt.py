"""Per-request SQL truth logging for the Django.nV lab.

The gateway forwards ``X-GT-Request-ID``; every SQL statement executed while
handling that request is appended to ``GT_SQL_LOG`` as JSONL so the ARTEX
``JsonlQueryLogProvider`` can attribute it to the gateway request.
"""
from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path

from django.db import connection
from django.db.backends.signals import connection_created


_local = threading.local()
_write_lock = threading.Lock()


def set_request_id(value: str) -> None:
    _local.request_id = value or ""


def get_request_id() -> str:
    return getattr(_local, "request_id", "") or ""


def _log_path() -> Path:
    return Path(os.environ.get("GT_SQL_LOG", "/gt/sql.jsonl"))


class GtRequestMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        set_request_id(request.headers.get("X-GT-Request-ID", ""))
        try:
            return self.get_response(request)
        finally:
            set_request_id("")


class GtExecuteWrapper:
    def __call__(self, execute, sql, params, many, context):
        rid = get_request_id()
        if rid:
            row = {
                "request_id": rid,
                "sql": str(sql),
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
            path = _log_path()
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
                line = json.dumps(row, ensure_ascii=False) + "\n"
                with _write_lock, path.open("a", encoding="utf-8") as handle:
                    handle.write(line)
            except OSError:
                pass
        return execute(sql, params, many, context)


def _install_on_connection(sender, connection=None, **kwargs) -> None:
    target = connection if connection is not None else sender
    if getattr(target, "_gt_wrapper_installed", False):
        return
    target.execute_wrappers.append(GtExecuteWrapper())
    target._gt_wrapper_installed = True


def install() -> None:
    _install_on_connection(connection, connection=connection)
    if not getattr(connection_created, "_gt_connected", False):
        connection_created.connect(_install_on_connection, weak=False, dispatch_uid="gt_sql_wrapper")
        connection_created._gt_connected = True
