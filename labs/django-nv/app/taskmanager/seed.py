import os
import sqlite3

from django.conf import settings
from django.db import connections


PROJECTS = [
    (1, "Alpha Website", "Customer-facing web portal"),
    (2, "Beta Mobile App", "iOS and Android client"),
    (3, "Gamma CRM", "Internal customer relationship system"),
    (4, "Delta Billing", "Invoicing and payments service"),
]

USERS = {
    "admin": "admin123",
    "seth": "password",
}


def ensure_seed() -> None:
    """Create the taskManager schema and seed rows if the database is empty."""
    path = settings.DATABASES["default"]["NAME"]
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    # Use a raw connection outside the execute wrapper: seeding is not a request.
    conn = sqlite3.connect(path)
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS taskManager_project ("
            "id INTEGER PRIMARY KEY, title TEXT NOT NULL, text TEXT NOT NULL)"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS taskManager_task ("
            "id INTEGER PRIMARY KEY, project_id INTEGER, title TEXT NOT NULL, text TEXT NOT NULL)"
        )
        count = conn.execute("SELECT COUNT(*) FROM taskManager_project").fetchone()[0]
        if not count:
            conn.executemany(
                "INSERT INTO taskManager_project (id, title, text) VALUES (?, ?, ?)",
                PROJECTS,
            )
        conn.commit()
    finally:
        conn.close()
