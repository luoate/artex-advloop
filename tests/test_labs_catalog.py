from __future__ import annotations

import json

import pytest

from dashboard import labs


@pytest.fixture
def isolated(tmp_path, monkeypatch):
    catalog = tmp_path / "catalog.json"
    catalog.write_text(
        json.dumps({
            "version": 1,
            "labs": {
                "alpha": {
                    "name": "Alpha", "enabled": True, "status": "integrated",
                    "health_url": "", "start_cmd": "bash {wsl_root}/scripts/alpha.sh", "stop_cmd": "true",
                    "language": "PHP", "database": "MariaDB",
                },
                "beta": {
                    "name": "Beta", "enabled": False, "status": "candidate",
                    "language": "Python", "database": "PostgreSQL", "scenarios": ["blind"],
                },
            },
        }),
        encoding="utf-8",
    )
    monkeypatch.setattr(labs, "CATALOG_PATH", catalog)
    monkeypatch.setattr(labs, "OVERRIDE_PATH", tmp_path / "local" / "labs.json")
    monkeypatch.delenv("LABS_ENABLED", raising=False)
    monkeypatch.delenv("LABS_DISABLED", raising=False)
    labs.reload()
    yield catalog
    monkeypatch.undo()
    labs.reload()


def test_candidates_are_disabled_by_default(isolated):
    assert set(labs.LABS) == {"alpha"}
    assert "beta" in labs.CATALOG
    assert labs.get("beta") is None
    catalog = {item["lab_id"]: item for item in labs.list_catalog()}
    assert catalog["beta"]["enabled"] is False
    assert catalog["beta"]["catalog_status"] == "candidate"
    assert catalog["alpha"]["enabled"] is True
    assert "{wsl_root}" not in labs.LABS["alpha"].start_cmd
    assert labs.LABS["alpha"].start_cmd.startswith("bash /mnt/")


def test_start_refuses_disabled_candidate(isolated):
    result = labs.start("beta")
    assert result["ok"] is False
    assert "未启用" in result["error"]
    assert labs.start("missing")["error"] == "未知靶场"


def test_enable_disable_persists_local_override(isolated):
    result = labs.set_enabled("beta", True)
    assert result["ok"] is True and result["enabled"] is True
    assert "beta" in labs.LABS
    saved = json.loads(labs.OVERRIDE_PATH.read_text(encoding="utf-8"))
    assert saved["enabled"]["beta"] is True

    # A fresh reload still sees the candidate enabled.
    labs.reload()
    assert "beta" in labs.LABS

    # Enabling does not claim a start script exists.
    start = labs.start("beta")
    assert start["ok"] is False and "尚未接入部署脚本" in start["error"]

    labs.set_enabled("beta", False)
    assert "beta" not in labs.LABS


def test_env_override_enables_candidate_for_session(isolated, monkeypatch):
    monkeypatch.setenv("LABS_ENABLED", "beta")
    labs.reload()
    assert "beta" in labs.LABS
    monkeypatch.setenv("LABS_DISABLED", "beta")
    labs.reload()
    assert "beta" not in labs.LABS


def test_shipped_catalog_defaults_all_labs_to_disabled():
    data = json.loads((labs.LABS_ROOT / "catalog.json").read_text(encoding="utf-8"))
    assert data["labs"]
    assert all(entry.get("enabled") is False for entry in data["labs"].values())
