"""测试历史实验删除：清理归档、缓存、标注并保护运行中的实验。"""
from __future__ import annotations

import json

from fastapi.testclient import TestClient

from dashboard import server
from loop import automation


def _setup(tmp_path, monkeypatch):
    monkeypatch.setattr(automation, "CAMPAIGN_DIR", str(tmp_path / "reports/campaigns"))
    monkeypatch.setattr(automation, "SAMPLE_DIR", str(tmp_path / "dataset/samples"))
    monkeypatch.setattr(automation, "LIVE_EVAL_DIR", str(tmp_path / "reports/live"))
    monkeypatch.setattr(server, "ROOT", tmp_path)
    monkeypatch.setattr(server.manager, "running", lambda: False)
    monkeypatch.setattr(server.manager, "current_id", lambda: "c-none")
    campaigns = tmp_path / "reports/campaigns"
    campaigns.mkdir(parents=True)
    return campaigns, TestClient(server.app)


def _write_campaign(campaigns, campaign_id, stage="done", **extra):
    record = {
        "campaign_id": campaign_id, "mode": "simulated", "lab_id": "sqli-labs",
        "stage": stage, "started_at": "2026-12-20T00:00:00+00:00",
        "finished_at": "2026-12-20T00:05:00+00:00", "config": {},
    }
    record.update(extra)
    (campaigns / f"{campaign_id}.json").write_text(json.dumps(record), encoding="utf-8")
    return record


def _write_artifacts(tmp_path, campaign_id):
    sample = tmp_path / "dataset/samples" / f"{campaign_id}.jsonl"
    sample.parent.mkdir(parents=True, exist_ok=True)
    sample.write_text('{"request_id":"r-1"}\n', encoding="utf-8")
    live = tmp_path / "reports/live" / campaign_id
    live.mkdir(parents=True)
    (live / "summary.json").write_text("{}", encoding="utf-8")
    (live / "verdicts.jsonl").write_text("", encoding="utf-8")
    usage = tmp_path / "reports/token-usage" / f"{campaign_id}.json"
    usage.parent.mkdir(parents=True, exist_ok=True)
    usage.write_text("{}", encoding="utf-8")
    annotation = tmp_path / "dataset/versions/annotations" / f"{campaign_id}.sqlite3"
    annotation.parent.mkdir(parents=True, exist_ok=True)
    annotation.write_bytes(b"sqlite")
    return sample, live, usage, annotation


def test_delete_campaign_removes_artifacts_and_keeps_shared_data(tmp_path, monkeypatch):
    campaigns, client = _setup(tmp_path, monkeypatch)
    _write_campaign(campaigns, "c-del")
    _write_campaign(campaigns, "c-keep")
    sample, live, usage, annotation = _write_artifacts(tmp_path, "c-del")
    keep_sample, _live, _usage, _annotation = _write_artifacts(tmp_path, "c-keep")
    raw = tmp_path / "dataset/raw/requests.jsonl"
    raw.parent.mkdir(parents=True, exist_ok=True)
    raw.write_text('{"request_id":"r-1","campaign_id":"c-del"}\n', encoding="utf-8")

    response = client.delete("/api/campaigns/c-del")

    assert response.status_code == 200
    assert response.json() == {"ok": True, "campaign_id": "c-del"}
    assert not (campaigns / "c-del.json").exists()
    assert not sample.exists()
    assert not live.exists()
    assert not usage.exists()
    assert not annotation.exists()
    assert (campaigns / "c-keep.json").exists()
    assert keep_sample.exists()
    assert raw.read_text(encoding="utf-8")
    history = client.get("/api/campaign-history").json()
    assert history["total"] == 1
    assert [item["campaign_id"] for item in history["items"]] == ["c-keep"]


def test_delete_missing_or_invalid_campaign_returns_404(tmp_path, monkeypatch):
    _campaigns, client = _setup(tmp_path, monkeypatch)
    assert client.delete("/api/campaigns/c-missing").status_code == 404
    assert client.delete("/api/campaigns/bad-id").status_code == 404


def test_delete_running_campaign_returns_409(tmp_path, monkeypatch):
    campaigns, client = _setup(tmp_path, monkeypatch)
    _write_campaign(campaigns, "c-run", stage="running", finished_at="")
    monkeypatch.setattr(server.manager, "running", lambda: True)
    monkeypatch.setattr(server.manager, "current_id", lambda: "c-run")

    response = client.delete("/api/campaigns/c-run")

    assert response.status_code == 409
    assert (campaigns / "c-run.json").exists()


def test_delete_returns_409_while_backfill_is_running(tmp_path, monkeypatch):
    campaigns, client = _setup(tmp_path, monkeypatch)
    _write_campaign(campaigns, "c-busy")
    assert server._backfill_run_lock.acquire(blocking=False)
    try:
        response = client.delete("/api/campaigns/c-busy")
    finally:
        server._backfill_run_lock.release()
    assert response.status_code == 409
    assert (campaigns / "c-busy.json").exists()


def test_manager_forget_clears_current_after_thread_exit():
    manager = automation.CampaignManager()
    manager._current = "c-done"
    manager.forget("c-done")
    assert manager.current_id() is None
