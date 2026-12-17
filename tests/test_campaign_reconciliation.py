"""测试失联实验状态纠正：服务重启后残留的活跃阶段应显示为已停止。"""
from __future__ import annotations

from dashboard import server


def test_reconcile_stale_campaign_marks_stopped(monkeypatch):
    monkeypatch.setattr(server.manager, "running", lambda: False)
    monkeypatch.setattr(server.manager, "current_id", lambda: "c-other")
    record = {
        "campaign_id": "c-stale",
        "stage": "running",
        "finished_at": "",
        "error": "",
        "log": ["2026-12-17T06:27:43+00:00 实验开始，已自动启动靶场 dvna"],
    }
    out = server._reconcile_stale_campaign(record)
    assert out["stage"] == "stopped"
    assert out["finished_at"]
    assert "中断" in out["error"]
    assert out["log"][-1].endswith("已标记为已停止")


def test_reconcile_keeps_running_campaign(monkeypatch):
    monkeypatch.setattr(server.manager, "running", lambda: True)
    monkeypatch.setattr(server.manager, "current_id", lambda: "c-live")
    record = {"campaign_id": "c-live", "stage": "running", "finished_at": "", "log": []}
    out = server._reconcile_stale_campaign(record)
    assert out["stage"] == "running"
    assert out["finished_at"] == ""
    assert out["log"] == []
