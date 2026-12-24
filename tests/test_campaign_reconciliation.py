"""测试失联实验状态纠正：服务重启后残留的活跃阶段应显示为已停止。"""
from __future__ import annotations

import json

from dashboard import server
from groundtruth.collector import GroundTruth
from loop import automation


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
    assert out["evaluation"]["state"] == "backfill_pending"


def test_reconcile_keeps_running_campaign(monkeypatch):
    monkeypatch.setattr(server.manager, "running", lambda: True)
    monkeypatch.setattr(server.manager, "current_id", lambda: "c-live")
    record = {"campaign_id": "c-live", "stage": "running", "finished_at": "", "log": []}
    out = server._reconcile_stale_campaign(record)
    assert out["stage"] == "running"
    assert out["finished_at"] == ""
    assert out["log"] == []


class _BackfillProvider:
    """补评估测试用真值提供器：所有未拦截请求都判定为成功注入。"""

    def settle(self):
        return {}

    def has_baseline(self, key):
        return True

    def peek_sql(self, request_id, **kwargs):
        return []

    def capture_baseline(self, key, request_id, **kwargs):
        return None

    def verdict(self, request_id, *args, **kwargs):
        return GroundTruth(request_id=request_id, success=True, evidence=["query_struct_diff"],
                           attack_type="sqli")


def _prepare_backfill_env(tmp_path, monkeypatch):
    """隔离 campaign/样本/实时缓存与原始网关记录目录。"""
    monkeypatch.setattr(automation, "CAMPAIGN_DIR", str(tmp_path / "reports/campaigns"))
    monkeypatch.setattr(automation, "SAMPLE_DIR", str(tmp_path / "dataset/samples"))
    monkeypatch.setattr(automation, "LIVE_EVAL_DIR", str(tmp_path / "reports/live"))
    monkeypatch.setattr(server, "ROOT", tmp_path)
    monkeypatch.setattr(server, "GATEWAY_RECORD", "dataset/raw/requests.jsonl")
    monkeypatch.setattr(server.manager, "running", lambda: False)
    monkeypatch.setattr(server.manager, "current_id", lambda: "c-none")
    monkeypatch.setattr(server, "_truth_provider",
                        lambda lab_id, profile, baseline_file, attack_type=None: _BackfillProvider())
    raw = tmp_path / "dataset/raw/requests.jsonl"
    raw.parent.mkdir(parents=True, exist_ok=True)
    raw.write_text("", encoding="utf-8")
    campaigns = tmp_path / "reports/campaigns"
    campaigns.mkdir(parents=True, exist_ok=True)
    return raw, campaigns


def _raw_record(campaign_id="c-legacy"):
    return {
        "request_id": "r-backfill", "campaign_id": campaign_id,
        "timestamp": "2026-12-20T00:00:00Z", "method": "GET",
        "url": "http://gw/?id=1%27%20OR%201%3D1--", "path": "/",
        "query": {"id": ["1' OR 1=1--"]}, "headers": {}, "body_b64": "",
        "attack_type": "sqli",
        "detection": {"label": "benign", "attack_type": "sqli", "score": 0.0, "hits": []},
        "blocked": False, "response": {"status": 200, "duration_ms": 5.0},
    }


def test_backfill_settles_legacy_campaign_missing_evaluation(tmp_path, monkeypatch):
    """旧档案缺少 evaluation 字段时，启动补评估队列重新结算并写回 settled 状态。"""
    raw, campaigns = _prepare_backfill_env(tmp_path, monkeypatch)
    raw.write_text(json.dumps(_raw_record()) + "\n", encoding="utf-8")
    (campaigns / "c-legacy.json").write_text(json.dumps({
        "campaign_id": "c-legacy", "mode": "live", "lab_id": "sqli-labs", "stage": "done",
        "goal": "测试", "started_at": "2026-12-20T00:00:00+00:00",
        "finished_at": "2026-12-20T00:05:00+00:00",
        "record_offset": 0, "record_byte_offset": 0, "records_captured": 1,
        "config": {"lab_id": "sqli-labs", "security_level": "low", "attack_type": "sqli"},
    }), encoding="utf-8")
    results = server._run_backfill_once()
    assert results == [{"campaign_id": "c-legacy", "state": "settled", "error": ""}]
    saved = json.loads((campaigns / "c-legacy.json").read_text(encoding="utf-8"))
    assert saved["stage"] == "done"
    assert saved["evaluation"]["state"] == "settled"
    assert saved["evaluation"]["successful_attempts"] == 1
    assert saved["evaluation"]["settled_at"]
    archive = tmp_path / "dataset/samples/c-legacy.jsonl"
    samples = [json.loads(line) for line in archive.read_text(encoding="utf-8").splitlines()]
    assert len(samples) == 1 and samples[0]["labels"]["success"] is True


def test_backfill_reconciles_stale_active_then_settles(tmp_path, monkeypatch):
    """服务重启后残留的活跃实验先被纠正为 stopped，再由补评估队列结算。"""
    _raw, campaigns = _prepare_backfill_env(tmp_path, monkeypatch)
    (campaigns / "c-stale-backfill.json").write_text(json.dumps({
        "campaign_id": "c-stale-backfill", "mode": "live", "lab_id": "sqli-labs",
        "stage": "running", "goal": "测试", "started_at": "2026-12-20T00:00:00+00:00",
        "finished_at": "", "record_offset": 0, "record_byte_offset": 0,
        "records_captured": 0, "owner_pid": 0,
        "config": {"lab_id": "sqli-labs", "attack_type": "sqli"},
    }), encoding="utf-8")
    results = server._run_backfill_once()
    assert results == [{"campaign_id": "c-stale-backfill", "state": "settled", "error": ""}]
    saved = json.loads((campaigns / "c-stale-backfill.json").read_text(encoding="utf-8"))
    assert saved["stage"] == "stopped"
    assert saved["evaluation"]["state"] == "settled"
    assert (tmp_path / "dataset/samples/c-stale-backfill.jsonl").is_file()


def test_backfill_limits_records_to_own_capture(tmp_path, monkeypatch):
    """补评估早期实验时只读取其 records_captured 条记录，不吞入后续实验记录。"""
    raw, campaigns = _prepare_backfill_env(tmp_path, monkeypatch)
    first = [
        {**_raw_record("c-old"), "request_id": "r-old-1"},
        {**_raw_record("c-old"), "request_id": "r-old-2"},
    ]
    later = [
        {**_raw_record("c-new"), "request_id": "r-new-1"},
        {**_raw_record("c-new"), "request_id": "r-new-2"},
    ]
    lines = [json.dumps(row) + "\n" for row in first + later]
    raw.write_text("".join(lines), encoding="utf-8")
    (campaigns / "c-old.json").write_text(json.dumps({
        "campaign_id": "c-old", "mode": "live", "lab_id": "sqli-labs", "stage": "done",
        "goal": "旧实验", "started_at": "2026-12-20T00:00:00+00:00",
        "finished_at": "2026-12-20T00:05:00+00:00",
        "record_offset": 0, "record_byte_offset": 0, "records_captured": 2,
        "config": {"lab_id": "sqli-labs", "security_level": "low", "attack_type": "sqli"},
    }), encoding="utf-8")
    results = server._run_backfill_once()
    assert results == [{"campaign_id": "c-old", "state": "settled", "error": ""}]
    saved = json.loads((campaigns / "c-old.json").read_text(encoding="utf-8"))
    assert saved["evaluation"]["records_total"] == 2
    samples = [
        json.loads(line)
        for line in (tmp_path / "dataset/samples/c-old.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert [sample["request_id"] for sample in samples] == ["r-old-1", "r-old-2"]
