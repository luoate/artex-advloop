from __future__ import annotations

import json
from pathlib import Path

from pytest import fixture
from typer.testing import CliRunner

from loop.cli import app


@fixture
def archive_inputs(tmp_path: Path) -> tuple[Path, Path, Path]:
    metadata = tmp_path / "metadata.json"
    metadata.write_text(
        json.dumps(
            {
                "campaign_id": "offline-test",
                "source": "fixture",
                "lab_id": "example",
                "lab_profile": "default",
                "gateway_mode": "block",
                "detector": {"name": "rules", "version": "v0", "threshold": 0.5},
                "baseline_version": None,
            }
        ),
        encoding="utf-8",
    )
    return metadata, tmp_path / "input.jsonl", tmp_path / "archive"


def test_archive_cli_recomputes_independent_metrics(archive_inputs, monkeypatch):
    metadata, samples, destination = archive_inputs
    rows = [
        {
            "request_id": "normal",
            "request": {
                "method": "GET",
                "route": "/search",
                "headers": {"cookie": "test-cookie"},
                "body_b64": "test-body",
                "url": "/search?token=test-token",
            },
            "request_label": "benign",
            "label_source": "curated_case",
            "label_version": "1",
            "prediction": {"label": "sqli", "score": 0.8},
            "gateway_action": "blocked",
        },
        {
            "request_id": "missing-evidence",
            "request_label": "sqli",
            "label_source": "human_review",
            "label_version": "1",
            "prediction": {"label": "sqli"},
            "gateway_action": "forwarded",
        },
        {
            "request_id": "legacy",
            "labels": {"is_attack": True, "success": True},
            "detection": {"label": "sqli"},
            "ground_truth": {"success": True},
        },
        {
            "request_id": "timeout",
            "request_label": "sqli",
            "label_source": "curated_case",
            "label_version": "1",
            "prediction": {"error": "timeout"},
            "gateway_action": "forwarded",
            "server_outcome": "failure",
            "evidence_ref": "fixture-evidence",
        },
    ]
    samples.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    runner = CliRunner()
    created = runner.invoke(app, ["archive", str(metadata), str(samples), str(destination)])
    assert created.exit_code == 0, created.output
    assert json.loads(created.output)["samples_sha256"]
    saved = (destination / "samples.jsonl").read_text(encoding="utf-8")
    assert "test-cookie" not in saved
    assert "test-token" not in saved
    assert "test-body" not in saved

    def fail_on_network(*args, **kwargs):
        raise AssertionError("offline evaluation attempted a network request")

    monkeypatch.setattr("socket.socket.connect", fail_on_network)
    first = runner.invoke(app, ["evaluate", str(destination)])
    assert first.exit_code == 0, first.output
    assert runner.invoke(app, ["evaluate", str(destination)]).output == first.output
    report = json.loads(first.output)
    detection = report["detection"]
    assert (detection["total"], detection["tp"], detection["fp"], detection["fn"]) == (2, 1, 1, 0)
    assert detection["excluded"] == {"pending_label": 1, "missing_or_failed_prediction": 1}
    assert detection["end_to_end_detection_rate"] == 0.5
    assert report["server"]["sqli_outcomes"] == {
        "success": 0, "failure": 1, "unknown": 1, "not_observed": 0,
    }
    assert report["server"]["outcomes"]["not_observed"] == 1
    assert report["server"]["sqli_confirmed"] == 1


def test_evaluation_rejects_changed_sample_bytes(archive_inputs):
    metadata, samples, destination = archive_inputs
    samples.write_text('{"request_id":"test"}\n', encoding="utf-8")
    runner = CliRunner()
    assert runner.invoke(app, ["archive", str(metadata), str(samples), str(destination)]).exit_code == 0
    assert json.loads(runner.invoke(app, ["evaluate", str(destination)]).output)["detection"]["fpr"] is None
    with (destination / "samples.jsonl").open("ab") as handle:
        handle.write(b"\n")
    result = runner.invoke(app, ["evaluate", str(destination)])
    assert result.exit_code != 0
    assert "does not match manifest" in result.output


def test_archive_rejects_duplicate_request_ids_without_publishing(archive_inputs):
    metadata, samples, destination = archive_inputs
    samples.write_text('{"request_id":"duplicate"}\n' * 2, encoding="utf-8")
    result = CliRunner().invoke(app, ["archive", str(metadata), str(samples), str(destination)])
    assert result.exit_code != 0
    assert "duplicate request_id" in result.output
    assert not destination.exists()


def test_evaluate_preserves_legacy_jsonl_report(tmp_path):
    samples = tmp_path / "legacy.jsonl"
    samples.write_text(
        '{"labels":{"is_attack":false},"detection":{"label":"sqli"}}\n', encoding="utf-8"
    )
    result = CliRunner().invoke(app, ["evaluate", str(samples)])
    assert result.exit_code == 0, result.output
    report = json.loads(result.output)
    assert list(report) == ["detection", "recall_by_family", "evasion"]
    assert report["detection"]["fp"] == 1


def test_campaign_list_orders_by_started_at_not_file_mtime(tmp_path, monkeypatch):
    import os
    import time

    from loop import automation

    older = tmp_path / "c-old.json"
    newer = tmp_path / "c-new.json"
    older.write_text(json.dumps({"campaign_id": "c-old", "started_at": "2026-12-11T00:00:00+00:00"}), encoding="utf-8")
    newer.write_text(json.dumps({"campaign_id": "c-new", "started_at": "2026-12-12T00:00:00+00:00"}), encoding="utf-8")
    # Simulate a backfill that touches the older archive after the newer one.
    os.utime(older, (time.time() + 60, time.time() + 60))
    monkeypatch.setattr(automation, "CAMPAIGN_DIR", str(tmp_path))

    assert [item["campaign_id"] for item in automation.list_campaigns()] == ["c-new", "c-old"]
