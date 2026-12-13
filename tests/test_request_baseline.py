from __future__ import annotations

import base64
import json
from hashlib import sha256

from typer.testing import CliRunner

from loop.cli import app


def test_request_baseline_groups_scored_inputs_and_freezes_capture(tmp_path, monkeypatch):
    captures = tmp_path / "captures.jsonl"
    capture_line = json.dumps(
        {
            "request_id": "captured-form",
            "method": "POST",
            "path": "/search",
            "headers": {
                "content-type": "application/x-www-form-urlencoded",
                "cookie": "test-session-token",
            },
            "body_b64": base64.b64encode(b"q=O%27Reilly").decode("ascii"),
        }
    )
    captures.write_text(capture_line + "\n", encoding="utf-8")
    label = {"request_label": "benign", "label_source": "curated_case", "label_version": "test-v1"}
    cases = [
        {
            **label,
            "request_id": "captured-form",
            "capture_sha256": sha256(capture_line.encode("utf-8")).hexdigest(),
            "request": {"route": "/search"},
        },
        {
            **label,
            "request_id": "inline-json",
            "request": {
                "method": "POST",
                "route": "/search",
                "content_type": "application/json",
                "body": json.dumps({"filters": [{"name": "O'Reilly"}]}),
            },
        },
        {
            "request_id": "pending-query",
            "request": {"method": "GET", "route": "/search", "query": {"tag": ["books", "music"]}},
        },
    ]
    cases_file = tmp_path / "cases.jsonl"
    cases_file.write_text("".join(json.dumps(case) + "\n" for case in cases), encoding="utf-8")

    def fail_on_network(*args, **kwargs):
        raise AssertionError("request baseline attempted to connect to a server")

    monkeypatch.setattr("socket.socket.connect", fail_on_network)
    runner = CliRunner()
    archive = tmp_path / "archive"
    command = ["request-baseline", str(cases_file), str(archive), "--captures", str(captures)]
    result = runner.invoke(app, command)
    assert result.exit_code == 0, result.output
    report = json.loads(result.output)
    groups = report["detection_by_location"]
    assert groups["body-form"]["fp"] == groups["body-json"]["fp"] == 1
    assert groups["body-json"]["recall"] is None
    assert groups["query"]["excluded"]["pending_label"] == 1
    assert report["server"]["outcomes"]["unknown"] == 1
    assert report["server"]["outcomes"]["not_observed"] == 2
    assert json.loads(runner.invoke(app, ["evaluate", str(archive)]).output) == report

    archived = (archive / "samples.jsonl").read_text(encoding="utf-8")
    assert "test-session-token" not in archived
    assert "O'Reilly" not in archived

    changed = json.loads(capture_line)
    changed["method"] = "GET"
    captures.write_text(json.dumps(changed) + "\n", encoding="utf-8")
    new_archive = tmp_path / "new-archive"
    command[2] = str(new_archive)
    result = runner.invoke(app, command)
    assert result.exit_code != 0
    assert "does not match its frozen digest" in result.output
    assert not new_archive.exists()
