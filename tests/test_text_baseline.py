from __future__ import annotations

import csv
import json
from hashlib import sha256

from typer.testing import CliRunner

from loop.cli import app


def test_text_baseline_scores_csv_and_seals_offline_report(tmp_path, monkeypatch):
    dataset = tmp_path / "samples.csv"
    with dataset.open("w", encoding="utf-8", newline="") as handle:
        csv.writer(handle).writerows(
            [
                ("source", "text", "label"),
                ("valid", "O'Reilly", "0"),
                ("valid", " O'Reilly ", "0"),
                ("reviewed", "multiline\nfixture", "1"),
                ("train_dataset_valid.json", "training example", "0"),
                ("valid", " training example ", "0"),
            ]
        )

    def fail_on_network(*args, **kwargs):
        raise AssertionError("text baseline attempted to connect to a server")

    monkeypatch.setattr("socket.socket.connect", fail_on_network)
    runner = CliRunner()
    archive = tmp_path / "archive"
    result = runner.invoke(app, ["text-baseline", str(dataset), str(archive)])
    assert result.exit_code == 0, result.output
    report = json.loads(result.output)
    metadata = report["archive"]["text_dataset"]
    assert metadata["sha256"] == sha256(dataset.read_bytes()).hexdigest()
    assert metadata["counts"] == {
        "input": 5, "excluded_training_source_or_duplicate": 2, "duplicates": 1, "evaluated": 2,
    }
    # The real rules flag an ordinary apostrophe at the default threshold.
    assert report["detection"]["fp"] == 1
    assert report["detection"]["fn"] == 1
    assert report["detection"]["excluded"]["pending_label"] == 0
    assert report["server"]["outcomes"]["not_observed"] == 2
    assert report["server"]["sqli_success_rate"] is None
    assert json.loads((archive / "report.json").read_text(encoding="utf-8")) == report
    assert json.loads(runner.invoke(app, ["evaluate", str(archive)]).output) == report

    samples_bytes = (archive / "samples.jsonl").read_bytes()
    assert b"O'Reilly" not in samples_bytes
    assert b"multiline" not in samples_bytes
    ids = [json.loads(line)["request_id"] for line in samples_bytes.splitlines()]
    assert ids == ["csv-00000001", "csv-00000003"]


def test_text_baseline_rejects_conflicting_labels(tmp_path):
    dataset = tmp_path / "samples.csv"
    dataset.write_text("source,text,label\nsource-a,example,0\nsource-b,example,1\n", encoding="utf-8")
    archive = tmp_path / "archive"
    result = CliRunner().invoke(app, ["text-baseline", str(dataset), str(archive)])
    assert result.exit_code != 0
    assert "conflicting labels in CSV records 1 and 2" in result.output
    assert not archive.exists()
