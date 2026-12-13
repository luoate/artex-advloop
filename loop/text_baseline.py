from __future__ import annotations

import csv
import io
from collections.abc import Iterator
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

from gateway.detector.rules_v0 import RulesDetector
from gateway.normalize import normalize_request
from loop.archive import archive_offline_evaluation

CSV_LABELS = {"0": "benign", "1": "sqli"}
ROUTE = "/text-benchmark"


@dataclass(frozen=True, slots=True)
class CorpusRow:
    number: int
    source: str
    text: str
    label: str


def _read_corpus(content: bytes) -> list[CorpusRow]:
    reader = csv.DictReader(io.StringIO(content.decode("utf-8-sig"), newline=""), strict=True)
    try:
        fields = reader.fieldnames or []
        if len(set(fields)) != len(fields) or not {"source", "text", "label"}.issubset(fields):
            raise ValueError("CSV must have unique columns including source, text, and label")
        rows = []
        for number, row in enumerate(reader, start=1):
            if None in row or any(value is None for value in row.values()):
                raise ValueError(f"invalid field count in CSV record {number}")
            label = CSV_LABELS.get(row["label"].strip())
            if label is None or not row["source"].strip() or not row["text"].strip():
                raise ValueError(f"CSV record {number} requires source, text and a label of 0 or 1")
            rows.append(CorpusRow(number, row["source"], row["text"], label))
    except csv.Error as exc:
        raise ValueError(f"invalid CSV near line {reader.line_num}: {exc}") from exc
    return rows


def _select(rows: list[CorpusRow]) -> tuple[list[CorpusRow], dict]:
    training_texts = {row.text.strip() for row in rows if "train_dataset" in row.source.casefold()}
    selected: dict[str, CorpusRow] = {}
    counts = {"input": len(rows), "excluded_training_source_or_duplicate": 0, "duplicates": 0}
    for row in rows:
        key = row.text.strip()
        if key in training_texts:
            counts["excluded_training_source_or_duplicate"] += 1
            continue
        if key in selected:
            first = selected[key]
            if row.label != first.label:
                raise ValueError(f"conflicting labels in CSV records {first.number} and {row.number}")
            counts["duplicates"] += 1
            continue
        selected[key] = row
    counts["evaluated"] = len(selected)
    return list(selected.values()), counts


def _score(
    rows: list[CorpusRow], detector: RulesDetector, campaign_id: str, digest: str
) -> Iterator[dict]:
    for row in rows:
        request_id = f"csv-{row.number:08d}"
        request = normalize_request(
            request_id=request_id,
            campaign_id=campaign_id,
            lab_id="offline-text",
            method="GET",
            host="",
            path=ROUTE,
            query={"text": [row.text]},
            headers={},
            body=b"",
            client_ip="",
            timestamp="",
        )
        result = detector.detect(request)
        yield {
            "request_id": request_id,
            "request": {"method": request.method, "route": ROUTE},
            "request_label": row.label,
            "label_source": "dataset_annotation",
            "label_version": f"csv-sha256:{digest}",
            "prediction": {"label": result.label, "score": result.score},
            "server_outcome": "not_observed",
        }


def run_text_baseline(csv_path: Path, destination: Path) -> dict:
    if destination.exists():
        raise FileExistsError(f"archive already exists: {destination}")
    content = csv_path.read_bytes()
    digest = sha256(content).hexdigest()
    selected, counts = _select(_read_corpus(content))
    detector = RulesDetector()
    campaign_id = f"text-rules-{detector.version}-{digest[:12]}"
    metadata = {
        "campaign_id": campaign_id,
        "source": "labeled-csv",
        "lab_id": "offline-text",
        "lab_profile": "single-query-value-v1",
        "gateway_mode": "offline",
        "detector": {"name": detector.name, "version": detector.version, "threshold": detector.threshold},
        "baseline_version": None,
        "text_dataset": {
            "file": csv_path.name,
            "sha256": digest,
            "evaluation_status": "provisional_usage_history_unverified",
            "selection_policy": "exclude-train-sources-and-trimmed-duplicates-v1",
            "counts": counts,
        },
    }
    return archive_offline_evaluation(metadata, _score(selected, detector, campaign_id, digest), destination)
