from __future__ import annotations

import json
from collections import Counter, defaultdict
from collections.abc import Iterable
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

SCHEMA_VERSION = 1
EVALUATOR_VERSION = "archive-v1"
LABELS = ("benign", "sqli")
LABEL_SOURCES = ("curated_case", "human_review")
OUTCOMES = ("success", "failure", "unknown", "not_observed")


def _object(value, field: str) -> dict:
    if not isinstance(value, dict):
        raise ValueError(f"{field} must be an object")
    return value


def _required_text(value, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a non-empty string")
    return value


def _choice(value, options: tuple[str, ...], field: str) -> str:
    if value not in options:
        raise ValueError(f"{field} must be one of {', '.join(options)}")
    return value


def _manifest(data: dict) -> dict:
    detector = _object(data.get("detector"), "detector")
    threshold = detector.get("threshold")
    if type(threshold) not in (int, float) or not 0 <= threshold <= 1:
        raise ValueError("detector.threshold must be a number between 0 and 1")
    baseline = data.get("baseline_version")
    if baseline is not None:
        _required_text(baseline, "baseline_version")
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "campaign_id": _required_text(data.get("campaign_id"), "campaign_id"),
        "source": _required_text(data.get("source"), "source"),
        "lab_id": _required_text(data.get("lab_id"), "lab_id"),
        "lab_profile": _required_text(data.get("lab_profile"), "lab_profile"),
        "gateway_mode": _choice(data.get("gateway_mode"), ("observe", "block", "offline"), "gateway_mode"),
        "detector": {
            "name": _required_text(detector.get("name"), "detector.name"),
            "version": _required_text(detector.get("version"), "detector.version"),
            "threshold": threshold,
        },
        "baseline_version": baseline,
    }
    if manifest["gateway_mode"] == "offline":
        datasets = [field for field in ("text_dataset", "request_dataset") if field in data]
        if len(datasets) != 1:
            raise ValueError("offline archives require one text_dataset or request_dataset")
        field = datasets[0]
        manifest[field] = _object(data[field], field)
    return manifest


def _request(data: dict) -> dict:
    context = {}
    if data.get("method") is not None:
        context["method"] = _required_text(data["method"], "request.method")
    if data.get("route") is not None:
        route = _required_text(data["route"], "request.route")
        if not route.startswith("/") or route.startswith("//") or any(c in route for c in "?#"):
            raise ValueError("request.route must be a path template without a host, query or fragment")
        context["route"] = route
    if "locations" in data:
        locations = data["locations"]
        if not isinstance(locations, list) or any(
            location not in ("query", "body-form", "body-json", "header") for location in locations
        ):
            raise ValueError("request.locations must list supported input locations")
        context["locations"] = sorted(set(locations))
    return context


def _prediction(data: dict, detector: dict) -> dict:
    for field in ("name", "version"):
        if data.get(field) not in (None, detector[field]):
            raise ValueError(f"prediction.{field} conflicts with the archive detector")
    label = data.get("label")
    error = data.get("error")
    if label is not None:
        _choice(label, LABELS, "prediction.label")
    if error is not None:
        _choice(error, ("timeout", "unavailable", "invalid_response"), "prediction.error")
        if label is not None:
            raise ValueError("prediction cannot contain both label and error")
    result = {"label": label, "error": error}
    for field, upper_bound in (("score", 1), ("latency_ms", float("inf"))):
        value = data.get(field)
        if value is None:
            continue
        if type(value) not in (int, float) or not 0 <= value <= upper_bound or value == float("inf"):
            raise ValueError(f"prediction.{field} is outside its valid range")
        result[field] = value
    return result


def _sample(data: dict, manifest: dict) -> dict:
    request_id = _required_text(data.get("request_id"), "request_id")
    for field, manifest_field in (("campaign_id", "campaign_id"), ("lab_id", "lab_id"), ("lab", "lab_id")):
        if data.get(field) not in (None, "", manifest[manifest_field]):
            raise ValueError(f"{field} conflicts with the archive manifest")

    label = _choice(data.get("request_label", "unknown"), LABELS + ("unknown",), "request_label")
    source = data.get("label_source")
    label_version = data.get("label_version")
    # Legacy inferred labels never become independent ground truth.
    label_sources = LABEL_SOURCES
    if manifest["gateway_mode"] == "offline":
        label_sources += ("dataset_annotation",)
    if label == "unknown" or source not in label_sources or not label_version:
        label, source, label_version = "unknown", None, None
    else:
        _required_text(label_version, "label_version")

    action = _choice(
        data.get("gateway_action", "unknown"),
        ("forwarded", "blocked", "forward_error", "unknown"),
        "gateway_action",
    )
    default_outcome = "not_observed" if action == "blocked" else "unknown"
    outcome = _choice(data.get("server_outcome", default_outcome), OUTCOMES, "server_outcome")
    evidence = data.get("evidence_ref")
    if evidence is not None or outcome in ("success", "failure"):
        _required_text(evidence, "evidence_ref")
    if action == "blocked" and outcome != "not_observed":
        raise ValueError("blocked requests must have server_outcome=not_observed")
    if outcome in ("success", "failure") and action != "forwarded":
        raise ValueError("a confirmed server outcome requires gateway_action=forwarded")

    return {
        "request_id": request_id,
        "request": _request(_object(data.get("request", {}), "request")),
        "request_label": label,
        "label_source": source,
        "label_version": label_version,
        "prediction": _prediction(
            _object(data.get("prediction", {}), "prediction"), manifest["detector"]
        ),
        "gateway_action": action,
        "server_outcome": outcome,
        "evidence_ref": evidence,
    }


def _read_samples(content: bytes, manifest: dict) -> list[dict]:
    def rows():
        for number, line in enumerate(content.decode("utf-8-sig").split("\n"), start=1):
            if line.strip():
                try:
                    yield number, json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ValueError(f"samples line {number}: {exc}") from exc

    return _validate_samples(rows(), manifest)


def _validate_samples(rows: Iterable[tuple[int, dict]], manifest: dict) -> list[dict]:
    samples: list[dict] = []
    request_ids: set[str] = set()
    for number, data in rows:
        try:
            sample = _sample(_object(data, "sample"), manifest)
            request_id = sample["request_id"]
            if request_id in request_ids:
                raise ValueError(f"duplicate request_id {request_id!r}")
        except ValueError as exc:
            raise ValueError(f"samples line {number}: {exc}") from exc
        request_ids.add(request_id)
        samples.append(sample)
    if not samples:
        raise ValueError("the archive must contain at least one sample")
    return samples


def create_archive(metadata_path: Path, samples_path: Path, destination: Path) -> dict:
    """Publish a validated, local evaluation archive as a new directory."""
    metadata = _object(json.loads(metadata_path.read_text(encoding="utf-8-sig")), "metadata")
    manifest = _manifest(metadata)
    samples = _read_samples(samples_path.read_bytes(), manifest)
    return _publish_archive(manifest, samples, destination)


def archive_offline_evaluation(metadata: dict, rows: Iterable[dict], destination: Path) -> dict:
    manifest = _manifest(metadata)
    samples = _validate_samples(enumerate(rows, start=1), manifest)
    return _publish_archive(manifest, samples, destination, save_report=True)


def _publish_archive(
    manifest: dict, samples: list[dict], destination: Path, *, save_report: bool = False
) -> dict:
    if destination.exists():
        raise FileExistsError(f"archive already exists: {destination}")
    content = "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in samples).encode("utf-8")
    manifest["samples_sha256"] = sha256(content).hexdigest()

    destination.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=destination.parent) as workdir:
        staged = Path(workdir) / "archive"
        staged.mkdir()
        (staged / "samples.jsonl").write_bytes(content)
        (staged / "manifest.json").write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        if save_report:
            report = evaluate_archive(staged)
            (staged / "report.json").write_text(
                json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
            )
        if destination.exists():
            raise FileExistsError(f"archive already exists: {destination}")
        staged.rename(destination)
    return report if save_report else manifest


def _ratio(numerator: int, denominator: int) -> float | None:
    return round(numerator / denominator, 4) if denominator else None


def detection_report(samples: list[dict]) -> dict:
    """Score normalized, independently labeled rows only, including coverage."""
    counts = Counter((sample["request_label"], sample["prediction"]["label"]) for sample in samples)
    tp, fn = counts["sqli", "sqli"], counts["sqli", "benign"]
    fp, tn = counts["benign", "sqli"], counts["benign", "benign"]
    total = tp + fp + tn + fn
    positive_failures = counts["sqli", None]
    negative_failures = counts["benign", None]
    known = total + positive_failures + negative_failures
    return {
        "total": total,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "recall": _ratio(tp, tp + fn),
        "precision": _ratio(tp, tp + fp),
        "fpr": _ratio(fp, fp + tn),
        "accuracy": _ratio(tp + tn, total),
        "end_to_end_detection_rate": _ratio(tp, tp + fn + positive_failures),
        "valid_prediction_coverage": _ratio(total, known),
        "known_labels": known,
        "excluded": {
            "pending_label": len(samples) - known,
            "missing_or_failed_prediction": positive_failures + negative_failures,
        },
        "missing_or_failed_positive_predictions": positive_failures,
        "missing_or_failed_negative_predictions": negative_failures,
    }


def _server_report(samples: list[dict]) -> dict:
    overall = Counter(sample["server_outcome"] for sample in samples)
    sqli = Counter(sample["server_outcome"] for sample in samples if sample["request_label"] == "sqli")
    confirmed = sqli["success"] + sqli["failure"]
    return {
        "outcomes": {outcome: overall[outcome] for outcome in OUTCOMES},
        "sqli_outcomes": {outcome: sqli[outcome] for outcome in OUTCOMES},
        "sqli_confirmed": confirmed,
        "sqli_success_rate": _ratio(sqli["success"], confirmed),
    }


def _detection_by_location(samples: list[dict]) -> dict:
    groups = defaultdict(list)
    for sample in samples:
        for location in sample["request"].get("locations") or ["no_candidates"]:
            groups[location].append(sample)
    return {location: detection_report(rows) for location, rows in sorted(groups.items())}


def read_archive(directory: Path) -> tuple[dict, list[dict], str]:
    """Validate the manifest and content digest before using a frozen archive."""
    manifest_bytes = (directory / "manifest.json").read_bytes()
    data = _object(json.loads(manifest_bytes.decode("utf-8-sig")), "manifest")
    if type(data.get("schema_version")) is not int or data["schema_version"] != SCHEMA_VERSION:
        raise ValueError(f"unsupported archive schema_version: {data.get('schema_version')!r}")
    manifest = _manifest(data)
    content = (directory / "samples.jsonl").read_bytes()
    digest = sha256(content).hexdigest()
    if data.get("samples_sha256") != digest:
        raise ValueError("samples.jsonl does not match manifest samples_sha256")
    manifest["samples_sha256"] = digest
    samples = _read_samples(content, manifest)
    return manifest, samples, sha256(manifest_bytes).hexdigest()


def evaluate_archive(directory: Path) -> dict:
    manifest, samples, manifest_digest = read_archive(directory)
    errors = Counter(
        sample["prediction"]["error"] or "missing"
        for sample in samples
        if sample["prediction"]["label"] is None
    )
    report = {
        "evaluation_id": EVALUATOR_VERSION + "-" + manifest_digest,
        "evaluator_version": EVALUATOR_VERSION,
        "archive": manifest,
        "samples": len(samples),
        "detection": detection_report(samples),
        "prediction_errors": dict(sorted(errors.items())),
        "server": _server_report(samples),
    }
    if "request_dataset" in manifest:
        report["detection_by_location"] = _detection_by_location(samples)
    return report
