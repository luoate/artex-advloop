"""Versioned offline references, evaluation inputs and immutable detector runs."""

from __future__ import annotations

import json
import math
import re
import sqlite3
from collections import Counter, defaultdict
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path

from loop.archive import LABELS, detection_report, read_archive

SPLITS = ("train", "validation", "evaluation")
ERRORS = ("timeout", "unavailable", "invalid_response")
BASELINES = ("http-baseline-rules-v0", "text-baseline-rules-v0")
METRICS = ("recall", "precision", "fpr", "valid_prediction_coverage", "end_to_end_detection_rate", "p95_ms")


class VersionConflict(ValueError):
    pass


def _encode(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def _read(content: bytes, digest: str) -> dict:
    if sha256(content).hexdigest() != digest:
        raise ValueError("快照摘要校验失败")
    return json.loads(content)


def _token(value, field: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}", value):
        raise ValueError(f"{field} 需要 1 到 100 个字母、数字、点、横线或下划线")
    return value


def _number(value, maximum: float, field: str) -> float:
    if type(value) not in (float, int) or not 0 <= value <= maximum:
        raise ValueError(f"{field} 超出有效范围")
    return float(value)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@contextmanager
def _database(root: Path, *, write: bool = False):
    file = root / "dataset" / "versions" / "registry.sqlite3"
    if not write and not file.exists():
        raise LookupError("暂无已冻结的数据集")
    if write:
        file.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(file, timeout=15)) as db, db:
        db.row_factory = sqlite3.Row
        if write:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS datasets(
                    version TEXT PRIMARY KEY, digest TEXT NOT NULL, metadata TEXT NOT NULL, document BLOB NOT NULL
                );
                CREATE TABLE IF NOT EXISTS assignments(
                    identity TEXT PRIMARY KEY, split TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS runs(
                    id INTEGER PRIMARY KEY, dataset TEXT NOT NULL, detector TEXT NOT NULL,
                    summary TEXT NOT NULL, digest TEXT NOT NULL, predictions BLOB NOT NULL,
                    UNIQUE(dataset, detector)
                );
            """)
            db.execute("BEGIN IMMEDIATE")
        yield db


def _dataset(db, version: str) -> tuple[dict, dict]:
    row = db.execute("SELECT * FROM datasets WHERE version=?", (version,)).fetchone()
    if not row:
        raise LookupError("未找到冻结版本")
    doc = _read(row["document"], row["digest"])
    meta = json.loads(row["metadata"])
    if meta["dataset_digest"] != row["digest"] or doc["dataset_version"] != version:
        raise ValueError("清单与数据集不一致")
    return doc, meta


def _freeze(db, version: str, feature: str, environment: str, records: list[dict], *,
            provenance: str, excluded: int = 0) -> dict:
    _token(version, "数据集版本")
    _token(feature, "特征版本")
    _token(environment, "评估环境")
    if db.execute("SELECT 1 FROM datasets WHERE version=?", (version,)).fetchone():
        raise VersionConflict("该版本已经冻结，请使用新版本号")
    if not records:
        raise ValueError("没有已独立标注且标识唯一的记录")
    ids = set()
    assignments = {}
    for row in records:
        rid = _token(row["request_id"], "请求 ID")
        if rid in ids:
            raise ValueError("数据集存在重复请求 ID")
        ids.add(rid)
        split = row["split"]
        if split not in SPLITS or row["request_label"] not in LABELS:
            raise ValueError("切分或独立标签无效")
        identities = ["group:" + row["group"], "campaign:" + row["campaign_id"], "request:" + rid]
        if row.get("source_digest"):
            identities.append("source:" + row["source_digest"])
        for identity in identities:
            if assignments.setdefault(identity, split) != split:
                raise VersionConflict("同一来源组或轮次不能跨集合")
    db.execute("CREATE TEMP TABLE proposed(identity TEXT PRIMARY KEY, split TEXT NOT NULL)")
    db.executemany("INSERT INTO proposed VALUES (?,?)", assignments.items())
    if db.execute("""SELECT 1 FROM proposed JOIN assignments USING(identity)
                     WHERE proposed.split != assignments.split LIMIT 1""").fetchone():
        raise VersionConflict("该来源组、轮次或请求已用于其他切分，请保持原有归属")
    db.execute("INSERT OR IGNORE INTO assignments SELECT * FROM proposed")
    records = sorted(records, key=lambda row: row["request_id"])
    doc = {"schema_version": 1, "dataset_version": version, "feature_version": feature,
           "environment": environment, "provenance": provenance, "records": records}
    content = _encode(doc)
    counts = Counter(r["split"] for r in records)
    positives = sum(r["request_label"] == "sqli" and r["split"] == "evaluation" for r in records)
    meta = {k: v for k, v in doc.items() if k != "records"}
    meta.update(dataset_digest=sha256(content).hexdigest(), created_at=_now(),
                counts={k: counts[k] for k in SPLITS}, excluded=excluded,
                positives=positives, negatives=counts["evaluation"] - positives,
                groups=len({r["group"] for r in records}))
    db.execute("INSERT INTO datasets VALUES (?,?,?,?)",
               (version, meta["dataset_digest"], json.dumps(meta), content))
    return meta


def freeze_reviews(root: Path, version: str, feature: str, environment: str, partitions: list[dict]) -> dict:
    if version in BASELINES:
        raise VersionConflict("该版本名预留给已有基准")
    records = []
    excluded = 0
    seen = set()
    seen_sources = {}
    for part in partitions:
        cid, split = part["campaign_id"], part["split"]
        if cid in seen:
            raise VersionConflict("同一轮次只能选择一次")
        seen.add(cid)
        group = _token(part["group"], "来源组")
        valid = [row for row in part["rows"] if row["identifiable"] and row["request_label"] in LABELS]
        if not valid:
            raise ValueError(f"{cid} 尚无标识唯一的独立标注，请先复核")
        excluded += len(part["rows"]) - len(valid)
        for row in valid:
            digest = row["_source_digest"]
            if digest:
                previous = seen_sources.get(digest)
                if previous is not None:
                    if previous != row["request_label"]:
                        raise VersionConflict("相同请求内容存在冲突的独立标签")
                    excluded += 1
                    continue
                seen_sources[digest] = row["request_label"]
            records.append({
                "campaign_id": cid, "group": group, "split": split, "lab_id": part["lab_id"],
                "request_id": row["request_id"], "request_label": row["request_label"],
                "label_source": row["label_source"], "label_version": row["label_version"],
                "source_digest": row["_source_digest"],
            })
    for split in SPLITS:
        rows = [row for row in records if row["split"] == split]
        if not rows:
            raise ValueError(f"数据集必须包含 {split} 集")
        if {row["request_label"] for row in rows} != set(LABELS):
            raise ValueError(f"{split} 集需要同时包含 SQLi 与正常请求")
    with _database(root, write=True) as db:
        return _freeze(db, version, feature, environment, records, provenance="reviewed", excluded=excluded)


def list_datasets(root: Path) -> list[dict]:
    if not (root / "dataset" / "versions" / "registry.sqlite3").exists():
        return []
    with _database(root) as db:
        return [json.loads(row[0]) for row in db.execute("SELECT metadata FROM datasets ORDER BY rowid DESC")]


def training_input(root: Path, version: str, config: str) -> dict:
    with _database(root) as db:
        doc, meta = _dataset(db, version)
    result = {k: meta[k] for k in ("dataset_version", "dataset_digest", "feature_version")}
    result.update(training_config_ref=_token(config, "训练配置编号"), schema_version=1,
                  label_definition={"benign": "正常请求", "sqli": "SQLi 请求"})
    for split in ("train", "validation"):
        rows = [r for r in doc["records"] if r["split"] == split]
        if not rows:
            raise ValueError("训练交接需要训练、验证两组独立来源")
        result[split] = rows
    return result


def _binding(meta: dict) -> dict:
    return {key: meta[key] for key in ("dataset_version", "dataset_digest", "feature_version", "environment")}


def _test_rows(doc: dict) -> list[dict]:
    rows = [row for row in doc["records"] if row["split"] == "evaluation"]
    if not rows:
        raise ValueError("该版本没有评估切分")
    return rows


def prediction_template(root: Path, version: str) -> dict:
    with _database(root) as db:
        doc, meta = _dataset(db, version)
    return {**_binding(meta), "detector": {"name": "", "version": "", "threshold": 0.5},
            "predictions": [{"request_id": row["request_id"], "score": None} for row in _test_rows(doc)]}


def _predictions(rows: list[dict], submitted, threshold: float) -> dict:
    if not isinstance(submitted, list) or len(submitted) != len(rows):
        raise ValueError("需逐条提供评估结果，未返回判定的记录请显式填写 error")
    allowed = {row["request_id"] for row in rows}
    results = {}
    for item in submitted:
        if not isinstance(item, dict) or set(item) - {"request_id", "label", "score", "latency_ms", "error"}:
            raise ValueError("判定记录含未知字段")
        rid = _token(item.get("request_id"), "请求 ID")
        if rid not in allowed or rid in results:
            raise ValueError("请求 ID 重复或不属于该冻结评估集")
        error = item.get("error")
        latency = item.get("latency_ms")
        if latency is not None:
            latency = _number(latency, 86_400_000, "latency_ms")
        if error is not None:
            if error not in ERRORS or item.get("score") is not None or item.get("label") is not None:
                raise ValueError("失败记录须仅提供有效的 error 和可选耗时")
            score = label = None
        else:
            score = _number(item.get("score"), 1, "score")
            label = "sqli" if score >= threshold else "benign"
            if item.get("label", label) != label:
                raise ValueError("判定与声明的分数阈值不一致")
        results[rid] = dict(label=label, error=error, score=score, latency_ms=latency)
    return results


def _record(db, doc: dict, meta: dict, data: dict) -> dict:
    if not isinstance(data, dict) or any(data.get(k) != v for k, v in _binding(meta).items()):
        raise ValueError("数据集版本、摘要、特征版本或环境不匹配")
    detector = data.get("detector")
    if not isinstance(detector, dict):
        raise ValueError("缺少检测器元信息")
    info = {"name": _token(detector.get("name"), "检测器名称"),
            "version": _token(detector.get("version"), "检测器版本"),
            "threshold": _number(detector.get("threshold"), 1, "threshold")}
    for key in ("artifact_ref", "training_config_ref", "training_dataset_version"):
        if key in detector:
            info[key] = _token(detector[key], key)
    if "training_dataset_version" in info:
        train, _ = _dataset(db, info["training_dataset_version"])
        if train["feature_version"] != doc["feature_version"] or not any(r["split"] == "train" for r in train["records"]):
            raise ValueError("训练集没有训练切分或特征版本不兼容")
    rows = _test_rows(doc)
    predictions = _predictions(rows, data.get("predictions"), info["threshold"])
    items = []
    groups = defaultdict(list)
    for row in rows:
        item = {"request_label": row["request_label"], "prediction": predictions[row["request_id"]]}
        items.append(item)
        groups[row["lab_id"]].append(item)
    metrics = detection_report(items)
    times = sorted(p["latency_ms"] for p in predictions.values() if p["latency_ms"] is not None)
    metrics.update(p95_ms=times[math.ceil(0.95 * len(times)) - 1] if times else None, measured=len(times))
    errors = Counter(p["error"] for p in predictions.values() if p["error"])
    summary = {**_binding(meta), "detector": info, "recorded_at": _now(), "metrics": metrics,
               "errors": dict(errors), "by_lab": {k: detection_report(v) for k, v in groups.items()}}
    payload = _encode(predictions)
    identity = json.dumps([info["name"], info["version"], info["threshold"]])
    try:
        inserted = db.execute("INSERT INTO runs(dataset,detector,summary,digest,predictions) VALUES(?,?,?,?,?)",
                              (meta["dataset_version"], identity, json.dumps(summary), sha256(payload).hexdigest(), payload))
    except sqlite3.IntegrityError as exc:
        raise VersionConflict("本数据集下已有相同检测器、版本及阈值的结果") from exc
    return {"id": inserted.lastrowid, **summary}


def record_predictions(root: Path, version: str, data: dict) -> dict:
    with _database(root, write=True) as db:
        doc, meta = _dataset(db, version)
        return _record(db, doc, meta, data)


def register_baseline(root: Path, version: str) -> dict:
    if version not in BASELINES:
        raise ValueError("未知基准")
    manifest, samples, manifest_digest = read_archive(root / "dataset" / "samples" / version)
    if manifest["gateway_mode"] != "offline" or manifest["detector"]["name"] != "rules":
        raise ValueError("需要离线规则基准")
    samples_meta = manifest.get("request_dataset") or manifest["text_dataset"]
    records = [
        {"request_id": row["request_id"], "label_source": row["label_source"],
         "request_label": row["request_label"], "label_version": row["label_version"],
         "campaign_id": manifest["campaign_id"], "lab_id": manifest["lab_id"],
         "split": "evaluation", "group": manifest["campaign_id"], "source_digest": manifest_digest}
        for row in samples
    ]
    with _database(root, write=True) as db:
        meta = _freeze(db, version, manifest["lab_profile"], "offline-v1", records,
                       provenance=samples_meta.get("evaluation_status", "unverified"))
        doc, _ = _dataset(db, version)
        _record(db, doc, meta, {
            **_binding(meta), "detector": manifest["detector"],
            "predictions": [{"request_id": s["request_id"], **s["prediction"]} for s in samples],
        })
        return meta


def bootstrap_baselines(root: Path) -> list[dict]:
    """Import the two checked-in offline archives as immutable evaluation sets."""
    existing = {item["dataset_version"] for item in list_datasets(root)}
    result = []
    for version in BASELINES:
        if version not in existing:
            try:
                register_baseline(root, version)
            except VersionConflict:
                pass
    with _database(root) as db:
        for row in db.execute("SELECT metadata FROM datasets ORDER BY rowid DESC"):
            meta = json.loads(row[0])
            meta["runs"] = history(root, meta["dataset_version"])
            result.append(meta)
    return result


def dataset_detail(root: Path, version: str) -> dict:
    with _database(root) as db:
        _, meta = _dataset(db, version)
    meta["runs"] = history(root, version)
    return meta


def history(root: Path, version: str) -> list[dict]:
    with _database(root) as db:
        return [{"id": row["id"], **json.loads(row["summary"])}
                for row in db.execute("SELECT id,summary FROM runs WHERE dataset=? ORDER BY id", (version,))]


def compare(root: Path, version: str, left: int, right: int) -> dict:
    if left == right:
        raise ValueError("请选择两个不同的结果")
    with _database(root) as db:
        doc, meta = _dataset(db, version)
        runs = []
        for key in (left, right):
            row = db.execute("SELECT * FROM runs WHERE dataset=? AND id=?", (version, key)).fetchone()
            if not row:
                raise ValueError("仅允许对比同一冻结版本下的结果")
            summary = json.loads(row["summary"])
            if any(summary.get(k) != v for k, v in _binding(meta).items()):
                raise ValueError("评估条件不一致")
            runs.append((summary["metrics"], _read(row["predictions"], row["digest"])))
    (a, old), (b, new) = runs
    changes = Counter()
    for row in _test_rows(doc):
        key = row["request_id"]
        x, y = old[key]["label"], new[key]["label"]
        if x is None or y is None:
            changes["both_missing" if x == y else "lost" if y is None else "recovered"] += 1
        elif x != y:
            changes["improved" if y == row["request_label"] else "regressed"] += 1
        else:
            changes["unchanged"] += 1
    delta = {k: round(b[k] - a[k], 6) if a[k] is not None and b[k] is not None else None for k in METRICS}
    return {"dataset_digest": meta["dataset_digest"], "left": left, "right": right,
            "delta": delta, "changes": dict(changes)}


def comparison_rows(root: Path, version: str, left: int, right: int, *,
                    offset: int = 0, limit: int = 50, changes_only: bool = True) -> dict:
    with _database(root) as db:
        doc, meta = _dataset(db, version)
        runs = []
        for run_id in (left, right):
            item = db.execute("SELECT * FROM runs WHERE dataset=? AND id=?", (version, run_id)).fetchone()
            if not item:
                raise ValueError("仅允许对比同一冻结版本下的结果")
            summary = json.loads(item["summary"])
            if any(summary.get(k) != v for k, v in _binding(meta).items()):
                raise ValueError("评估条件不一致")
            runs.append(_read(item["predictions"], item["digest"]))
    output = []
    for row in _test_rows(doc):
        rid = row["request_id"]
        old, new = runs[0][rid], runs[1][rid]
        if old["label"] == new["label"]:
            status = "unchanged"
        elif old["label"] is None:
            status = "recovered" if new["label"] is not None else "both_missing"
        elif new["label"] is None:
            status = "lost"
        else:
            status = "improved" if new["label"] == row["request_label"] else "regressed"
        if changes_only and status == "unchanged":
            continue
        output.append({"request_id": rid, "truth": row["request_label"], "left": old["label"],
                       "right": new["label"], "change": status})
    start = max(0, offset)
    limit = max(1, min(200, limit))
    return {"dataset_version": version, "left": left, "right": right, "total": len(output),
            "offset": start, "limit": limit, "items": output[start:start + limit]}
