"""历史 campaign 重评估：按新基线与请求级成功口径重算样本和归档。

输入只读取原始网关记录 ``dataset/raw/requests.jsonl``、各靶场 general log、
``reports/campaigns/*.json`` 中保存的基线快照与配置；不修改原始记录和日志。
每轮重评估：
1. 用 campaign 归档里的 baseline_sql 构造干净的初始基线（拒绝操作符键与可疑 SQL）；
2. 在内存中按普通请求继续补全/合并端点正常 SQL 形状（不读取旧的全局基线文件）；
3. 调用 ``settle_campaign_record`` 重写样本与 campaign 指标；
4. 汇总本轮学到的全部基线，原子重建干净的 ``groundtruth/baselines.json``。
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
from datetime import datetime, timezone
from pathlib import Path

from groundtruth.collector import (
    CompositeLogProvider,
    GeneralLogProvider,
    JsonlQueryLogProvider,
    PostgresLogProvider,
)
from groundtruth.criteria import is_suspicious_sql, sanitize_baselines
from loop.automation import settle_campaign_record

ROOT = Path(__file__).resolve().parents[1]
TRUTH_LOGS = {
    "sqli-labs": "labs/sqli-labs/gt/general.log",
    "dvna": "labs/dvna/gt/general.log",
    "bwapp": "labs/bwapp/gt/general.log",
    "dvwa": "labs/dvwa/gt/general.log",
    "juice-shop": "labs/juice-shop/gt/queries.jsonl",
    "vulnado": "labs/vulnado/gt/postgres.log",
}


def _truth_provider(lab_id: str, root: str | Path | None = None):
    base = Path(root) if root is not None else ROOT
    if lab_id == "juice-shop":
        return JsonlQueryLogProvider(str(base / TRUTH_LOGS[lab_id]))
    if lab_id == "vulnado":
        return PostgresLogProvider(str(base / TRUTH_LOGS[lab_id]))
    if lab_id == "bwapp":
        return CompositeLogProvider(
            str(base / TRUTH_LOGS[lab_id]),
            jsonl_log_paths=[str(base / "labs/bwapp/gt/sqlite.jsonl")],
        )
    if lab_id in TRUTH_LOGS:
        return GeneralLogProvider(str(base / TRUTH_LOGS[lab_id]))
    raise ValueError(f"不支持重评估的靶场: {lab_id}")


def _seed_archived_baselines(provider, archived: list | None) -> int:
    if not isinstance(archived, list):
        return 0
    seeded = 0
    for item in archived:
        if not isinstance(item, dict):
            continue
        key = item.get("key")
        request_id = str(item.get("request_id") or "")
        raw_sql = item.get("baseline_sql")
        if not isinstance(key, str) or not isinstance(raw_sql, str) or not raw_sql.strip():
            continue
        sqls = [part.strip() for part in raw_sql.split(" ; ") if part.strip()]
        if not sqls or any(is_suspicious_sql(sql) for sql in sqls):
            continue
        merge = getattr(provider, "merge_baseline", None)
        if not callable(merge):
            continue
        if merge(key, request_id, sqls):
            seeded += 1
    return seeded


def _load_campaign_records(campaign_dir: Path, campaign_ids: set[str] | None) -> list[dict]:
    records: list[dict] = []
    for path in sorted(campaign_dir.glob("*.json")):
        if campaign_ids is not None and path.stem not in campaign_ids:
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(data, dict):
            records.append(data)
    records.sort(key=lambda item: str(item.get("started_at") or item.get("campaign_id") or ""))
    return records


def _campaign_summary(record: dict) -> dict:
    metrics = record.get("metrics") if isinstance(record.get("metrics"), dict) else {}
    detection = metrics.get("detection") if isinstance(metrics.get("detection"), dict) else {}
    evasion = metrics.get("evasion") if isinstance(metrics.get("evasion"), dict) else {}
    evaluation = (
        record.get("evaluation") if isinstance(record.get("evaluation"), dict) else {}
    )
    return {
        "campaign_id": record.get("campaign_id"),
        "lab_id": record.get("lab_id"),
        "stage": record.get("stage"),
        "records_captured": record.get("records_captured"),
        "samples": record.get("samples"),
        "benign": record.get("benign"),
        "payload_requests": record.get("payload_requests"),
        "successful_attempts": evasion.get("successful_attempts", 0),
        "successful_techniques": evasion.get("successful_techniques", 0),
        "detection": detection,
        "families": record.get("families") or {},
        "evaluation_state": evaluation.get("state"),
        "error": evaluation.get("error") or record.get("error") or "",
    }


def _backup_files(
    backup_dir: Path,
    *,
    raw_baseline: Path,
    campaign_dir: Path,
    samples_dir: Path,
    campaigns: list[dict],
) -> None:
    backup_dir.mkdir(parents=True, exist_ok=True)
    if raw_baseline.exists():
        destination = backup_dir / "baselines.json"
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(raw_baseline, destination)
    camp_backup = backup_dir / "campaigns"
    camp_backup.mkdir(parents=True, exist_ok=True)
    sample_backup = backup_dir / "samples"
    sample_backup.mkdir(parents=True, exist_ok=True)
    for record in campaigns:
        campaign_id = record.get("campaign_id")
        if not isinstance(campaign_id, str) or not campaign_id:
            continue
        source = campaign_dir / f"{campaign_id}.json"
        if source.exists():
            shutil.copy2(source, camp_backup / source.name)
        sample = samples_dir / f"{campaign_id}.jsonl"
        if sample.exists():
            shutil.copy2(sample, sample_backup / sample.name)


def run_reevaluation(
    campaign_ids: set[str] | None = None,
    *,
    raw_path: str | Path = "dataset/raw/requests.jsonl",
    campaign_dir: str | Path = "reports/campaigns",
    samples_dir: str | Path = "dataset/samples",
    baseline_path: str | Path = "groundtruth/baselines.json",
    backup_dir: str | Path | None = None,
    truth_root: str | Path | None = None,
) -> dict:
    raw_path = str(raw_path)
    campaign_dir = Path(campaign_dir)
    samples_dir = Path(samples_dir)
    baseline_path = Path(baseline_path)
    records = _load_campaign_records(campaign_dir, campaign_ids)
    if backup_dir:
        _backup_files(
            Path(backup_dir),
            raw_baseline=baseline_path,
            campaign_dir=campaign_dir,
            samples_dir=samples_dir,
            campaigns=records,
        )
    summaries: list[dict] = []
    aggregate_baselines: dict[str, dict] = {}
    for record in records:
        campaign_id = record.get("campaign_id")
        config = record.get("config") if isinstance(record.get("config"), dict) else {}
        lab_id = record.get("lab_id") or config.get("lab_id") or ""
        provider = _truth_provider(lab_id, truth_root)
        seeded = _seed_archived_baselines(provider, record.get("baselines"))
        updated = settle_campaign_record(
            record, provider=provider, record_path=raw_path,
        )
        for key, value in getattr(provider, "_baselines", {}).items():
            aggregate_baselines[key] = value
        summary = _campaign_summary(updated)
        summary["baseline_seeded"] = seeded
        summary["baselines_total"] = len(getattr(provider, "_baselines", {}))
        summaries.append(summary)
    clean_baselines = sanitize_baselines(aggregate_baselines)
    baseline_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = baseline_path.with_suffix(baseline_path.suffix + ".tmp")
    tmp.write_text(
        json.dumps(clean_baselines, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    os.replace(tmp, baseline_path)
    return {
        "reevaluated_at": datetime.now(timezone.utc).isoformat(),
        "campaigns": summaries,
        "baselines": len(clean_baselines),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="按新基线/成功口径重评估历史 campaign（只读原始记录与日志）")
    parser.add_argument("--campaign", action="append", dest="campaigns")
    parser.add_argument("--raw", default="dataset/raw/requests.jsonl")
    parser.add_argument("--campaign-dir", default="reports/campaigns")
    parser.add_argument("--samples", default="dataset/samples")
    parser.add_argument("--baselines", default="groundtruth/baselines.json")
    parser.add_argument("--backup-dir")
    parser.add_argument("--truth-root", help="靶场日志根目录（默认仓库根目录）")
    args = parser.parse_args(argv)
    result = run_reevaluation(
        set(args.campaigns) if args.campaigns else None,
        raw_path=args.raw,
        campaign_dir=args.campaign_dir,
        samples_dir=args.samples,
        baseline_path=args.baselines,
        backup_dir=args.backup_dir,
        truth_root=args.truth_root,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
