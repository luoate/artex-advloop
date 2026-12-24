"""历史 campaign 重评估：按新基线、攻击类型与请求级成功口径重算样本和归档。

输入只读取原始网关记录 ``dataset/raw/requests.jsonl``、各靶场真值日志、
``reports/campaigns/*.json`` 中保存的基线快照与配置；不修改原始记录和日志。
每轮重评估：
1. 按 campaign 的攻击类型构造对应真值提供器；
2. 用归档中的 ``baseline_sql``（SQLi）或 ``baseline_text``（响应基线类型）
   在内存中恢复干净初始基线；
3. 调用 ``settle_campaign_record`` 重写样本与 campaign 指标；
4. 按攻击类型分区汇总本轮学到的基线，原子更新 ``groundtruth/baselines.json``。
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
from datetime import datetime, timezone
from pathlib import Path

from groundtruth.attack_types import (
    DEFAULT_ATTACK_TYPE,
    get_attack_type,
    normalize_attack_type,
)
from groundtruth.baseline_store import BaselineStore
from groundtruth.criteria import is_suspicious_sql
from groundtruth.truth_verifiers import create_truth_provider
from loop.automation import settle_campaign_record

ROOT = Path(__file__).resolve().parents[1]


def _record_attack_type(record: dict) -> str:
    config = record.get("config") if isinstance(record.get("config"), dict) else {}
    raw = config.get("attack_type") or record.get("attack_type")
    return normalize_attack_type(raw, default=DEFAULT_ATTACK_TYPE)


def _manifest_profile(base: Path, lab_id: str, attack_type: str) -> dict:
    path = base / "labs" / lab_id / "profile.json"
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        manifest = {}
    sections = manifest.get("attack_types") if isinstance(manifest, dict) else {}
    section = sections.get(attack_type) if isinstance(sections, dict) else None
    if not isinstance(section, dict):
        raise ValueError(f"不支持重评估的靶场: {lab_id} ({attack_type})")
    profile = dict(section)
    truth = manifest.get("truth") if isinstance(manifest.get("truth"), dict) else {}
    if not profile.get("truth_log") and truth.get("path"):
        profile["truth_log"] = truth.get("path")
    profile["truth"] = truth
    profile["attack_type"] = attack_type
    profile.setdefault("truth_verifier", get_attack_type(attack_type).truth_verifier)
    return profile


def _truth_provider(lab_id: str, root: str | Path | None = None,
                    attack_type: str = DEFAULT_ATTACK_TYPE):
    base = Path(root) if root is not None else ROOT
    profile = _manifest_profile(base, lab_id, attack_type)
    return create_truth_provider(
        lab_id,
        profile,
        "",
        attack_type=attack_type,
        root=base,
        default_log="",
    )


def _seed_archived_baselines(provider, archived: list | None) -> int:
    if not isinstance(archived, list):
        return 0
    seeded = 0
    for item in archived:
        if not isinstance(item, dict):
            continue
        key = item.get("key")
        request_id = str(item.get("request_id") or "")
        if not isinstance(key, str) or not key:
            continue
        raw_sql = item.get("baseline_sql")
        if isinstance(raw_sql, str) and raw_sql.strip():
            sqls = [part.strip() for part in raw_sql.split(" ; ") if part.strip()]
            merge = getattr(provider, "merge_baseline", None)
            if (sqls and not any(is_suspicious_sql(sql) for sql in sqls)
                    and callable(merge) and merge(key, request_id, sqls)):
                seeded += 1
                continue
        baseline_text = item.get("baseline_text")
        capture_response = getattr(provider, "capture_baseline_response", None)
        if isinstance(baseline_text, str) and baseline_text and callable(capture_response):
            has_baseline = getattr(provider, "has_baseline", None)
            before = bool(has_baseline(key)) if callable(has_baseline) else False
            capture_response(key, baseline_text)
            after = bool(has_baseline(key)) if callable(has_baseline) else False
            if after and not before:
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
        "attack_type": _record_attack_type(record),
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


def _baseline_kind(attack_type: str) -> str:
    return "sql" if get_attack_type(attack_type).baseline_kind == "sql_shape" else "text"


def _collect_baselines(aggregate: dict[str, dict], attack_type: str, provider) -> None:
    partition = aggregate.setdefault(attack_type, {})
    for key, value in (getattr(provider, "_baselines", {}) or {}).items():
        if isinstance(value, dict) and isinstance(value.get("sqls"), list):
            partition[key] = value
        elif isinstance(value, str) and value:
            partition[key] = value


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
    seen_attack_types: set[str] = set()
    for record in records:
        campaign_id = record.get("campaign_id")
        config = record.get("config") if isinstance(record.get("config"), dict) else {}
        lab_id = record.get("lab_id") or config.get("lab_id") or ""
        attack_type = _record_attack_type(record)
        seen_attack_types.add(attack_type)
        provider = _truth_provider(lab_id, truth_root, attack_type)
        seeded = _seed_archived_baselines(provider, record.get("baselines"))
        updated = settle_campaign_record(
            record, provider=provider, record_path=raw_path,
        )
        _collect_baselines(aggregate_baselines, attack_type, provider)
        summary = _campaign_summary(updated)
        summary["baseline_seeded"] = seeded
        summary["baselines_total"] = len(getattr(provider, "_baselines", {}))
        summaries.append(summary)

    total_baselines = 0
    if seen_attack_types or not baseline_path.exists():
        for attack_type in sorted(seen_attack_types):
            clean = BaselineStore(
                str(baseline_path), attack_type, kind=_baseline_kind(attack_type),
            ).save(aggregate_baselines.get(attack_type, {}), merge=False)
            total_baselines += len(clean)
    return {
        "reevaluated_at": datetime.now(timezone.utc).isoformat(),
        "campaigns": summaries,
        "baselines": total_baselines,
        "attack_types": sorted(seen_attack_types),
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
