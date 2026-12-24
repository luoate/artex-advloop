"""一次性数据迁移：为既有实验数据补齐 attack_type / family 字段。

同时把历史字段 ``labels.sqli_family`` 合并到规范的 ``labels.family`` 并移除旧键。
迁移范围为本地目录中的 campaign 记录、样本归档、原始网关记录与离线档案清单。
所有写入均为幂等（已补齐的文件不会重复改写），并采用临时文件 + 原子替换。
"""
from __future__ import annotations

import json
import os
from pathlib import Path

DEFAULT_ATTACK_TYPE = "sqli"


def _family_of(row: dict) -> str:
    labels = row.get("labels") if isinstance(row.get("labels"), dict) else {}
    payload = row.get("payload") if isinstance(row.get("payload"), dict) else {}
    value = labels.get("family") or labels.get("sqli_family") or payload.get("family")
    return value if isinstance(value, str) and value else "unknown"


def migrate_sample(row: dict, attack_type: str = DEFAULT_ATTACK_TYPE) -> bool:
    """为一条样本补齐 attack_type/family 字段，返回是否发生修改。"""
    if not isinstance(row, dict):
        return False
    changed = False
    if not row.get("attack_type"):
        row["attack_type"] = attack_type
        changed = True
    labels = row.get("labels")
    if not isinstance(labels, dict):
        labels = {}
        row["labels"] = labels
        changed = True
    family = _family_of(row)
    for key, value in (
        ("attack_type", attack_type),
        ("family", family),
    ):
        if labels.get(key) != value:
            labels[key] = value
            changed = True
    if "sqli_family" in labels:
        del labels["sqli_family"]
        changed = True
    for key in ("ground_truth", "prediction"):
        obj = row.get(key)
        if isinstance(obj, dict) and not obj.get("attack_type"):
            obj["attack_type"] = attack_type
            changed = True
    return changed


def migrate_record(row: dict, attack_type: str = DEFAULT_ATTACK_TYPE) -> bool:
    """为一条网关原始记录/战役记录补齐 attack_type 字段。"""
    if not isinstance(row, dict):
        return False
    changed = False
    detection = row.get("detection")
    if isinstance(detection, dict) and not detection.get("attack_type"):
        detection["attack_type"] = attack_type
        changed = True
    if "campaign_id" in row and not row.get("attack_type"):
        row["attack_type"] = attack_type
        changed = True
    config = row.get("config")
    if isinstance(config, dict):
        if not config.get("attack_type"):
            config["attack_type"] = attack_type
            changed = True
        gateway = config.get("gateway")
        if isinstance(gateway, dict) and not gateway.get("attack_type"):
            gateway["attack_type"] = attack_type
            changed = True
    return changed


def migrate_manifest(data: dict, attack_type: str = DEFAULT_ATTACK_TYPE) -> bool:
    """为离线档案 manifest 补齐 attack_type。"""
    if not isinstance(data, dict) or data.get("attack_type"):
        return False
    data["attack_type"] = attack_type
    return True


def _write_jsonl(path: Path, rows: list[dict], backup_dir: Path | None, root: Path) -> None:
    content = "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows).encode("utf-8")
    _atomic_write(path, content, backup_dir, root)


def _atomic_write(path: Path, content: bytes, backup_dir: Path | None, root: Path) -> None:
    if backup_dir is not None:
        try:
            rel = path.relative_to(root)
        except ValueError:
            rel = Path(path.name)
        backup = backup_dir / rel
        backup.parent.mkdir(parents=True, exist_ok=True)
        if path.exists() and not backup.exists():
            backup.write_bytes(path.read_bytes())
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".migrate.tmp")
    tmp.write_bytes(content)
    os.replace(tmp, path)


def migrate_root(root: str | Path = ".", *, dry_run: bool = False,
                 backup_dir: str | Path | None = None) -> dict:
    """迁移指定仓库根目录下的既有数据，返回各文件的修改计数。"""
    base = Path(root)
    backup = Path(backup_dir) if backup_dir is not None else None
    report = {
        "root": str(base),
        "dry_run": bool(dry_run),
        "campaign_files": 0,
        "campaign_rows": 0,
        "sample_files": 0,
        "sample_rows": 0,
        "raw_files": 0,
        "raw_rows": 0,
        "archives": 0,
    }

    campaigns = base / "reports" / "campaigns"
    if campaigns.is_dir():
        for path in sorted(campaigns.glob("*.json")):
            try:
                row = json.loads(path.read_text(encoding="utf-8-sig"))
            except (OSError, ValueError):
                continue
            if migrate_record(row, DEFAULT_ATTACK_TYPE):
                report["campaign_files"] += 1
                report["campaign_rows"] += 1
                if not dry_run:
                    content = (json.dumps(row, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
                    _atomic_write(path, content, backup, base)

    samples_dir = base / "dataset" / "samples"
    if samples_dir.is_dir():
        for path in sorted(samples_dir.glob("*.jsonl")):
            try:
                lines = path.read_text(encoding="utf-8-sig").splitlines()
                rows = [json.loads(line) for line in lines if line.strip()]
            except (OSError, ValueError):
                continue
            changed = 0
            for row in rows:
                if migrate_sample(row, DEFAULT_ATTACK_TYPE):
                    changed += 1
            if changed:
                report["sample_files"] += 1
                report["sample_rows"] += changed
                if not dry_run:
                    _write_jsonl(path, rows, backup, base)
        for path in sorted(samples_dir.glob("*/manifest.json")):
            try:
                data = json.loads(path.read_text(encoding="utf-8-sig"))
            except (OSError, ValueError):
                continue
            if migrate_manifest(data, DEFAULT_ATTACK_TYPE):
                report["archives"] += 1
                if not dry_run:
                    content = (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
                    _atomic_write(path, content, backup, base)

    raw_path = base / "dataset" / "raw" / "requests.jsonl"
    if raw_path.is_file():
        try:
            lines = raw_path.read_text(encoding="utf-8-sig").splitlines()
            rows = [json.loads(line) for line in lines if line.strip()]
        except (OSError, ValueError):
            rows = []
        changed = sum(1 for row in rows if migrate_record(row, DEFAULT_ATTACK_TYPE))
        if changed:
            report["raw_files"] = 1
            report["raw_rows"] = changed
            if not dry_run:
                _write_jsonl(raw_path, rows, backup, base)
    return report


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="Migrate ARTEX data to include attack_type=sqli")
    parser.add_argument("root", nargs="?", default=".")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--backup-dir", default=None)
    args = parser.parse_args()
    print(json.dumps(migrate_root(args.root, dry_run=args.dry_run, backup_dir=args.backup_dir),
                     ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
