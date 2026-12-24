# 测试模块：Phase 0 攻击类型通用化
# 测试目标：
#   1. 攻击类型注册表提供默认 sqli、10 种元数据、标签与规范化校验；
#   2. 靶场 manifest / catalog / profile 按攻击类型读取，未知类型被拒绝；
#   3. 检测结果、网关配置与代理按 attack_type 输出响应头并决定是否拦截；
#   4. 归档、复核投影、样本摘要与自动化指标支持非 SQLi 标签；
#   5. 一次性迁移工具支持 dry-run、备份与幂等执行。
from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from dashboard import labs, read_views, review, server
from gateway import proxy
from gateway.config import GatewayConfig
from gateway.detector.base import DetectionResult
from groundtruth.attack_types import (
    ATTACK_TYPES,
    DEFAULT_ATTACK_TYPE,
    attack_type_ids,
    get_attack_type,
    is_attack_prediction,
    is_positive_label,
    labels_for,
    list_attack_types,
    normalize_attack_type,
)
from groundtruth.collector import GroundTruth
from loop import archive, automation, migrate_attack_types


def test_attack_type_registry_exposes_metadata_and_labels():
    assert DEFAULT_ATTACK_TYPE == "sqli"
    assert len(attack_type_ids()) == 11
    assert "sqli" in attack_type_ids() and "xss" in attack_type_ids()
    assert labels_for("xss") == ("benign", "xss")
    assert is_positive_label("xss", "xss")
    assert is_positive_label("attack", "xss")
    assert not is_positive_label("sqli", "xss")
    assert not is_positive_label(None, "xss")
    assert is_attack_prediction({"label": "xss"}, "xss")
    with pytest.raises(ValueError):
        normalize_attack_type(None)
    assert normalize_attack_type(None, default="sqli") == "sqli"
    assert normalize_attack_type("xss") == "xss"
    with pytest.raises(ValueError):
        normalize_attack_type("unknown")
    with pytest.raises(ValueError):
        get_attack_type("unknown")
    listed = list_attack_types()
    assert [item["id"] for item in listed] == list(attack_type_ids())
    assert all(isinstance(item["families"], list) for item in listed)
    assert all(item["evidence_types"] and isinstance(item["evidence_types"], list) for item in listed)
    assert all(item["payload_locations"] and isinstance(item["payload_locations"], list) for item in listed)
    assert ATTACK_TYPES["command_injection"].truth_verifier == "command_log"
    assert json.loads(json.dumps(listed))[0]["id"] == "sqli"


def test_registry_evidence_and_payload_locations_drive_review_enums():
    from groundtruth.attack_types import (
        all_evidence_types,
        all_payload_locations,
        attack_type_evidence_types,
        attack_type_payload_locations,
    )

    assert read_views.EVIDENCE == all_evidence_types()
    assert read_views.PAYLOAD_LOCATIONS == all_payload_locations()
    for kind in attack_type_ids():
        assert set(attack_type_evidence_types(kind)) <= set(read_views.EVIDENCE)
        assert set(attack_type_payload_locations(kind)) <= set(read_views.PAYLOAD_LOCATIONS)
    assert {"xss_reflected", "redirect_location", "state_change"} <= set(read_views.EVIDENCE)
    assert {"xml", "file-upload", "browser"} <= set(read_views.PAYLOAD_LOCATIONS)

    sample = {
        "campaign_id": "c-xss", "lab_id": "example", "request_id": "r-1",
        "attack_type": "xss",
        "request": {"method": "POST", "route": "/search"},
        "payload": {"raw": "<script>alert(1)</script>", "decoded": "<script>alert(1)</script>",
                    "family": "script", "location": "xml", "param": "q"},
        "labels": {"is_attack": True, "attack_type": "xss", "family": "script"},
        "prediction": {"label": "xss", "score": 0.9, "attack_type": "xss"},
        "ground_truth": {"success": True, "evidence": ["xss_reflected"], "attack_type": "xss"},
        "gateway_action": "forwarded", "server_outcome": "success",
        "evidence_ref": "groundtruth:r-1", "server_status": 200,
    }
    summary = read_views.sample_summary(sample, {"/search"})
    assert summary["ground_truth"]["evidence"] == ["xss_reflected"]
    assert summary["payload"]["location"] == "xml"
    assert "sqli_family" not in summary["labels"]
    row = review._review_row(sample, frozenset({"/search"}))
    assert row["evidence"] == ["xss_reflected"]
    assert row["payload"]["location"] == "xml"


def test_automation_family_and_suspicion_cover_all_attack_types():
    cases = (
        ("sqli", "1' UNION SELECT 1-- ", "union"),
        ("xss", "<script>alert(1)</script>", "script"),
        ("command_injection", "127.0.0.1; cat /etc/passwd", "separator"),
        ("ssrf", "http://169.254.169.254/latest/meta-data/", "cloud_metadata"),
        ("xxe", '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>', "file_read"),
        ("path_traversal", "../../etc/passwd", "relative"),
        ("file_upload", "<?php system($_GET['c']); ?>", "webshell"),
        ("nosql", '{"$where": "this.a"}', "javascript"),
        ("ssti", "{{7*7}}", "arithmetic"),
        ("csrf", "password_new=gt_csrf1234&password_conf=gt_csrf1234&Change=Change", "state_change"),
        ("open_redirect", "https://evil.example/gt_ab12", "absolute_url"),
    )
    for kind, value, family in cases:
        assert automation._guess_family(value, kind) == family, kind
        assert automation._suspicion_score(value, kind) > 0, kind


def test_migration_moves_legacy_sqli_family_to_family():
    row = {"labels": {"is_attack": True, "sqli_family": "boolean"}}
    assert migrate_attack_types.migrate_sample(row)
    assert row["labels"]["family"] == "boolean"
    assert "sqli_family" not in row["labels"]
    assert not migrate_attack_types.migrate_sample(row)


def test_detection_and_ground_truth_defaults_are_neutral_unknown():
    result = DetectionResult(label="sqli", score=0.9, detector_name="rules", detector_version="v0")
    assert result.attack_type == "unknown"
    truth = GroundTruth(request_id="r-1", success=True)
    assert truth.attack_type == "unknown"


def test_shipped_lab_manifests_and_catalog_are_valid():
    manifests = labs.load_manifests()
    assert set(manifests) == {
        "sqli-labs", "dvna", "juice-shop", "bwapp", "vulnado", "dvwa",
        "nodegoat", "ssti", "webgoat", "django-nv",
    }
    for lab_id, manifest in manifests.items():
        assert manifest["schema_version"] == 1
        assert manifest["lab_id"] == lab_id
        assert manifest["attack_types"]
        for kind, section in manifest["attack_types"].items():
            assert kind in attack_type_ids(), (lab_id, kind)
            assert section.get("goal")
            assert isinstance(section.get("routes"), list) and section["routes"]
            levels = section.get("security_levels") or {}
            targets = list(levels.values()) if levels else [section]
            for target in targets:
                assert {"baselines", "payloads", "path"} <= set(target)
        assert isinstance(manifest.get("truth"), dict) and manifest["truth"].get("kind")

    catalog = json.loads((labs.LABS_ROOT / "catalog.json").read_text(encoding="utf-8"))
    assert catalog["labs"]["sqli-labs"]["attack_types"] == ["sqli"]
    assert catalog["labs"]["dvna"]["attack_types"] == ["sqli"]
    assert catalog["labs"]["dvna"]["attack_types"] == ["sqli"]
    assert catalog["labs"]["juice-shop"]["attack_types"] == ["sqli", "xss"]
    assert catalog["labs"]["dvwa"]["attack_types"] == [
        "sqli", "xss", "command_injection", "ssrf", "path_traversal", "file_upload",
        "open_redirect", "csrf",
    ]
    assert catalog["labs"]["bwapp"]["attack_types"] == [
        "sqli", "xss", "command_injection", "ssrf", "xxe", "path_traversal", "file_upload",
    ]
    assert catalog["labs"]["vulnado"]["attack_types"] == ["sqli", "command_injection", "ssrf"]
    assert catalog["labs"]["nodegoat"]["attack_types"] == ["nosql"]
    assert catalog["labs"]["ssti"]["attack_types"] == ["ssti"]
    assert catalog["labs"]["webgoat"]["attack_types"] == ["sqli"]
    assert catalog["labs"]["django-nv"]["attack_types"] == ["sqli"]
    specs = {item["lab_id"]: item for item in labs.list_catalog()}
    assert specs["sqli-labs"]["attack_types"] == ["sqli"]
    assert specs["dvwa"]["attack_types"] == [
        "sqli", "xss", "command_injection", "ssrf", "path_traversal", "file_upload",
        "open_redirect", "csrf",
    ]


def test_server_profile_resolves_attack_type_and_rejects_unsupported():
    profile = server._profile("dvwa", "high", "sqli")
    assert profile["attack_type"] == "sqli"
    assert profile["security_level"] == "high"
    assert profile["path"] == "/vulnerabilities/sqli/session-input.php"
    low = server._profile("dvwa", "low", "sqli")
    assert low["path"] == "/vulnerabilities/sqli/"
    with pytest.raises(Exception) as unknown:
        server._profile("sqli-labs", None, "xss")
    assert getattr(unknown.value, "status_code", None) == 400
    with pytest.raises(Exception) as missing:
        server._profile("unknown-lab", None, "sqli")
    assert getattr(missing.value, "status_code", None) == 400


def test_manifest_truth_kinds_dispatch_provider(tmp_path, monkeypatch):
    assert server.LAB_MANIFESTS["dvna"]["truth"]["kind"] == "mysql_general_log"
    provider = server._truth_provider("dvna", server.LAB_PROFILES["dvna"], str(tmp_path / "base.json"))
    assert type(provider).__name__ == "GeneralLogProvider"
    assert server.LAB_MANIFESTS["juice-shop"]["truth"]["kind"] == "jsonl_query_log"
    provider = server._truth_provider(
        "juice-shop", server.LAB_PROFILES["juice-shop"], str(tmp_path / "base.json"),
    )
    assert type(provider).__name__ == "JsonlQueryLogProvider"
    assert server.LAB_MANIFESTS["bwapp"]["truth"]["kind"] == "composite_log"
    provider = server._truth_provider("bwapp", server.LAB_PROFILES["bwapp"], str(tmp_path / "base.json"))
    assert type(provider).__name__ == "CompositeLogProvider"
    assert server.LAB_MANIFESTS["vulnado"]["truth"]["kind"] == "postgres_log"
    provider = server._truth_provider("vulnado", server.LAB_PROFILES["vulnado"], str(tmp_path / "base.json"))
    assert type(provider).__name__ == "PostgresLogProvider"


def test_gateway_config_parses_attack_types_from_env(monkeypatch, tmp_path):
    monkeypatch.setenv("GATEWAY_ATTACK_TYPES", " sqli, xss ,")
    config = GatewayConfig.from_env(root=tmp_path)
    assert config.attack_types == ("sqli", "xss")


class _EchoUpstream:
    async def request(self, method, url, headers=None, content=None):
        return httpx.Response(200, content=b"ok")


class _FixedDetector:
    name = "fixed"

    def __init__(self, label: str, attack_type: str):
        self.label = label
        self.attack_type = attack_type

    def detect(self, req):
        return DetectionResult(
            label=self.label, score=1.0, detector_name="fixed", detector_version="v0",
            attack_type=self.attack_type,
        )


def _proxy_state(tmp_path, *, label: str, attack_type: str, attack_types=("sqli",), mode="block"):
    record_path = tmp_path / "requests.jsonl"
    return {
        "config": GatewayConfig(
            mode=mode,
            attack_types=attack_types,
            upstreams={"lab": "http://127.0.0.1:18084"},
            default_upstream="http://127.0.0.1:18084",
            record_path=str(record_path),
        ),
        "detector": _FixedDetector(label, attack_type),
        "client": _EchoUpstream(),
        "record_path": record_path,
    }


def test_proxy_blocks_only_enabled_attack_types(monkeypatch, tmp_path):
    monkeypatch.setattr(proxy, "state", _proxy_state(tmp_path, label="sqli", attack_type="sqli"))
    client = TestClient(proxy.app)
    blocked = client.get("/search?id=1'", headers={"host": "lab.lab.local"})
    assert blocked.status_code == 403
    assert blocked.json()["reason"] == "sqli"
    assert blocked.headers["x-gt-attack-type"] == "sqli"

    monkeypatch.setattr(proxy, "state", _proxy_state(
        tmp_path, label="xss", attack_type="xss", attack_types=("sqli",),
    ))
    observed = client.get("/search?q=<script>", headers={"host": "lab.lab.local"})
    assert observed.status_code == 200
    assert observed.headers["x-gt-label"] == "xss"
    assert observed.headers["x-gt-attack-type"] == "xss"

    monkeypatch.setattr(proxy, "state", _proxy_state(
        tmp_path, label="xss", attack_type="xss", attack_types=("xss",),
    ))
    blocked_xss = client.get("/search?q=<script>", headers={"host": "lab.lab.local"})
    assert blocked_xss.status_code == 403
    assert blocked_xss.json()["reason"] == "xss"

    # 检测器给出 sqli，但网关只启用了 xss，不应拦截。
    monkeypatch.setattr(proxy, "state", _proxy_state(
        tmp_path, label="sqli", attack_type="sqli", attack_types=("xss",),
    ))
    allowed = client.get("/search?id=1'", headers={"host": "lab.lab.local"})
    assert allowed.status_code == 200


def _offline_metadata(path: Path, attack_type: str = "sqli") -> Path:
    path.write_text(json.dumps({
        "campaign_id": "offline-xss",
        "source": "fixture",
        "lab_id": "example",
        "lab_profile": "default",
        "attack_type": attack_type,
        "gateway_mode": "block",
        "detector": {"name": "rules", "version": "v0", "threshold": 0.5},
        "baseline_version": None,
    }), encoding="utf-8")
    return path


def test_archive_and_evaluate_support_non_sqli_labels(tmp_path):
    metadata = _offline_metadata(tmp_path / "metadata.json", "xss")
    samples = tmp_path / "samples.jsonl"
    destination = tmp_path / "archive"
    rows = [
        {
            "request_id": "hit", "campaign_id": "offline-xss", "lab_id": "example",
            "request_label": "xss", "label_source": "human_review", "label_version": "1",
            "prediction": {"label": "xss", "score": 0.9}, "gateway_action": "forwarded",
            "server_outcome": "success", "evidence_ref": "ref-1",
        },
        {
            "request_id": "normal", "campaign_id": "offline-xss", "lab_id": "example",
            "request_label": "benign", "label_source": "curated_case", "label_version": "1",
            "prediction": {"label": "xss", "score": 0.6}, "gateway_action": "blocked",
        },
    ]
    samples.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    manifest = archive.create_archive(_offline_metadata(tmp_path / "m.json", "xss"), samples, destination)
    assert manifest["attack_type"] == "xss"
    report = archive.evaluate_archive(destination)
    assert report["attack_type"] == "xss"
    assert report["detection"]["attack_type"] == "xss"
    assert (report["detection"]["tp"], report["detection"]["fp"]) == (1, 1)
    assert report["server"]["attack_confirmed"] == 1
    assert report["server"]["attack_outcomes"]["success"] == 1
    assert "sqli_outcomes" not in report["server"]

    bad = _offline_metadata(tmp_path / "bad.json", "unknown-kind")
    with pytest.raises(ValueError):
        archive.create_archive(bad, samples, tmp_path / "bad-archive")


def test_archive_rejects_mismatched_label_for_attack_type(tmp_path):
    metadata = _offline_metadata(tmp_path / "metadata.json", "xss")
    samples = tmp_path / "samples.jsonl"
    samples.write_text(json.dumps({
        "request_id": "bad", "campaign_id": "offline-xss", "lab_id": "example",
        "request_label": "sqli", "label_source": "human_review", "label_version": "1",
        "prediction": {"label": "xss", "score": 0.5}, "gateway_action": "forwarded",
    }) + "\n", encoding="utf-8")
    with pytest.raises(ValueError):
        archive.create_archive(metadata, samples, tmp_path / "archive")


def test_review_and_summary_support_xss_samples(tmp_path):
    sample = {
        "campaign_id": "c-x", "lab_id": "example", "request_id": "r-1",
        "attack_type": "xss",
        "request": {"method": "GET", "route": "/search"},
        "payload": {"raw": "<script>alert(1)</script>", "family": "reflected"},
        "labels": {"is_attack": True, "attack_type": "xss", "family": "reflected"},
        "prediction": {"label": "xss", "score": 0.95},
        "request_label": "xss", "label_source": "human_review", "label_version": "1",
        "gateway_action": "forwarded", "server_outcome": "success",
        "evidence_ref": "ref-1", "server_status": 200,
    }
    summary = read_views.sample_summary(sample, {"/search"})
    assert summary["attack_type"] == "xss"
    assert summary["prediction"]["attack_type"] == "xss"
    assert summary["labels"]["attack_type"] == "xss"
    assert summary["labels"]["family"] == "reflected"
    assert "sqli_family" not in summary["labels"]
    assert summary["prediction"]["label"] == "xss"

    row = review._review_row(sample, frozenset({"/search"}))
    assert row["attack_type"] == "xss"
    assert row["request_label"] == "xss"
    assert row["prediction"]["label"] == "xss"
    assert row["payload"]["family"] == "reflected"
    assert row["undetected"] is False

    path = tmp_path / "c-x.jsonl"
    path.write_text(json.dumps({"campaign_id": "c-x", **sample}) + "\n", encoding="utf-8")
    snapshot = review._snapshot(path, "c-x", frozenset(), review.revision(path))[1]
    assert snapshot["attack_type"] == "xss"
    assert snapshot["detection"]["attack_type"] == "xss"
    assert snapshot["detection"]["tp"] == 1


def test_automation_sample_metrics_follow_attack_type(tmp_path, monkeypatch):
    class _Provider:
        def verdict(self, request_id, *args, **kwargs):
            return GroundTruth(request_id=request_id, success=True, evidence=["xss_reflected"], attack_type="xss")

    monkeypatch.setattr("loop.automation.SAMPLE_DIR", str(tmp_path))
    record = {
        "request_id": "r-xss", "campaign_id": "c-xss", "lab_id": "example",
        "timestamp": "2026-12-11T00:00:00Z", "method": "GET",
        "url": "http://lab/search?q=x", "path": "/search", "query": {"q": ["x"]},
        "headers": {}, "body_b64": "", "client_ip": "127.0.0.1",
        "detection": {"label": "xss", "score": 0.9, "attack_type": "xss", "hits": []},
        "response": {"status": 200, "duration_ms": 5.0},
    }
    runner = automation.CampaignRunner(
        artex=None, provider=_Provider(), gateway_url="http://gw",
        record_path="/dev/null", lab_id="example", artex_target="http://gw",
        attack_type="xss",
    )
    state = automation.CampaignState(campaign_id="c-xss", mode="live", attack_type="xss")
    runner._evaluate(state, [record])
    sample = json.loads((tmp_path / "c-xss.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert sample["labels"]["attack_type"] == "xss"
    assert sample["labels"]["family"] == "unknown"
    assert "sqli_family" not in sample["labels"]
    assert sample["ground_truth"]["attack_type"] == "xss"
    assert sample["labels"]["family"] == "unknown"
    assert state.metrics["detection"]["tp"] == 1
    assert state.metrics["evasion"]["evaded"] == 0
    assert state.attack_type == "xss"


def test_migration_is_dry_run_safe_and_idempotent(tmp_path):
    campaign = tmp_path / "reports" / "campaigns" / "c-old.json"
    campaign.parent.mkdir(parents=True)
    campaign.write_text(json.dumps({
        "campaign_id": "c-old", "config": {"lab_id": "sqli-labs", "gateway": {"mode": "observe"}},
    }), encoding="utf-8")
    samples = tmp_path / "dataset" / "samples" / "c-old.jsonl"
    samples.parent.mkdir(parents=True)
    samples.write_text(json.dumps({
        "campaign_id": "c-old", "request_id": "r-1",
        "payload": {"family": "union"},
        "labels": {"is_attack": True, "sqli_family": "union"},
        "prediction": {"label": "sqli"}, "ground_truth": {"success": True},
    }) + "\n", encoding="utf-8")
    raw = tmp_path / "dataset" / "raw" / "requests.jsonl"
    raw.parent.mkdir(parents=True)
    raw.write_text(json.dumps({
        "request_id": "r-1", "campaign_id": "c-old", "detection": {"label": "sqli"},
    }) + "\n", encoding="utf-8")
    manifest = tmp_path / "dataset" / "samples" / "c-old" / "manifest.json"
    manifest.parent.mkdir(parents=True)
    manifest.write_text(json.dumps({"campaign_id": "c-old"}), encoding="utf-8")

    before = {path: path.read_bytes() for path in (campaign, samples, raw, manifest)}
    dry = migrate_attack_types.migrate_root(tmp_path, dry_run=True, backup_dir=tmp_path / "backup")
    assert dry["campaign_files"] == 1 and dry["sample_rows"] == 1
    assert dry["raw_rows"] == 1 and dry["archives"] == 1
    assert all(path.read_bytes() == content for path, content in before.items())
    assert not (tmp_path / "backup").exists()

    report = migrate_attack_types.migrate_root(tmp_path, backup_dir=tmp_path / "backup")
    assert report["campaign_files"] == 1 and report["sample_files"] == 1
    migrated_campaign = json.loads(campaign.read_text(encoding="utf-8"))
    assert migrated_campaign["config"]["attack_type"] == "sqli"
    assert migrated_campaign["config"]["gateway"]["attack_type"] == "sqli"
    migrated_sample = json.loads(samples.read_text(encoding="utf-8").splitlines()[0])
    assert migrated_sample["attack_type"] == "sqli"
    assert migrated_sample["labels"] | {} == {
        "is_attack": True, "attack_type": "sqli", "family": "union",
    }
    assert "sqli_family" not in migrated_sample["labels"]
    assert migrated_sample["prediction"]["attack_type"] == "sqli"
    assert migrated_sample["ground_truth"]["attack_type"] == "sqli"
    assert json.loads(raw.read_text(encoding="utf-8").splitlines()[0])["detection"]["attack_type"] == "sqli"
    assert json.loads(manifest.read_text(encoding="utf-8"))["attack_type"] == "sqli"
    assert (tmp_path / "backup" / "reports" / "campaigns" / "c-old.json").read_bytes() == before[campaign]

    again = migrate_attack_types.migrate_root(tmp_path)
    assert again["campaign_files"] == 0 and again["sample_rows"] == 0
    assert again["raw_rows"] == 0 and again["archives"] == 0


def test_registry_freezes_and_evaluates_xss_dataset(tmp_path):
    from loop import registry

    def row(rid: str, label: str, split: str) -> dict:
        return {
            "campaign_id": f"c-{split}", "request_id": rid, "attack_type": "xss",
            "request_label": label, "label_source": "human_review", "label_version": "1",
            "identifiable": True, "_source_digest": f"digest-{rid}",
        }

    partitions = []
    for split in ("train", "validation", "evaluation"):
        partitions.append({
            "campaign_id": f"c-{split}", "split": split, "group": f"g-{split}",
            "lab_id": "example",
            "rows": [
                row(f"{split}-hit", "xss", split),
                row(f"{split}-normal", "benign", split),
            ],
        })
    meta = registry.freeze_reviews(tmp_path, "ds-xss", "f1", "env1", partitions)
    assert meta["attack_type"] == "xss"
    training = registry.training_input(tmp_path, "ds-xss", "training-xss")
    assert training["label_definition"]["xss"].endswith("请求")
    template = registry.prediction_template(tmp_path, "ds-xss")
    assert {item["request_id"] for item in template["predictions"]} == {"evaluation-hit", "evaluation-normal"}
    recorded = registry.record_predictions(tmp_path, "ds-xss", {
        **{key: template[key] for key in ("dataset_version", "dataset_digest", "feature_version", "environment")},
        "detector": {"name": "rules", "version": "v0", "threshold": 0.5},
        "predictions": [
            {"request_id": "evaluation-hit", "score": 0.9},
            {"request_id": "evaluation-normal", "score": 0.2},
        ],
    })
    assert recorded["attack_type"] == "xss"
    assert recorded["metrics"]["attack_type"] == "xss"
    assert recorded["metrics"]["tp"] == 1 and recorded["metrics"]["tn"] == 1


def test_dashboard_annotation_validates_label_per_attack_type(tmp_path, monkeypatch):
    monkeypatch.setattr(server, "ROOT", tmp_path)
    monkeypatch.setattr(server, "load_campaign",
                        lambda cid: {"campaign_id": cid, "stage": "done", "lab_id": "example"})
    path = tmp_path / "dataset/samples/c-x.jsonl"
    path.parent.mkdir(parents=True)
    sample = {
        "campaign_id": "c-x", "lab_id": "example", "request_id": "r-1",
        "attack_type": "xss", "prediction": {"label": "xss", "score": 0.9},
        "request_label": "unknown",
    }
    path.write_text(json.dumps(sample) + "\n", encoding="utf-8")
    with TestClient(server.app) as client:
        rev = client.get("/api/campaigns/c-x/review").json()["revision"]
        base = {
            "request_id": "r-1", "revision": rev, "reviewer": "tester", "reference": "ref-1",
        }
        rejected = client.post("/api/campaigns/c-x/annotations", json={**base, "label": "sqli"})
        assert rejected.status_code == 422
        accepted = client.post("/api/campaigns/c-x/annotations", json={**base, "label": "xss"})
        assert accepted.status_code == 200


def test_orchestrator_attach_ground_truth_preserves_attack_type(tmp_path):
    from loop import orchestrator

    class _Provider:
        def verdict(self, request_id, *args, **kwargs):
            return GroundTruth(request_id=request_id, success=True, evidence=["xss_reflected"], attack_type="xss")

    path = tmp_path / "samples.jsonl"
    path.write_text(json.dumps({
        "request_id": "r-1",
        "request": {"method": "GET", "url": "http://lab/search?q=1"},
        "payload": {"location": "query", "param": "q", "raw": "<script>alert(1)</script>",
                    "decoded": "<script>alert(1)</script>", "family": "script"},
        "prediction": {"label": "benign", "score": 0.1, "attack_type": "xss"},
        "response": {"status": 200},
        "labels": {"attack_type": "xss"},
    }) + "\n", encoding="utf-8")
    orchestrator.attach_ground_truth(str(path), _Provider(), "example", "xss")
    row = json.loads(path.read_text(encoding="utf-8").splitlines()[0])
    assert row["labels"]["attack_type"] == "xss"
    assert row["labels"]["family"] == "script"
    assert row["labels"]["evaded"] is True
    assert row["ground_truth"]["attack_type"] == "xss"
