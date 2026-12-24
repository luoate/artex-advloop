"""Phase 4 测试：11 种攻击类型的并列契约、看板/导出/重评估闭环与反向用例。"""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from artex_adapter.capture import classify_family, extract_payloads
from dashboard import export, read_views, review, server
from gateway.config import GatewayConfig
from gateway.detector import RulesDetector
from gateway.detector.base import DetectionResult
from gateway.detector.profiles import ModelProfileError, load_catalog
from gateway.normalize import normalize_request
from groundtruth.attack_types import (
    attack_type_ids,
    get_attack_type,
    list_attack_types,
    normalize_attack_type,
)
from groundtruth.collector import GroundTruth, endpoint_key
from groundtruth.criteria import confirm_truth
from groundtruth.truth_verifiers import create_truth_provider
from loop import archive, automation, evaluate, reevaluate

ROOT = __import__("pathlib").Path(__file__).resolve().parents[1]
ATTACK_TYPES = [item["id"] for item in list_attack_types()]

PROFILE_CASES = {
    "sqli": ("dvwa", "GeneralLogProvider"),
    "xss": ("dvwa", "XssReflectionProvider"),
    "command_injection": ("dvwa", "CommandInjectionProvider"),
    "ssrf": ("dvwa", "SsrfProvider"),
    "xxe": ("bwapp", "XxeProvider"),
    "path_traversal": ("dvwa", "PathTraversalProvider"),
    "file_upload": ("dvwa", "FileUploadProvider"),
    "nosql": ("nodegoat", "NosqlProvider"),
    "ssti": ("ssti", "SstiProvider"),
    "csrf": ("dvwa", "CsrfStateChangeProvider"),
    "open_redirect": ("dvwa", "OpenRedirectProvider"),
}


def _request(query=None, *, method="GET", path="/", headers=None, body=b""):
    return normalize_request(
        request_id="r-parity", campaign_id="c-parity", lab_id="dvwa", method=method,
        host="dvwa.lab.local", path=path, query=query or {}, headers=headers or {},
        body=body, client_ip="127.0.0.1", timestamp="2026-12-24T00:00:00Z",
    )


def test_profile_cases_cover_all_attack_types():
    assert set(PROFILE_CASES) == set(ATTACK_TYPES) == set(attack_type_ids())


@pytest.mark.parametrize("attack_type", ATTACK_TYPES)
def test_truth_evidence_and_payload_location_survive_dashboard_projections(attack_type):
    spec = get_attack_type(attack_type)
    location = spec.payload_locations[0]
    family = next((item for item in spec.families if item != "unknown"), "unknown")
    evidence = list(spec.evidence_types)
    sample = {
        "campaign_id": "c-parity", "lab_id": "example", "request_id": "r-parity",
        "attack_type": attack_type,
        "request": {"method": "POST", "route": "/probe"},
        "payload": {
            "raw": f"payload-for-{attack_type}", "decoded": f"payload-for-{attack_type}",
            "location": location, "param": "p", "family": family,
        },
        "labels": {"is_attack": True, "attack_type": attack_type, "family": family},
        "prediction": {"label": attack_type, "score": 0.9, "attack_type": attack_type},
        "ground_truth": {"success": True, "evidence": evidence, "attack_type": attack_type},
        "gateway_action": "forwarded", "server_status": 200, "server_outcome": "success",
        "evidence_ref": f"e-{attack_type}",
    }
    summary = read_views.sample_summary(sample, {"/probe"})
    assert summary["attack_type"] == attack_type
    assert sorted(summary["ground_truth"]["evidence"]) == sorted(evidence)
    assert summary["payload"]["location"] == location

    row = review._review_row(sample, frozenset({"/probe"}))
    assert row["attack_type"] == attack_type
    assert sorted(row["evidence"]) == sorted(evidence)
    assert row["payload"]["location"] == location


def _offline_metadata(path, attack_type):
    path.write_text(json.dumps({
        "campaign_id": "offline-parity", "source": "fixture", "lab_id": "example",
        "lab_profile": "default", "attack_type": attack_type, "gateway_mode": "block",
        "detector": {"name": "rules", "version": "v0", "threshold": 0.5},
        "baseline_version": None,
    }), encoding="utf-8")
    return path


@pytest.mark.parametrize("attack_type", ATTACK_TYPES)
def test_archive_evaluate_and_export_loop_for_every_attack_type(tmp_path, attack_type):
    spec = get_attack_type(attack_type)
    evidence = spec.evidence_types[0]
    location = spec.payload_locations[0]
    samples = tmp_path / "samples.jsonl"
    samples.write_text(json.dumps({
        "request_id": "hit", "campaign_id": "offline-parity", "lab_id": "example",
        "request_label": attack_type, "label_source": "human_review", "label_version": "1",
        "prediction": {"label": attack_type, "score": 0.9}, "gateway_action": "forwarded",
        "server_outcome": "success", "evidence_ref": "e-hit",
    }) + "\n", encoding="utf-8")
    destination = tmp_path / "archive"
    manifest = archive.create_archive(
        _offline_metadata(tmp_path / "metadata.json", attack_type), samples, destination,
    )
    assert manifest["attack_type"] == attack_type
    report = archive.evaluate_archive(destination)
    assert report["attack_type"] == attack_type
    assert report["detection"]["attack_type"] == attack_type
    assert report["detection"]["tp"] == 1
    assert report["server"]["attack_confirmed"] == 1
    assert report["server"]["attack_outcomes"]["success"] == 1
    assert "sqli_outcomes" not in report["server"]
    assert "sqli_confirmed" not in report["server"]

    export_samples = tmp_path / "export-samples.jsonl"
    export_samples.write_text(json.dumps({
        "campaign_id": "c-export", "lab_id": "example", "request_id": "r-export",
        "attack_type": attack_type,
        "request": {"method": "POST", "url": "http://example/probe"},
        "payload": {"raw": f"payload-{attack_type}", "decoded": f"payload-{attack_type}",
                    "location": location, "family": spec.families[0]},
        "prediction": {"label": attack_type, "score": 0.9, "attack_type": attack_type},
        "ground_truth": {"success": True, "evidence": [evidence], "attack_type": attack_type},
        "labels": {"is_attack": True, "attack_type": attack_type},
        "gateway_action": "forwarded", "server_status": 200,
        "server_outcome": "success", "evidence_ref": "e-export",
    }) + "\n", encoding="utf-8")
    records = tmp_path / "requests.jsonl"
    records.write_text("", encoding="utf-8")
    exported = export.export_samples(export_samples, records, "c-export", lab_id="example")
    assert len(exported) == 1
    row = exported[0]
    assert row["attack_type"] == attack_type
    assert row["attack_success"] is True
    assert row["success_evidence"] == [evidence]
    assert row["payload"]["location"] == location


@pytest.mark.parametrize("attack_type", ATTACK_TYPES)
def test_reevaluation_loop_preserves_type_and_baselines(tmp_path, monkeypatch, attack_type):
    lab_id = PROFILE_CASES[attack_type][0]
    campaign_id = "c-reevaluate"
    raw = tmp_path / "raw.jsonl"
    raw.write_text(json.dumps({
        "request_id": "r-1", "campaign_id": campaign_id, "lab_id": lab_id,
        "timestamp": "2026-12-24T00:00:00Z", "method": "GET",
        "url": "http://gw/x?id=1", "path": "/x", "query": {"id": ["1"]},
        "headers": {}, "body_b64": "",
        "detection": {"label": attack_type, "attack_type": attack_type, "score": 1.0, "hits": []},
        "blocked": False, "response": {"status": 200, "duration_ms": 5.0},
    }) + "\n", encoding="utf-8")
    campaign_dir = tmp_path / "campaigns"
    campaign_dir.mkdir()
    key = endpoint_key(lab_id, "GET", "/x", ["id"])
    baseline = (
        {"key": key, "request_id": "r-base",
         "baseline_sql": "SELECT * FROM users WHERE id = '1'"}
        if attack_type == "sqli" else
        {"key": key, "request_id": "r-base", "baseline_text": "<html>baseline</html>"}
    )
    (campaign_dir / f"{campaign_id}.json").write_text(json.dumps({
        "campaign_id": campaign_id, "mode": "live", "lab_id": lab_id, "stage": "done",
        "goal": "test", "started_at": "2026-12-24T00:00:00+00:00",
        "finished_at": "2026-12-24T00:05:00+00:00",
        "record_offset": 0, "record_byte_offset": 0, "records_captured": 1,
        "config": {"lab_id": lab_id, "attack_type": attack_type},
        "baselines": [baseline],
    }), encoding="utf-8")
    samples_dir = tmp_path / "samples"
    samples_dir.mkdir()
    baseline_path = tmp_path / "baselines.json"
    saved_campaigns = tmp_path / "saved-campaigns"
    saved_campaigns.mkdir()
    monkeypatch.setattr(automation, "CAMPAIGN_DIR", str(saved_campaigns))
    monkeypatch.setattr(automation, "SAMPLE_DIR", str(samples_dir))
    result = reevaluate.run_reevaluation(
        {campaign_id}, raw_path=raw, campaign_dir=campaign_dir, samples_dir=samples_dir,
        baseline_path=baseline_path,
    )
    assert result["attack_types"] == [attack_type]
    summary = result["campaigns"][0]
    assert summary["attack_type"] == attack_type
    assert summary["baseline_seeded"] == 1
    assert result["baselines"] == 1
    rows = [
        json.loads(line)
        for line in (samples_dir / f"{campaign_id}.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert rows and all(row["attack_type"] == attack_type for row in rows)
    document = json.loads(baseline_path.read_text(encoding="utf-8"))
    assert document["schema_version"] == 2
    assert document["attack_types"][attack_type]


@pytest.mark.parametrize("attack_type", ATTACK_TYPES)
def test_profile_declaration_drives_provider_factory_and_baseline_specs(tmp_path, attack_type):
    lab_id, provider_name = PROFILE_CASES[attack_type]
    profile = server._profile(lab_id, None, attack_type)
    assert profile["attack_type"] == attack_type
    assert profile["truth_verifier"] == get_attack_type(attack_type).truth_verifier
    assert attack_type in server.LAB_MANIFESTS[lab_id]["attack_types"]
    provider = server._truth_provider(
        lab_id, profile, str(tmp_path / "baselines.json"), attack_type,
    )
    assert type(provider).__name__ == provider_name
    specs = server._baseline_specs(lab_id, None, attack_type)
    assert specs and specs[0]["path"] == profile["path"]


def test_api_metadata_and_frontend_derive_attack_types_from_registry(monkeypatch):
    monkeypatch.setattr(server, "_ensure_session", lambda: None)
    monkeypatch.setattr(server, "_campaign_index", lambda: ({}, []))
    monkeypatch.setattr(server, "_state_health", lambda force=False: ([], {"ok": True}))
    monkeypatch.setattr(server, "_load_llm_cache", lambda: {})
    monkeypatch.setattr(server, "_artex", SimpleNamespace(connected=False, auth_status=lambda: {}))
    data = TestClient(server.app).get("/api/state").json()
    assert [item["id"] for item in data["attack_types"]] == ATTACK_TYPES
    for path in (
        ROOT / "dashboard/static/js/views/overview.js",
        ROOT / "dashboard/static/js/views/detector.js",
        ROOT / "dashboard/static/js/views/review.js",
        ROOT / "dashboard/static/index.html",
    ):
        text = path.read_text(encoding="utf-8")
        assert '"sqli"' not in text and "'sqli'" not in text, path


def test_rules_gateway_and_family_reject_missing_or_unknown_attack_types():
    req = _request({"id": ["1"]})
    assert DetectionResult(label="benign", score=0.0).attack_type == "unknown"
    assert GroundTruth(request_id="r", success=False).attack_type == "unknown"
    for bad in ((), ("unknown",), ("",)):
        with pytest.raises(ValueError):
            RulesDetector(attack_types=bad)
        with pytest.raises(ValueError):
            RulesDetector().detect(req, attack_types=bad)
    with pytest.raises(ValueError):
        GatewayConfig(attack_types=("unknown",))
    for bad in (None, "", "unknown"):
        with pytest.raises(ValueError):
            classify_family([], bad)
        with pytest.raises(ValueError):
            extract_payloads([], attack_type=bad)
        with pytest.raises(ValueError):
            automation._guess_family("x", bad)
        with pytest.raises(ValueError):
            automation._suspicion_score("x", bad)
        with pytest.raises(ValueError):
            automation._payload_from_record({}, attack_type=bad)
        with pytest.raises((ValueError, TypeError)):
            extract_payloads([])


def test_truth_factory_archive_evaluate_and_review_reject_missing_or_unknown(tmp_path):
    with pytest.raises(ValueError):
        create_truth_provider("lab", {}, "", attack_type="unknown", root=tmp_path, default_log="")
    with pytest.raises(ValueError):
        create_truth_provider("lab", {}, "", root=tmp_path, default_log="")
    with pytest.raises(ValueError):
        confirm_truth(GroundTruth(request_id="r", success=True), [])
    with pytest.raises(ValueError):
        confirm_truth(GroundTruth(request_id="r", success=True, attack_type="unknown"), [])

    samples = tmp_path / "samples.jsonl"
    samples.write_text(json.dumps({
        "request_id": "r", "campaign_id": "offline-parity", "lab_id": "example",
        "request_label": "benign", "label_source": "curated_case", "label_version": "1",
        "prediction": {"label": "benign"}, "gateway_action": "forwarded",
    }) + "\n", encoding="utf-8")
    for bad in ("", "unknown"):
        metadata = tmp_path / "metadata.json"
        metadata.write_text(json.dumps({
            "campaign_id": "offline-parity", "source": "fixture", "lab_id": "example",
            "lab_profile": "default", "attack_type": bad, "gateway_mode": "block",
            "detector": {"name": "rules", "version": "v0", "threshold": 0.5},
            "baseline_version": None,
        }), encoding="utf-8")
        with pytest.raises(ValueError):
            archive.create_archive(metadata, samples, tmp_path / f"archive-{bad or 'empty'}")
        with pytest.raises(ValueError):
            evaluate.binary_metrics([{"labels": {"is_attack": True},
                                      "prediction": {"label": "benign"}, "attack_type": bad}])
        with pytest.raises(ValueError):
            reevaluate._record_attack_type({"campaign_id": "c", "config": {"attack_type": bad}})
        with pytest.raises(ValueError):
            review._review_row({"attack_type": bad, "request_id": "r"}, frozenset())

    with pytest.raises(ValueError):
        normalize_attack_type(None)
    with pytest.raises(ValueError):
        normalize_attack_type("unknown")
    with pytest.raises(ModelProfileError):
        load_catalog(tmp_path / "missing.json")
