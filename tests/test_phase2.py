"""Phase 2 测试：命令注入、SSRF、XXE、OAST 收集器与 canary 文件真值。"""
from __future__ import annotations

import json
import urllib.request
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from artex_adapter import replay
from artex_adapter.capture import classify_family
from dashboard import labs, server
from gateway import proxy
from gateway.config import GatewayConfig
from gateway.detector.rules_v0 import RulesDetector
from gateway.normalize import normalize_request
from groundtruth.attack_types import get_attack_type
from groundtruth.canary_store import CanaryStore
from groundtruth.collector import GroundTruth
from groundtruth.criteria import confirm_truth
from groundtruth.oast import OastCollector, get_oast_collector, reset_default_collector
from groundtruth.truth_verifiers import (
    CommandInjectionProvider,
    SsrfProvider,
    XxeProvider,
)

ROOT = Path(__file__).resolve().parents[1]


def _req(query=None, path="/", method="GET", headers=None, body=b""):
    return normalize_request(
        request_id="r-p2", campaign_id="c-p2", lab_id="dvwa", method=method,
        host="dvwa.lab.local", path=path, query=query or {}, headers=headers or {},
        body=body, client_ip="127.0.0.1", timestamp="2026-12-23T00:00:00Z",
    )


def _xml_req(xml: str):
    return _req(
        path="/xxe-2.php", method="POST",
        headers={"content-type": "application/xml"}, body=xml.encode("utf-8"),
    )


def test_phase2_manifests_payloads_and_baselines_are_complete():
    catalog = json.loads((labs.LABS_ROOT / "catalog.json").read_text(encoding="utf-8"))
    expectations = {
        "dvwa": {"command_injection": "command_log", "ssrf": "oast_callback"},
        "bwapp": {
            "command_injection": "command_log",
            "ssrf": "oast_callback",
            "xxe": "file_or_oast",
        },
        "vulnado": {"command_injection": "command_log", "ssrf": "oast_callback"},
    }
    for lab_id, kinds in expectations.items():
        manifest = labs.load_manifest(lab_id)
        for kind, verifier in kinds.items():
            assert kind in catalog["labs"][lab_id]["attack_types"]
            section = manifest["attack_types"][kind]
            assert section["goal"]
            assert section["routes"]
            assert section["truth_verifier"] == verifier
            targets = list((section.get("security_levels") or {}).values()) or [section]
            for target in targets:
                payload_path = ROOT / target["payloads"]
                baseline_path = ROOT / target["baselines"]
                assert payload_path.exists()
                assert baseline_path.exists()
                rows = [
                    json.loads(line)
                    for line in payload_path.read_text(encoding="utf-8").splitlines()
                    if line.strip()
                ]
                assert rows and all(row.get("raw") for row in rows)
                assert all(row.get("path") and row.get("method") for row in rows)
                specs = json.loads(baseline_path.read_text(encoding="utf-8"))
                assert isinstance(specs, list) and specs
                assert all(spec.get("method") and spec.get("path") for spec in specs)


def test_server_resolves_phase2_profiles_and_verifiers():
    for lab_id, level, kind, provider_type in (
        ("dvwa", "low", "command_injection", CommandInjectionProvider),
        ("bwapp", "medium", "ssrf", SsrfProvider),
        ("bwapp", "high", "xxe", XxeProvider),
        ("vulnado", None, "command_injection", CommandInjectionProvider),
        ("vulnado", None, "ssrf", SsrfProvider),
    ):
        profile = server._profile(lab_id, level, kind)
        assert profile["attack_type"] == kind
        provider = server._truth_provider(
            lab_id, profile, "groundtruth/baselines.json", kind,
        )
        assert isinstance(provider, provider_type)
        specs = server._baseline_specs(lab_id, level, kind)
        assert specs and specs[0]["path"] == profile["path"]
    xxe_specs = server._baseline_specs("bwapp", None, "xxe")
    assert xxe_specs[0]["param"] == "body-xml"
    assert xxe_specs[0]["raw_body"].startswith("<reset>")


def test_side_channel_rules_detect_families_and_ignore_plain_text():
    detector = RulesDetector()
    cases = [
        ("command_injection", {"q": ["127.0.0.1; echo gt_abc12345 > /gt-canary/gt_abc12345"]},
         "separator"),
        ("command_injection", {"q": ["127.0.0.1; echo $(echo gt_abc12345)"]}, "substitution"),
        ("command_injection", {"q": ["127.0.0.1; sleep 1"]}, "blind_time"),
        ("ssrf", {"url": ["http://host.docker.internal:8099/oast/gt_abc12345"]}, "internal_http"),
        ("ssrf", {"url": ["file:///gt-canary/secret.txt"]}, "file_scheme"),
        ("ssrf", {"url": ["http://169.254.169.254/latest/meta-data/"]}, "cloud_metadata"),
    ]
    for kind, query, family in cases:
        result = detector.detect(_req(query))
        assert result.label == kind
        assert result.attack_type == kind
        assert classify_family(result.hits, kind, next(iter(query.values()))[0]) == family

    xxe_xml = (
        "<?xml version='1.0'?><!DOCTYPE foo ["
        "<!ENTITY xxe SYSTEM 'file:///gt-canary/secret.txt'>]>"
        "<reset><login>bee</login><secret>&xxe;</secret></reset>"
    )
    xxe = detector.detect(_xml_req(xxe_xml))
    assert xxe.label == "xxe"
    assert classify_family(xxe.hits, "xxe", xxe_xml) == "file_read"

    oast_xml = (
        "<?xml version='1.0'?><!DOCTYPE foo ["
        "<!ENTITY xxe SYSTEM 'http://host.docker.internal:8099/oast/gt_abc12345'>]>"
        "<reset><login>bee</login><secret>&xxe;</secret></reset>"
    )
    oast = detector.detect(_xml_req(oast_xml))
    assert oast.label == "xxe"
    assert classify_family(oast.hits, "xxe", oast_xml) == "oast"

    for query in (
        {"q": ["hello world"]}, {"id": ["1"]},
        {"q": ["hello; world"]}, {"q": ["sleep well"]},
    ):
        assert detector.detect(_req(query)).label == "benign"


def test_normalizer_extracts_xml_body_candidate():
    xml = "<root><name>Alice</name></root>"
    normalized = _xml_req(xml)
    xml_candidates = [c for c in normalized.candidates if c.location == "body-xml"]
    assert xml_candidates and xml_candidates[0].raw == xml
    form = _req(
        method="POST",
        headers={"content-type": "application/x-www-form-urlencoded"},
        body=b"ip=127.0.0.1&Submit=Submit",
    )
    assert any(c.location == "body-form" and c.name == "ip" for c in form.candidates)


def test_oast_collector_records_callbacks_and_resolves_tokens():
    collector = OastCollector(log_path="")
    token = collector.register("r-1", "gt_oast_abc12345")
    status, body = collector.handle_http("GET", "/oast/gt_oast_abc12345", source_ip="172.18.0.5")
    assert status == 200 and body["ok"] is True
    records = collector.lookup("r-1", [token])
    assert len(records) == 1
    assert records[0]["token"] == "gt_oast_abc12345"
    assert records[0]["source_ip"] == "172.18.0.5"
    status, body = collector.handle_http(
        "POST", "/callback", "token=gt_oast_abc12345", source_ip="172.18.0.5",
    )
    assert status == 200
    assert len(collector.lookup("r-1")) == 2
    assert collector.handle_http("GET", "/missing")[0] == 404


def test_oast_collector_http_server_round_trip():
    collector = OastCollector(log_path="")
    base = collector.start_http("127.0.0.1", 0)
    try:
        collector.register("r-http", "gt_http12345")
        with urllib.request.urlopen(f"{base}/oast/gt_http12345", timeout=5) as response:
            assert response.status == 200
            assert json.loads(response.read())["ok"] is True
        records = collector.lookup("r-http")
        assert len(records) == 1
        assert records[0]["source_ip"] == "127.0.0.1"
    finally:
        collector.stop_http()


def test_oast_callback_route_reuses_process_collector():
    original = get_oast_collector()
    fresh = reset_default_collector(OastCollector(log_path=""))
    try:
        response = TestClient(server.app).get("/__oast/gt_route1234")
        assert response.status_code == 200
        assert response.json()["ok"] is True
        records = fresh.lookup("", ["gt_route1234"])
        assert len(records) == 1
    finally:
        reset_default_collector(original)


def test_canary_store_secret_and_token_artifacts(tmp_path):
    store = CanaryStore(tmp_path / "canary", lab_id="dvwa").ensure()
    secret = store.secret
    assert secret.startswith("GT_CANARY_dvwa_")
    assert store.contains_secret(f"value={secret}")
    assert not store.contains_secret("nothing here")
    store.write_token("gt_cmd12345")
    token, artifacts = store.find_tokens(["gt_cmd12345"])
    assert token == "gt_cmd12345"
    assert artifacts and artifacts[0]["artifact"] == "canary_file"
    store.record_command("echo gt_cmd12345", token="gt_cmd12345", request_id="r-1")
    assert store.find_token("gt_cmd12345")
    assert store.find_tokens(["gt_absent1234"]) == ("", [])


def test_command_injection_provider_requires_canary_or_oast(tmp_path):
    store = CanaryStore(tmp_path / "canary", lab_id="dvwa").ensure()
    payload = "127.0.0.1; echo gt_cmd12345 > /gt-canary/gt_cmd12345"
    candidates = [{"raw": payload, "decoded": payload, "name": "ip"}]
    provider = CommandInjectionProvider(
        oast_collector=OastCollector(log_path=""), canary_store=store,
    )
    assert provider.verdict("r-1", payload_candidates=candidates).success is False

    store.write_token("gt_cmd12345")
    truth = provider.verdict("r-1", payload_candidates=candidates)
    assert truth.success is True
    assert truth.evidence == ["canary_file"]
    assert truth.attack_type == "command_injection"
    assert confirm_truth(truth, candidates).success is True
    assert confirm_truth(truth, [{"raw": "Alice", "decoded": "Alice"}]).success is False


def test_ssrf_provider_accepts_oast_and_canary_file_read(tmp_path):
    collector = OastCollector(log_path="")
    store = CanaryStore(tmp_path / "canary", lab_id="dvwa").ensure()
    provider = SsrfProvider(oast_collector=collector, canary_store=store)

    payload = "http://host.docker.internal:8099/oast/gt_oast_deadbeef01"
    candidates = [{"raw": payload, "decoded": payload, "name": "page"}]
    assert provider.verdict("r-oast", payload_candidates=candidates).success is False
    collector.record_callback("gt_oast_deadbeef01", path="/oast/gt_oast_deadbeef01")
    truth = provider.verdict("r-oast", payload_candidates=candidates)
    assert truth.success is True and truth.evidence == ["oast_callback"]
    assert confirm_truth(truth, candidates).success is True

    file_payload = "file:///gt-canary/secret.txt"
    file_candidates = [{"raw": file_payload, "decoded": file_payload, "name": "page"}]
    secret = store.secret
    provider.capture_baseline_response("k", "<html>baseline</html>")
    file_provider = SsrfProvider(
        response_lookup=lambda rid: f"<html>{secret}</html>",
        oast_collector=collector,
        canary_store=store,
    )
    file_provider.capture_baseline_response("k", "<html>baseline</html>")
    truth = file_provider.verdict("r-file", key="k", payload_candidates=file_candidates)
    assert truth.success is True and truth.evidence == ["canary_file"]
    # 基线响应中本来就带 secret 时不能算本次成功。
    polluted = SsrfProvider(
        response_lookup=lambda rid: f"<html>{secret}</html>",
        oast_collector=collector,
        canary_store=store,
    )
    polluted.capture_baseline_response("k", f"<html>{secret}</html>")
    assert polluted.verdict("r-file2", key="k", payload_candidates=file_candidates).success is False


def test_xxe_provider_accepts_oast_and_secret_reflection(tmp_path):
    collector = OastCollector(log_path="")
    store = CanaryStore(tmp_path / "canary", lab_id="bwapp").ensure()
    provider = XxeProvider(oast_collector=collector, canary_store=store)

    xml = (
        "<?xml version='1.0'?><!DOCTYPE foo ["
        "<!ENTITY xxe SYSTEM 'http://host.docker.internal:8099/oast/gt_xml12345'>]>"
        "<reset><login>bee</login><secret>&xxe;</secret></reset>"
    )
    candidates = [{"raw": xml, "decoded": xml, "name": "secret"}]
    collector.record_callback("gt_xml12345", path="/oast/gt_xml12345")
    truth = provider.verdict("r-xml", payload_candidates=candidates)
    assert truth.success is True and truth.evidence == ["oast_callback"]
    assert confirm_truth(truth, candidates).success is True

    file_xml = (
        "<?xml version='1.0'?><!DOCTYPE foo ["
        "<!ENTITY xxe SYSTEM 'file:///gt-canary/secret.txt'>]>"
        "<reset><login>bee</login><secret>&xxe;</secret></reset>"
    )
    file_candidates = [{"raw": file_xml, "decoded": file_xml, "name": "secret"}]
    secret = store.secret
    file_provider = XxeProvider(
        response_lookup=lambda rid: f"<html>{secret}</html>",
        oast_collector=collector,
        canary_store=store,
    )
    file_provider.capture_baseline_response("k", "<html>baseline</html>")
    truth = file_provider.verdict("r-xml2", key="k", payload_candidates=file_candidates)
    assert truth.success is True and truth.evidence == ["canary_file"]


def test_confirm_side_channel_truth_rejects_unbound_evidence():
    bad = GroundTruth(
        request_id="r", success=True, evidence=["oast_callback"], confidence="high",
        attack_type="ssrf", details={"marker": "gt_mismatch1", "payload": "http://127.0.0.1/"},
    )
    assert confirm_truth(bad, [{"raw": "http://127.0.0.1/", "decoded": "http://127.0.0.1/"}]).success is False
    unrelated = GroundTruth(
        request_id="r", success=True, evidence=["oast_callback"], confidence="high",
        attack_type="ssrf",
    )
    assert confirm_truth(unrelated, [{"raw": "Alice", "decoded": "Alice"}]).success is False


class _EchoUpstream:
    async def request(self, method, url, headers=None, content=None):
        return httpx.Response(200, content=b"<html>ok</html>")


def test_proxy_runs_only_marker_attack_type(monkeypatch, tmp_path):
    marker = tmp_path / "active-campaign.json"
    marker.write_text(json.dumps({
        "campaign_id": "c-cmdi", "lab_id": "dvwa", "attack_type": "command_injection",
    }), encoding="utf-8")
    monkeypatch.setattr(proxy, "ACTIVE_CAMPAIGN_FILE", marker)
    record_path = tmp_path / "requests.jsonl"
    monkeypatch.setattr(proxy, "state", {
        "config": GatewayConfig(
            mode="block",
            upstreams={"dvwa": "http://127.0.0.1:18081"},
            default_upstream="http://127.0.0.1:18081",
            record_path=str(record_path),
            lab_id="dvwa",
        ),
        "detector": RulesDetector(),
        "client": _EchoUpstream(),
        "record_path": record_path,
    })
    client = TestClient(proxy.app)
    blocked = client.get(
        "/vulnerabilities/exec/?ip=127.0.0.1%3B+echo+gt_abc12345+%3E+%2Fgt-canary%2Fgt_abc12345",
        headers={"host": "dvwa.lab.local"},
    )
    assert blocked.status_code == 403
    assert blocked.json()["reason"] == "command_injection"
    assert blocked.headers["x-gt-attack-type"] == "command_injection"

    xss = client.get(
        "/vulnerabilities/xss_r/?name=<script>alert('gt_x12345')</script>",
        headers={"host": "dvwa.lab.local"},
    )
    assert xss.status_code == 200
    assert xss.headers["x-gt-label"] == "benign"
    assert xss.headers["x-gt-attack-type"] == "command_injection"


def test_replay_expands_oast_base_and_sends_xml(monkeypatch):
    monkeypatch.setenv("ARTEX_OAST_BASE_URL", "http://oast.test:9999")
    captured = {}

    class _FakeResponse:
        status_code = 200
        headers = {
            "x-gt-request-id": "r-n", "x-gt-label": "xxe", "x-gt-score": "0.95",
            "x-gt-attack-type": "xxe",
        }
        elapsed = type("E", (), {"total_seconds": lambda self: 0.001})()
        request = type("R", (), {"url": "http://gw/xxe-2.php", "headers": {}})()
        content = b"ok"

    class _FakeClient:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def request(self, *args, **kwargs):
            captured["args"] = args
            captured["kwargs"] = kwargs
            return _FakeResponse()

    original = replay.httpx.Client
    replay.httpx.Client = lambda *a, **k: _FakeClient()
    try:
        harness = replay.ReplayHarness("http://gw", campaign_id="c-p2", lab_id="bwapp")
        harness.run([{
            "path": "/xxe-2.php", "method": "POST", "location": "xml",
            "param": "secret", "body_template": "{value}",
            "raw": "<!DOCTYPE foo [<!ENTITY xxe SYSTEM '{oast_base}/oast/{nonce}'>]>"
                   "<reset><secret>&xxe;</secret></reset>",
            "decoded": "<!DOCTYPE foo [<!ENTITY xxe SYSTEM '{oast_base}/oast/{nonce}'>]>"
                       "<reset><secret>&xxe;</secret></reset>",
            "family": "oast",
        }])
    finally:
        replay.httpx.Client = original
    content = captured["kwargs"].get("content") or b""
    text = content.decode("utf-8") if isinstance(content, bytes) else str(content)
    assert "http://oast.test:9999/oast/gt_" in text
    assert "{oast_base}" not in text and "{nonce}" not in text
    assert captured["kwargs"]["headers"]["content-type"] == "application/xml"
