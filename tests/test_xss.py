"""Phase 1 测试：反射型 XSS 规则包、真值验证器、靶场清单与前端类型选择。"""
from __future__ import annotations

import json
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from artex_adapter.capture import classify_family
from dashboard import labs, server
from gateway import proxy
from gateway.config import GatewayConfig
from gateway.detector.base import DetectionResult
from gateway.detector.rules_v0 import RulesDetector
from gateway.normalize import normalize_request
from groundtruth.attack_types import ATTACK_TYPES, get_attack_type
from groundtruth.collector import GroundTruth
from groundtruth.criteria import confirm_truth
from groundtruth.truth_verifiers import XssReflectionProvider


def _req(query=None, path="/vulnerabilities/xss_r/", headers=None, body=b""):
    return normalize_request(
        request_id="r-x", campaign_id="c-x", lab_id="dvwa", method="GET",
        host="dvwa.lab.local", path=path, query=query or {}, headers=headers or {},
        body=body, client_ip="127.0.0.1", timestamp="2026-12-23T00:00:00Z",
    )


def test_xss_registry_and_manifests_declare_phase1_support():
    families = get_attack_type("xss").families
    assert {"script", "event", "attribute", "javascript_uri", "svg"} <= set(families)
    for lab_id in ("dvwa", "bwapp", "juice-shop"):
        manifest = labs.load_manifest(lab_id)
        assert "xss" in manifest["attack_types"]
        section = manifest["attack_types"]["xss"]
        assert section["goal"]
        assert "response_reflection" == section.get("truth_verifier")
        assert isinstance(section["routes"], list) and section["routes"]
        levels = section.get("security_levels") or {}
        targets = list(levels.values()) if levels else [section]
        for target in targets:
            assert {"baselines", "payloads", "path"} <= set(target)
            assert (labs.LABS_ROOT.parent / target["baselines"]).exists()
            assert (labs.LABS_ROOT.parent / target["payloads"]).exists()
        catalog = json.loads((labs.LABS_ROOT / "catalog.json").read_text(encoding="utf-8"))
        assert "xss" in catalog["labs"][lab_id]["attack_types"]


def test_server_resolves_xss_profile_and_truth_verifier():
    profile = server._profile("dvwa", "high", "xss")
    assert profile["attack_type"] == "xss"
    assert profile["path"] == "/vulnerabilities/xss_r/"
    provider = server._truth_provider("dvwa", profile, "groundtruth/baselines.json", "xss")
    assert isinstance(provider, XssReflectionProvider)
    specs = server._baseline_specs("dvwa", "low", "xss")
    assert specs and specs[0]["param"] == "name"


def test_xss_rules_detect_payloads_and_avoid_plain_text():
    detector = RulesDetector()
    for payload, family in (
        ("<script>alert('gt_abc123')</script>", "script"),
        ('<img src=x onerror="alert(1)">', "event"),
        ("<a href=\"javascript:alert(1)\">x</a>", "javascript_uri"),
        ("<svg onload=alert(1)>", "svg"),
    ):
        result = detector.detect(_req({"name": [payload]}))
        assert result.attack_type == "xss"
        assert result.label == "xss"
        assert classify_family(result.hits, "xss", payload) == family
    benign = detector.detect(_req({"name": ["Alice"]}))
    assert benign.label == "benign"
    assert detector.detect(_req({"q": ["search for one=1 online"]})).label == "benign"


def test_xss_truth_requires_unescaped_executable_reflection_bound_to_request():
    provider = XssReflectionProvider()
    payload = "<script>alert('gt_nonce1234')</script>"
    candidate = {"raw": payload, "decoded": payload, "name": "name"}
    truth = provider.verdict(
        "r-1", key="k", payload_candidates=[candidate],
    )
    # 没有响应正文：即使载荷是 XSS 也不算成功。
    assert truth.success is False

    responses = {
        "ok": "<pre>Hello " + payload + "</pre>",
        "escaped": "<pre>Hello &lt;script&gt;alert(&#39;gt_nonce1234&#39;)&lt;/script&gt;</pre>",
        "marker_only": "<pre>Hello gt_nonce1234</pre>",
        "plain": "<pre>Hello gt_other9999</pre>",
    }
    results = {}
    for name, text in responses.items():
        p = XssReflectionProvider(response_lookup=lambda rid, t=text: t)
        results[name] = p.verdict("r-1", key="k", payload_candidates=[candidate])
    assert results["ok"].success is True
    assert results["ok"].evidence == ["xss_reflected"]
    assert results["ok"].details["marker"] == "gt_nonce1234"
    assert results["escaped"].success is False
    assert results["marker_only"].success is False
    assert results["plain"].success is False

    # 响应里只有与本次请求无关的 <script> 关键字也不算成功。
    unrelated = XssReflectionProvider(response_lookup=lambda rid: "<script>var a=1;</script>")
    assert unrelated.verdict(
        "r-1", key="k", payload_candidates=[{"raw": "Alice", "decoded": "Alice", "name": "name"}],
    ).success is False


def test_xss_truth_baseline_comparison_rejects_known_content():
    payload = "<img src=x onerror=\"alert('gt_base1234')\">"
    candidate = {"raw": payload, "decoded": payload, "name": "name"}
    provider = XssReflectionProvider()
    provider.capture_baseline_response("k", "<html>baseline</html>")
    # 与基线完全相同的响应不算反射成功。
    provider.response_lookup = lambda rid: "<html>baseline</html>"
    same = provider.verdict("r-1", key="k", payload_candidates=[candidate])
    assert same.success is False
    # 基线里本来就有相同载荷时也不算本次注入成功。
    provider2 = XssReflectionProvider()
    provider2.capture_baseline_response("k", "<pre>" + payload + "</pre>")
    provider2.response_lookup = lambda rid: "<pre>Hello " + payload + "</pre>"
    assert provider2.verdict("r-1", key="k", payload_candidates=[candidate]).success is False


def test_xss_confirm_truth_requires_matching_candidate():
    truth = GroundTruth(
        request_id="r-1", success=True, evidence=["xss_reflected"], confidence="high",
        attack_type="xss",
        details={"payload": "<script>alert('gt_abc1234')</script>", "marker": "gt_abc1234"},
    )
    matching = [{"raw": "<script>alert('gt_abc1234')</script>",
                 "decoded": "<script>alert('gt_abc1234')</script>"}]
    assert confirm_truth(truth, matching).success is True
    mismatch = [{"raw": "Alice", "decoded": "Alice"}]
    assert confirm_truth(truth, mismatch).success is False


class _EchoUpstream:
    async def request(self, method, url, headers=None, content=None):
        return httpx.Response(200, content=b"<html>ok</html>")


def test_proxy_enables_xss_from_active_campaign_marker(monkeypatch, tmp_path):
    marker = tmp_path / "active-campaign.json"
    marker.write_text(json.dumps({
        "campaign_id": "c-xss", "lab_id": "dvwa", "attack_type": "xss",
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
        "/vulnerabilities/xss_r/?name=<script>alert('gt_x12345')</script>",
        headers={"host": "dvwa.lab.local"},
    )
    assert blocked.status_code == 403
    assert blocked.json()["reason"] == "xss"
    assert blocked.headers["x-gt-attack-type"] == "xss"

    benign = client.get("/vulnerabilities/xss_r/?name=Alice", headers={"host": "dvwa.lab.local"})
    assert benign.status_code == 200
    assert benign.headers["x-gt-label"] == "benign"
    assert benign.headers["x-gt-attack-type"] == "xss"
    records = [json.loads(line) for line in record_path.read_text(encoding="utf-8").splitlines()]
    assert records[-1]["detection"]["attack_type"] == "xss"


def test_replay_expands_nonce_and_frontend_exposes_attack_type():
    from artex_adapter import replay

    assert "{nonce}" in (Path(__file__).resolve().parents[1]
                         / "labs/dvwa/payloads-xss.jsonl").read_text(encoding="utf-8")
    # 构造一个简单客户端验证 _send 会替换 {nonce} 且写入 payload。
    captured = {}

    class _FakeResponse:
        status_code = 200
        headers = {"x-gt-request-id": "r-n", "x-gt-label": "xss", "x-gt-score": "0.95",
                   "x-gt-attack-type": "xss"}
        elapsed = type("E", (), {"total_seconds": lambda self: 0.001})()
        request = type("R", (), {"url": "http://gw/search?q=x", "headers": {}})()
        content = b"ok"

    class _FakeClient:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def request(self, *args, **kwargs):
            captured["params"] = kwargs.get("params")
            return _FakeResponse()

    original = replay.httpx.Client
    replay.httpx.Client = lambda *a, **k: _FakeClient()
    try:
        harness = replay.ReplayHarness("http://gw", campaign_id="c", lab_id="dvwa")
        harness.run([{
            "path": "/search", "method": "GET", "location": "query", "param": "q",
            "raw": "<script>alert('{nonce}')</script>",
            "decoded": "<script>alert('{nonce}')</script>", "family": "script",
        }])
    finally:
        replay.httpx.Client = original
    sent = captured["params"]["q"]
    assert "{nonce}" not in sent and "gt_" in sent

    root = Path(__file__).resolve().parents[1]
    html = (root / "dashboard/static/index.html").read_text(encoding="utf-8")
    js = (root / "dashboard/static/js/views/overview.js").read_text(encoding="utf-8")
    assert 'id="runAttackType"' in html
    assert "attack_type:" in js and "syncRunAttackTypeOptions" in js
    assert "runAttackType" in (root / "dashboard/static/js/views/overview.js").read_text(encoding="utf-8")
