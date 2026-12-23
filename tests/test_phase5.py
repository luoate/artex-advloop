"""Phase 5 测试：开放重定向、CSRF 浏览器验证与 WebGoat/Django.nV 靶场接入。"""
from __future__ import annotations

import json
from pathlib import Path

from artex_adapter.capture import classify_family
from dashboard import labs, server
from gateway.detector.rules_v0 import RulesDetector
from gateway.normalize import normalize_request
from gateway.ports import COMPOSE_GATEWAYS, HOST_GATEWAYS
from groundtruth.attack_types import get_attack_type
from groundtruth.collector import JsonlQueryLogProvider
from groundtruth.criteria import confirm_truth
from groundtruth.side_channel import looks_like_csrf_candidate, looks_like_open_redirect
from groundtruth.truth_verifiers import (
    CsrfStateChangeProvider,
    OpenRedirectProvider,
)

ROOT = Path(__file__).resolve().parents[1]


def _req(query=None, *, method="GET", path="/", headers=None, body=b""):
    return normalize_request(
        request_id="r-p5", campaign_id="c-p5", lab_id="dvwa", method=method,
        host="dvwa.lab.local", path=path, query=query or {}, headers=headers or {},
        body=body, client_ip="127.0.0.1", timestamp="2026-12-23T00:00:00Z",
    )


def test_attack_type_registry_contains_open_redirect_and_csrf():
    assert get_attack_type("open_redirect").truth_verifier == "redirect_location"
    assert get_attack_type("csrf").truth_verifier == "state_change"
    assert get_attack_type("open_redirect").payload_path.endswith("payloads-open_redirect.jsonl")


def test_open_redirect_rules_and_families():
    detector = RulesDetector()
    cases = [
        ("https://evil.example/gt_ab12", "absolute_url"),
        ("//evil.example/gt_ab12", "scheme_relative"),
        ("/\\evil.example/gt_ab12", "backslash"),
        ("https%3a%2f%2fevil.example%2fgt_ab12", "encoded"),
        ("https://evil.example/gt_ab12?next=info.php", "keyword_bypass"),
    ]
    for value, family in cases:
        req = _req({"redirect": [value]})
        result = detector.detect(req)
        assert result.label == "open_redirect"
        assert result.attack_type == "open_redirect"
        assert classify_family(result.hits, "open_redirect", value) == family
    for query in (
        {"redirect": ["info.php?id=1"]},
        {"q": ["https://evil.example/gt_ab12"]},
        {"redirect": ["/local/page"]},
    ):
        assert detector.detect(_req(query)).label == "benign"


def test_open_redirect_provider_and_confirm_truth():
    req = _req({"redirect": ["https://evil.example/gt_ab12"]})
    candidates = req.candidates
    assert looks_like_open_redirect(candidates[0].decoded)

    def provider(location="https://evil.example/gt_ab12", status=302):
        return OpenRedirectProvider(
            candidates_lookup=lambda _rid: candidates,
            headers_lookup=lambda _rid: {"Location": location},
            status_lookup=lambda _rid: status,
        )

    success = provider().verdict("r-ok")
    assert success.success is True
    assert success.evidence == ["redirect_location"]
    assert success.details["marker"] == "gt_ab12"

    assert provider(status=200).verdict("r-200").success is False
    assert provider(location="/internal").verdict("r-internal").success is False
    mismatch = provider(location="https://evil.example/gt_other1").verdict("r-mismatch")
    assert mismatch.success is False
    assert mismatch.details["reason"] == "marker_not_in_location"

    rejected = confirm_truth(
        success.__class__(
            request_id="r-x", success=True, evidence=["redirect_location"],
            attack_type="open_redirect", details={"marker": "gt_ab12"},
        ),
        _req({"redirect": ["/internal"]}).candidates,
    )
    assert rejected.success is False


def test_csrf_rules_detect_sensitive_without_token_and_allow_token():
    detector = RulesDetector()
    body = b"password_new=gt_csrf1234&password_conf=gt_csrf1234&Change=Change"
    headers = {"content-type": "application/x-www-form-urlencoded"}
    req = _req(method="POST", path="/vulnerabilities/csrf/", headers=headers, body=body)
    result = detector.detect(req)
    assert result.label == "csrf"
    assert result.attack_type == "csrf"
    assert "csrf_password_change" in result.hits
    assert classify_family(result.hits, "csrf", "gt_csrf1234") == "state_change"

    token_req = _req(
        method="POST", path="/vulnerabilities/csrf/",
        headers={"content-type": "application/x-www-form-urlencoded"},
        body=b"password_new=gt_csrf1234&password_conf=gt_csrf1234&user_token=abc123",
    )
    assert detector.detect(token_req).label == "benign"
    assert not detector.detect(_req({"q": ["hello"]})).label == "csrf"


def test_csrf_provider_requires_browser_state_proof_or_browser_check():
    body = b"password_new=gt_csrf1234&password_conf=gt_csrf1234&Change=Change"
    headers = {"content-type": "application/x-www-form-urlencoded"}
    candidates = _req(
        method="POST", path="/vulnerabilities/csrf/", headers=headers, body=body,
    ).candidates
    assert any(looks_like_csrf_candidate(candidate) for candidate in candidates)

    proof_provider = CsrfStateChangeProvider(
        candidates_lookup=lambda _rid: candidates,
        state_proof_lookup=lambda rid: {
            "verified": True, "marker": "gt_csrf1234", "method": "browser_login",
        } if rid == "r-good" else {"verified": True, "marker": "gt_other", "method": "browser_login"},
    )
    ok = proof_provider.verdict("r-good")
    assert ok.success is True
    assert ok.evidence == ["state_change"]
    assert confirm_truth(ok, candidates).success is True

    wrong_marker = proof_provider.verdict("r-bad")
    assert wrong_marker.success is False
    assert wrong_marker.details["reason"] == "state_not_changed"

    calls = {"verify": 0, "restore": 0}

    def browser_runner(password, _config):
        calls["verify"] += 1
        assert password == "gt_csrf1234"
        return {"ok": True, "matched_text": "Valid password for 'admin'", "method": "browser_login"}

    def restore_runner(_config):
        calls["restore"] += 1

    browser_provider = CsrfStateChangeProvider(
        candidates_lookup=lambda _rid: candidates,
        browser_runner=browser_runner,
        restore_runner=restore_runner,
        state_verification={"verify_url": "http://127.0.0.1:18081/test_credentials.php"},
    )
    browser_result = browser_provider.verdict("r-browser")
    assert browser_result.success is True
    assert calls == {"verify": 1, "restore": 1}

    non_sensitive = _req({"q": ["hello"]}).candidates
    assert CsrfStateChangeProvider(
        candidates_lookup=lambda _rid: non_sensitive,
        state_proof_lookup=lambda _rid: {"verified": True},
    ).verdict("r-plain").success is False


def test_new_labs_are_integrated_with_profiles_and_truth_logs():
    manifests = labs.load_manifests()
    assert "webgoat" in manifests and "django-nv" in manifests
    for lab_id, path in (
        ("webgoat", "/WebGoat/SqlInjection/assignment5a"),
        ("django-nv", "/taskManager/search/"),
    ):
        manifest = manifests[lab_id]
        assert manifest["truth"]["kind"] == "jsonl_query_log"
        section = manifest["attack_types"]["sqli"]
        assert section["path"] == path
        assert section["routes"] == [path]
        assert section["goal"]
        for rel in (section["baselines"], section["payloads"]):
            assert (ROOT / rel).exists(), rel
        truth_log = ROOT / section["truth_log"]
        # 真值日志由容器在运行时写入且被 gitignore，仓库里只保留目录占位。
        assert truth_log.parent.is_dir(), section["truth_log"]
        rows = [
            json.loads(line)
            for line in (ROOT / section["payloads"]).read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        assert rows and all(row.get("raw") and row.get("path") and row.get("method") for row in rows)
        specs = json.loads((ROOT / section["baselines"]).read_text(encoding="utf-8"))
        assert specs and specs[0]["path"] == path

        profile = server._profile(lab_id, None, "sqli")
        provider = server._truth_provider(lab_id, profile, "groundtruth/baselines.json", "sqli")
        assert isinstance(provider, JsonlQueryLogProvider)
        assert provider.log_path == str(ROOT / section["truth_log"])
        assert server._baseline_specs(lab_id, None, "sqli")[0]["path"] == path

    catalog = json.loads((labs.LABS_ROOT / "catalog.json").read_text(encoding="utf-8"))
    for lab_id in ("webgoat", "django-nv"):
        entry = catalog["labs"][lab_id]
        assert entry["status"] == "integrated"
        assert entry["start_cmd"] and entry["stop_cmd"] and entry["reset_cmd"]
        assert entry["gateway_port"] and entry["upstream"]
        assert lab_id in {lab for _port, lab, _u, _d in HOST_GATEWAYS}
        assert lab_id in {lab for _port, lab, _u, _d in COMPOSE_GATEWAYS}
