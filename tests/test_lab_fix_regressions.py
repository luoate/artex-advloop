# 回归测试：本地靶场测试报告中修复的问题（拦截真值、回放隔离、编码转发、
# XXE 报错证据、会话刷新、SSRF/XXE 配置与 shell 脚本格式）。
from __future__ import annotations

import base64
import json
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from artex_adapter.replay import ReplayHarness, ReplaySample, seed_id_for
from dashboard import labs
from gateway import proxy
from gateway.config import GatewayConfig
from gateway.detector import RulesDetector
from groundtruth.collector import GroundTruth, endpoint_key
from groundtruth.criteria import confirm_truth
from groundtruth.truth_verifiers import XxeProvider
from loop import automation


def _replay_sample(request_id: str, raw: str, response: dict, family: str = "boolean") -> ReplaySample:
    return ReplaySample(
        sample_id="s-test",
        request_id=request_id,
        campaign_id="c-test",
        seed_id=seed_id_for(raw),
        lab="lab",
        source="replay",
        payload={"raw": raw, "decoded": raw, "location": "query", "param": "id", "family": family},
        request={"method": "GET", "url": "http://gw/search?id=1", "headers": {}},
        response=response,
        prediction={"label": "sqli", "score": 0.9, "hits": [], "attack_type": "sqli"},
    )


class _StubProvider:
    def __init__(self):
        self.calls = []

    def verdict(self, request_id, **kwargs):
        self.calls.append(request_id)
        return GroundTruth(request_id=request_id, success=False, attack_type="xxe")


def test_proxy_forces_identity_accept_encoding(monkeypatch, tmp_path):
    seen = {}

    class _Upstream:
        async def request(self, method, url, headers=None, content=None):
            seen.update({k.lower(): v for k, v in (headers or {}).items()})
            return httpx.Response(200, content=b"ok", headers={"content-type": "text/plain"})

    monkeypatch.setattr(proxy, "state", {
        "config": GatewayConfig(
            mode="observe",
            upstreams={"bwapp": "http://127.0.0.1:18084"},
            default_upstream="http://127.0.0.1:18084",
            record_path=str(tmp_path / "requests.jsonl"),
        ),
        "detector": RulesDetector(),
        "client": _Upstream(),
        "record_path": tmp_path / "requests.jsonl",
    })
    from fastapi.testclient import TestClient
    response = TestClient(proxy.app).get(
        "/search?q=apple",
        headers={"host": "bwapp.lab.local", "accept-encoding": "gzip, deflate, br"},
    )
    assert response.status_code == 200
    assert seen.get("accept-encoding") == "identity"


def test_xxe_error_based_requires_external_entity_load_error():
    markup = (
        "<b>Warning</b>: simplexml_load_string(): I/O warning : "
        "failed to load external entity &quot;file:///nonexistent&quot;"
    )
    xml = (
        "<?xml version='1.0'?><!DOCTYPE foo ["
        "<!ENTITY % xxe SYSTEM 'file:///nonexistent'>%xxe;]><reset/>"
    )
    candidates = [{"raw": xml, "decoded": xml, "name": "secret"}]
    provider = XxeProvider(response_lookup=lambda rid: markup)
    truth = provider.verdict("r-xxe-err", payload_candidates=candidates)
    assert truth.success is True and truth.evidence == ["error_based"]
    assert confirm_truth(truth, candidates).success is True

    # 普通 XML 语法错误（没有外部实体加载失败标记）不算成功。
    plain = XxeProvider(response_lookup=lambda rid: "simplexml_load_string(): syntax error")
    assert plain.verdict("r-plain", payload_candidates=candidates).success is False

    # 基线本身已包含该报错时不能算本次成功。
    polluted = XxeProvider(response_lookup=lambda rid: markup)
    polluted.capture_baseline_response("k", markup)
    assert polluted.verdict("r-polluted", key="k", payload_candidates=candidates).success is False


def test_replay_isolates_single_payload_timeout():
    harness = ReplayHarness("http://gw", campaign_id="c-test", lab_id="lab")

    def fake_send(self, client, payload):
        if payload.get("fail"):
            raise httpx.ReadTimeout("timed out")
        return _replay_sample("r-ok", payload["raw"], {"status": 200, "body_b64": "", "headers": {}})

    harness._send = fake_send.__get__(harness, ReplayHarness)
    samples = harness.run([
        {"raw": "1'", "fail": True},
        {"raw": "2'", "fail": False},
    ])
    assert len(samples) == 2
    assert samples[0].request_id == ""
    assert "ReadTimeout" in samples[0].response["error"]
    assert samples[1].request_id == "r-ok"


def test_simulated_campaign_assigns_attack_type_to_blocked_and_error_samples(tmp_path, monkeypatch):
    monkeypatch.setattr(automation, "CAMPAIGN_DIR", str(tmp_path / "campaigns"))
    monkeypatch.setattr(automation, "SAMPLE_DIR", str(tmp_path / "samples"))
    monkeypatch.setattr(automation, "capture_baseline", lambda *a, **k: {"ok": True})

    blocked_body = base64.b64encode(b'{"blocked": true, "reason": "xxe"}').decode()
    error_sample = _replay_sample(
        "", "<?xml version='1.0'?><!DOCTYPE foo [<!ENTITY xxe SYSTEM 'file:///x'>]>",
        {"status": None, "body_b64": "", "duration_ms": 10000.0, "headers": {}},
        family="error_based",
    )
    error_sample.response["error"] = "ReadTimeout: timed out"
    blocked_sample = _replay_sample(
        "r-blocked", "<?xml version='1.0'?><!DOCTYPE foo [<!ENTITY xxe SYSTEM 'file:///x'>]>",
        {"status": 403, "body_b64": blocked_body, "headers": {}},
        family="error_based",
    )
    good_sample = _replay_sample(
        "r-good", "<?xml version='1.0'?><!DOCTYPE foo [<!ENTITY xxe SYSTEM 'file:///x'>]>",
        {"status": 200, "body_b64": "", "headers": {}},
        family="error_based",
    )

    class _Harness:
        def __init__(self, *args, **kwargs):
            pass

        def run(self, payloads):
            return [error_sample, blocked_sample, good_sample]

    monkeypatch.setattr(automation, "ReplayHarness", _Harness)
    payloads = tmp_path / "payloads.jsonl"
    payloads.write_text("\n".join(json.dumps({"path": "/x", "raw": "x"}) for _ in range(3)), encoding="utf-8")
    provider = _StubProvider()
    state = automation.CampaignState(campaign_id="c-fix", mode="simulated", attack_type="xxe")
    result = automation.run_simulated_campaign(
        state,
        payloads_path=str(payloads),
        provider=provider,
        gateway_url="http://gw",
        lab_id="bwapp",
        baseline_specs=[],
        record_path=str(tmp_path / "requests.jsonl"),
        attack_type="xxe",
    )
    assert result.stage == "done"
    assert result.samples == 3
    assert provider.calls == ["r-good"]
    rows = [
        json.loads(line)
        for line in (tmp_path / "samples" / "c-fix.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert [row["response"].get("error") is not None for row in rows] == [True, False, False]
    for row in rows:
        assert row["ground_truth"]["success"] is False
        assert row["ground_truth"]["attack_type"] == "xxe"


def test_replay_payload_meta_keeps_file_upload_and_json_fields():
    upload = ReplayHarness._payload_meta(
        {
            "family": "content_type",
            "filename": "gt_x.php",
            "content": "image placeholder gt_x",
            "content_type": "image/jpeg",
        },
        "image placeholder gt_x",
        "image placeholder gt_x",
        "file-upload",
        "file",
    )
    assert upload["filename"] == "gt_x.php"
    assert upload["content"] == "image placeholder gt_x"
    assert upload["content_type"] == "image/jpeg"
    json_meta = ReplayHarness._payload_meta(
        {"family": "boolean", "json": {"username": "a", "password": {"$ne": "x"}}},
        "x", "x", "body-json", "password",
    )
    assert set(json_meta["extra"]) == {"username", "password"}


def test_sample_endpoint_key_uses_xml_and_extra_fields():
    sample = SimpleNamespace(
        request={"method": "POST", "url": "http://gw/xxe-2.php"},
        payload={"location": "xml", "param": "secret", "extra": {"login": "bee"}},
    )
    key = automation._sample_endpoint_key("bwapp", sample)
    assert key == endpoint_key("bwapp", "POST", "/xxe-2.php", ["login", "secret"])


def test_start_for_experiment_refreshes_session_when_lab_already_running(monkeypatch):
    spec = labs.LabSpec(
        lab_id="dvwa", name="DVWA", kind="docker",
        health_url="http://127.0.0.1:18081/login.php",
        start_cmd="bash labs-docker.sh dvwa start",
        stop_cmd="bash labs-docker.sh dvwa stop",
    )
    monkeypatch.setitem(labs.CATALOG, "dvwa", spec)
    monkeypatch.setattr(labs, "health", lambda *args, **kwargs: {"ok": True})
    calls = []
    monkeypatch.setattr(labs, "_run", lambda cmd, timeout=0: calls.append(cmd) or {"ok": True})
    result = labs.start_for_experiment("dvwa")
    assert calls == [spec.start_cmd]
    assert result["ok"] is True
    assert result["already_running"] is True
    assert result["running"] is True


def test_ssrf_cloud_metadata_payloads_bind_oast_callback_token():
    for lab_id in ("dvwa", "vulnado", "bwapp"):
        rows = [
            json.loads(line)
            for line in Path(f"labs/{lab_id}/payloads-ssrf.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        cloud = [row for row in rows if row.get("family") == "cloud_metadata"]
        assert cloud, lab_id
        raw = cloud[0]["raw"]
        assert "169.254.169.254" in raw
        assert "{oast_base}" in raw and "{nonce}" in raw


def test_sqli_labs_gt_prepend_tags_connections_with_weakmap():
    text = Path("labs/sqli-labs/gt-prepend.php").read_text(encoding="utf-8")
    assert "new WeakMap()" in text
    assert "$GLOBALS['__gt_tagged'][$link] = $rid" in text


def test_labs_docker_script_keeps_lf_line_endings():
    data = Path("scripts/labs-docker.sh").read_bytes()
    assert b"\r\n" not in data


def test_bwapp_compose_mounts_nusoap_and_host_ingress():
    text = Path("labs/bwapp/compose.yaml").read_text(encoding="utf-8")
    assert "./app/soap/nusoap.php:/var/www/html/soap/nusoap.php:ro" in text
    assert "host-ingress" in text
