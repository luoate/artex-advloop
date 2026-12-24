"""统一基线存储与 truth_verifier 工厂的 11 类闭环测试。"""
from __future__ import annotations

import json

import pytest

from groundtruth.attack_types import list_attack_types
from groundtruth.baseline_store import BaselineStore, migrate_legacy_baselines
from groundtruth.canary_store import CanaryStore
from groundtruth.collector import GeneralLogProvider, endpoint_key
from groundtruth.oast import OastCollector
from groundtruth.truth_verifiers import (
    CommandInjectionProvider,
    CsrfStateChangeProvider,
    FileUploadProvider,
    NosqlProvider,
    OpenRedirectProvider,
    PathTraversalProvider,
    SsrfProvider,
    SstiProvider,
    XssReflectionProvider,
    XxeProvider,
    create_truth_provider,
    registered_truth_verifiers,
)
from loop.reevaluate import _seed_archived_baselines

ATTACK_TYPES = [item["id"] for item in list_attack_types()]
SQL_LOG = """\
2026-12-11T12:00:00.000001Z\t   12 Query\tSET @gt_req='r-base'
2026-12-11T12:00:00.010000Z\t   12 Query\tSELECT * FROM users WHERE id = '1' LIMIT 0,1
2026-12-11T12:00:01.000001Z\t   13 Query\tSET @gt_req='r-atk'
2026-12-11T12:00:01.020000Z\t   13 Query\tSELECT * FROM users WHERE id = '1' OR 1=1-- ' LIMIT 0,1
"""


def test_truth_verifier_registry_covers_all_attack_types():
    expected = {item["truth_verifier"] for item in list_attack_types()}
    assert set(registered_truth_verifiers()) == expected
    for item in list_attack_types():
        provider = create_truth_provider(
            "test-lab",
            {"attack_type": item["id"], "truth": {"kind": "mysql_general_log", "path": "x.log"}},
            "",
            attack_type=item["id"],
            root="/tmp",
            default_log="x.log",
        )
        assert provider is not None


def _key(path: str = "/vuln") -> str:
    return endpoint_key("test-lab", "GET", path, ["q"])


def _roundtrip_sqli(tmp_path):
    log = tmp_path / "general.log"
    log.write_text(SQL_LOG, encoding="utf-8")
    baseline_file = tmp_path / "baselines.json"
    key = endpoint_key("sqli-labs", "GET", "/Less-1/", ["id"])
    provider = GeneralLogProvider(str(log), baseline_path=str(baseline_file))
    assert provider.capture_baseline(key, "r-base")
    reloaded = GeneralLogProvider(str(log), baseline_path=str(baseline_file))
    assert reloaded.has_baseline(key)
    truth = reloaded.verdict("r-atk", key=key)
    assert truth.success and "query_struct_diff" in truth.evidence


def _roundtrip_xss(tmp_path):
    baseline_file = tmp_path / "baselines.json"
    key = _key("/xss")
    provider = XssReflectionProvider(baseline_path=str(baseline_file))
    provider.capture_baseline_response(key, "<html>baseline</html>")
    payload = "<script>alert('gt_nonce1234')</script>"
    candidate = {"raw": payload, "decoded": payload, "name": "q"}
    reloaded = XssReflectionProvider(
        response_lookup=lambda rid: "<pre>" + payload + "</pre>",
        baseline_path=str(baseline_file),
    )
    assert reloaded.has_baseline(key)
    assert reloaded.baseline_text(key) == "<html>baseline</html>"
    truth = reloaded.verdict("r-xss", key=key, payload_candidates=[candidate])
    assert truth.success and truth.evidence == ["xss_reflected"]


def _roundtrip_command(tmp_path):
    baseline_file = tmp_path / "baselines.json"
    key = _key("/cmd")
    store = CanaryStore(tmp_path / "canary", lab_id="test-lab").ensure()
    token = "gt_cmd12345"
    store.write_token(token)
    provider = CommandInjectionProvider(
        baseline_path=str(baseline_file),
        canary_store=store,
        oast_collector=OastCollector(log_path=""),
    )
    provider.capture_baseline_response(key, "<html>clean</html>")
    payload = f"127.0.0.1; echo {token} > /gt-canary/{token}"
    reloaded = CommandInjectionProvider(
        baseline_path=str(baseline_file),
        canary_store=store,
        oast_collector=OastCollector(log_path=""),
    )
    assert reloaded.has_baseline(key)
    truth = reloaded.verdict(
        "r-cmd", key=key,
        payload_candidates=[{"raw": payload, "decoded": payload, "name": "ip"}],
    )
    assert truth.success and truth.evidence == ["canary_file"]


def _roundtrip_ssrf(tmp_path):
    baseline_file = tmp_path / "baselines.json"
    key = _key("/ssrf")
    collector = OastCollector(log_path="")
    token = "gt_oast_deadbeef01"
    collector.record_callback(token, path=f"/oast/{token}")
    provider = SsrfProvider(baseline_path=str(baseline_file), oast_collector=collector)
    provider.capture_baseline_response(key, "<html>clean</html>")
    payload = f"http://host.docker.internal:8099/oast/{token}"
    reloaded = SsrfProvider(baseline_path=str(baseline_file), oast_collector=collector)
    assert reloaded.has_baseline(key)
    truth = reloaded.verdict(
        "r-ssrf", key=key,
        payload_candidates=[{"raw": payload, "decoded": payload, "name": "url"}],
    )
    assert truth.success and truth.evidence == ["oast_callback"]


def _roundtrip_xxe(tmp_path):
    baseline_file = tmp_path / "baselines.json"
    key = _key("/xxe")
    collector = OastCollector(log_path="")
    token = "gt_xml12345"
    collector.record_callback(token, path=f"/oast/{token}")
    provider = XxeProvider(baseline_path=str(baseline_file), oast_collector=collector)
    provider.capture_baseline_response(key, "<html>clean</html>")
    xml = (
        "<?xml version='1.0'?><!DOCTYPE foo ["
        f"<!ENTITY xxe SYSTEM 'http://host.docker.internal:8099/oast/{token}'>]>"
        "<reset><login>bee</login><secret>&xxe;</secret></reset>"
    )
    reloaded = XxeProvider(baseline_path=str(baseline_file), oast_collector=collector)
    assert reloaded.has_baseline(key)
    truth = reloaded.verdict(
        "r-xxe", key=key,
        payload_candidates=[{"raw": xml, "decoded": xml, "name": "secret"}],
    )
    assert truth.success and truth.evidence == ["oast_callback"]


def _roundtrip_path_traversal(tmp_path):
    baseline_file = tmp_path / "baselines.json"
    key = _key("/download")
    store = CanaryStore(tmp_path / "canary", lab_id="test-lab").ensure()
    provider = PathTraversalProvider(
        baseline_path=str(baseline_file), canary_store=store,
    )
    provider.capture_baseline_response(key, "<html>clean baseline</html>")
    payload = "../../../../../gt-canary/secret.txt"
    reloaded = PathTraversalProvider(
        response_lookup=lambda rid: f"<html>{store.secret}</html>",
        baseline_path=str(baseline_file),
        canary_store=store,
    )
    assert reloaded.has_baseline(key)
    truth = reloaded.verdict(
        "r-pt", key=key,
        payload_candidates=[{"raw": payload, "decoded": payload, "name": "page"}],
    )
    assert truth.success and truth.evidence == ["file_marker"]


def _roundtrip_file_upload(tmp_path):
    baseline_file = tmp_path / "baselines.json"
    key = _key("/upload")
    marker = "gt_up12345"
    value = f"{marker}.php\ncontent-type: image/jpeg\n<?php echo '{marker}'; ?>"
    provider = FileUploadProvider(baseline_path=str(baseline_file))
    provider.capture_baseline_response(key, "<pre>upload page</pre>")
    reloaded = FileUploadProvider(
        response_lookup=lambda rid: f"<pre>/hackable/uploads/{marker}.php succesfully uploaded!</pre>",
        baseline_path=str(baseline_file),
    )
    assert reloaded.has_baseline(key)
    truth = reloaded.verdict(
        "r-up", key=key,
        payload_candidates=[{"raw": value, "decoded": value, "name": "uploaded"}],
    )
    assert truth.success and truth.evidence == ["upload_marker"]


def _roundtrip_nosql(tmp_path):
    baseline_file = tmp_path / "baselines.json"
    key = _key("/login")
    provider = NosqlProvider(baseline_path=str(baseline_file))
    provider.capture_baseline_response(key, "<html>clean</html>")
    reloaded = NosqlProvider(
        query_lookup=lambda rid: ['{"email":{"$ne":null}}'],
        baseline_path=str(baseline_file),
    )
    assert reloaded.has_baseline(key)
    truth = reloaded.verdict(
        "r-nosql", key=key,
        payload_candidates=[{"raw": "$ne", "decoded": "$ne", "name": "email"}],
    )
    assert truth.success and truth.evidence == ["nosql_log"]


def _roundtrip_ssti(tmp_path):
    baseline_file = tmp_path / "baselines.json"
    key = _key("/ssti")
    provider = SstiProvider(baseline_path=str(baseline_file))
    provider.capture_baseline_response(key, "<h1>profile</h1>")
    payload = "{{7*7}} gt_abc12345"
    reloaded = SstiProvider(
        response_lookup=lambda rid: "<h1>49 gt_abc12345</h1>",
        baseline_path=str(baseline_file),
    )
    assert reloaded.has_baseline(key)
    truth = reloaded.verdict(
        "r-ssti", key=key,
        payload_candidates=[{"raw": payload, "decoded": payload, "name": "name"}],
    )
    assert truth.success and truth.evidence == ["template_marker"]


def _roundtrip_open_redirect(tmp_path):
    baseline_file = tmp_path / "baselines.json"
    key = _key("/redirect")
    payload = "https://evil.example/gt_ab12"
    provider = OpenRedirectProvider(baseline_path=str(baseline_file))
    provider.capture_baseline_response(key, "<html>clean</html>")
    reloaded = OpenRedirectProvider(
        candidates_lookup=lambda rid: [{"raw": payload, "decoded": payload, "name": "redirect"}],
        headers_lookup=lambda rid: {"Location": payload},
        status_lookup=lambda rid: 302,
        baseline_path=str(baseline_file),
    )
    assert reloaded.has_baseline(key)
    truth = reloaded.verdict("r-or", key=key)
    assert truth.success and truth.evidence == ["redirect_location"]


def _roundtrip_csrf(tmp_path):
    baseline_file = tmp_path / "baselines.json"
    key = _key("/csrf")
    candidates = [
        {"raw": "gt_csrf1234", "decoded": "gt_csrf1234", "name": "password_new"},
        {"raw": "gt_csrf1234", "decoded": "gt_csrf1234", "name": "password_conf"},
    ]
    provider = CsrfStateChangeProvider(baseline_path=str(baseline_file))
    provider.capture_baseline_response(key, "<html>clean</html>")
    reloaded = CsrfStateChangeProvider(
        candidates_lookup=lambda rid: candidates,
        state_proof_lookup=lambda rid: {
            "verified": True, "marker": "gt_csrf1234", "method": "browser_login",
        },
        baseline_path=str(baseline_file),
    )
    assert reloaded.has_baseline(key)
    truth = reloaded.verdict("r-csrf", key=key)
    assert truth.success and truth.evidence == ["state_change"]


ROUNDTRIPS = {
    "sqli": _roundtrip_sqli,
    "xss": _roundtrip_xss,
    "command_injection": _roundtrip_command,
    "ssrf": _roundtrip_ssrf,
    "xxe": _roundtrip_xxe,
    "path_traversal": _roundtrip_path_traversal,
    "file_upload": _roundtrip_file_upload,
    "nosql": _roundtrip_nosql,
    "ssti": _roundtrip_ssti,
    "open_redirect": _roundtrip_open_redirect,
    "csrf": _roundtrip_csrf,
}


def test_all_attack_types_have_roundtrip_case():
    assert set(ROUNDTRIPS) == set(ATTACK_TYPES)


@pytest.mark.parametrize("attack_type", ATTACK_TYPES)
def test_baseline_capture_persist_reload_verdict_for_every_attack_type(tmp_path, attack_type):
    ROUNDTRIPS[attack_type](tmp_path)
    document = json.loads((tmp_path / "baselines.json").read_text(encoding="utf-8"))
    assert document["schema_version"] == 2
    assert attack_type in document["attack_types"]
    assert document["attack_types"][attack_type]


def test_baseline_store_merges_partitions_without_overwriting_others(tmp_path):
    path = tmp_path / "baselines.json"
    key = _key("/shared")
    BaselineStore(path, "sqli", kind="sql").save({
        key: {"request_id": "r-sql", "sqls": ["SELECT 1"], "duration_ms": 1.0},
    })
    BaselineStore(path, "xss", kind="text").save({key: "<html>clean</html>"})
    document = json.loads(path.read_text(encoding="utf-8"))
    assert set(document["attack_types"]) == {"sqli", "xss"}
    assert document["attack_types"]["sqli"][key]["sqls"] == ["SELECT 1"]
    assert document["attack_types"]["xss"][key]["text"] == "<html>clean</html>"


def test_legacy_flat_baseline_file_requires_explicit_migration(tmp_path):
    path = tmp_path / "baselines.json"
    legacy = {
        "dvna|GET|/x|id": {
            "request_id": "r-1", "sqls": ["SELECT * FROM Products WHERE id='1'"],
            "duration_ms": 20.0,
        },
        "dvna|GET|/x|id[$gt]": {
            "request_id": "r-op", "sqls": ["SELECT * FROM users WHERE id > '0'"],
            "duration_ms": 5.0,
        },
    }
    path.write_text(json.dumps(legacy), encoding="utf-8")
    with pytest.raises(ValueError):
        BaselineStore(path, "sqli", kind="sql").load()
    assert migrate_legacy_baselines(str(path)) == 1
    loaded = BaselineStore(path, "sqli", kind="sql").load()
    assert set(loaded) == {"dvna|GET|/x|id"}


def test_reevaluate_seeds_sql_and_text_archived_baselines(tmp_path):
    sql_provider = GeneralLogProvider(str(tmp_path / "general.log"))
    key = endpoint_key("lab", "GET", "/x", ["id"])
    seeded_sql = _seed_archived_baselines(sql_provider, [{
        "key": key,
        "request_id": "r-1",
        "baseline_sql": "SELECT * FROM users WHERE id = '1'",
    }])
    assert seeded_sql == 1 and sql_provider.has_baseline(key)

    xss_provider = XssReflectionProvider()
    xss_key = _key("/xss")
    seeded_text = _seed_archived_baselines(xss_provider, [{
        "key": xss_key,
        "request_id": "r-2",
        "baseline_text": "<html>archived baseline</html>",
    }])
    assert seeded_text == 1
    assert xss_provider.baseline_text(xss_key) == "<html>archived baseline</html>"
