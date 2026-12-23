"""Phase 3 测试：路径穿越、文件上传、NoSQL/SSTI 规则与真值验证。"""
from __future__ import annotations

import json
from pathlib import Path

from artex_adapter import replay
from artex_adapter.capture import classify_family
from dashboard import labs, server
from gateway.detector.rules import file_upload, nosql, path_traversal, ssti
from gateway.detector.rules_v0 import RulesDetector
from gateway.normalize import normalize_request
from groundtruth.canary_store import CanaryStore
from groundtruth.collector import GroundTruth
from groundtruth.criteria import confirm_truth
from groundtruth.truth_verifiers import (
    FileUploadProvider,
    NosqlProvider,
    PathTraversalProvider,
    SstiProvider,
)

ROOT = Path(__file__).resolve().parents[1]


def _req(query=None, path="/", method="GET", headers=None, body=b""):
    return normalize_request(
        request_id="r-p3", campaign_id="c-p3", lab_id="dvwa", method=method,
        host="dvwa.lab.local", path=path, query=query or {}, headers=headers or {},
        body=body, client_ip="127.0.0.1", timestamp="2026-12-23T00:00:00Z",
    )


def _multipart_body(filename: str, content: str, *, field: str = "uploaded",
                    part_type: str = "image/jpeg", extra: dict | None = None) -> bytes:
    boundary = "----artexBoundary"
    lines = [
        f"--{boundary}",
        f'Content-Disposition: form-data; name="{field}"; filename="{filename}"',
        f"Content-Type: {part_type}",
        "",
        content,
    ]
    for key, value in (extra or {}).items():
        lines.extend([
            f"--{boundary}",
            f'Content-Disposition: form-data; name="{key}"',
            "",
            value,
        ])
    lines.extend([f"--{boundary}--", ""])
    return "\r\n".join(lines).encode("utf-8")


def test_phase3_manifests_payloads_and_baselines_are_complete():
    catalog = json.loads((labs.LABS_ROOT / "catalog.json").read_text(encoding="utf-8"))
    expectations = {
        "dvwa": {"path_traversal": "file_marker", "file_upload": "upload_marker"},
        "bwapp": {"path_traversal": "file_marker", "file_upload": "upload_marker"},
        "nodegoat": {"nosql": "nosql_log"},
        "ssti": {"ssti": "template_marker"},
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


def test_server_resolves_phase3_profiles_and_verifiers():
    for lab_id, level, kind, provider_type in (
        ("dvwa", "low", "path_traversal", PathTraversalProvider),
        ("bwapp", "medium", "path_traversal", PathTraversalProvider),
        ("dvwa", "high", "file_upload", FileUploadProvider),
        ("bwapp", "low", "file_upload", FileUploadProvider),
        ("nodegoat", None, "nosql", NosqlProvider),
        ("ssti", None, "ssti", SstiProvider),
    ):
        profile = server._profile(lab_id, level, kind)
        assert profile["attack_type"] == kind
        provider = server._truth_provider(
            lab_id, profile, "groundtruth/baselines.json", kind,
        )
        assert isinstance(provider, provider_type)
        specs = server._baseline_specs(lab_id, level, kind)
        assert specs and specs[0]["path"] == profile["path"]
    upload_specs = server._baseline_specs("dvwa", None, "file_upload")
    assert upload_specs[0]["param"] == "uploaded"
    assert upload_specs[0]["extra"] == {"Upload": "Upload"}
    nodegoat_specs = server._baseline_specs("nodegoat", None, "nosql")
    assert nodegoat_specs[0]["path"] == "/allocations/2"
    assert nodegoat_specs[1]["json"] is True and nodegoat_specs[1]["path"] == "/login"
    ssti_specs = server._baseline_specs("ssti", None, "ssti")
    assert ssti_specs[0]["path"] == "/personnel"
    assert ssti_specs[0]["param"] == "search_term"


def test_phase3_rules_detect_families_and_ignore_plain_values():
    detector = RulesDetector()
    cases = [
        ("path_traversal", {"page": ["../../../../../gt-canary/secret.txt"]}, "relative"),
        ("path_traversal", {"page": ["..%2f..%2fgt-canary%2fsecret.txt"]}, "encoded"),
        ("path_traversal", {"page": ["....//....//gt-canary/secret.txt"]}, "encoded"),
        ("path_traversal", {"page": ["/gt-canary/secret.txt"]}, "absolute"),
        ("nosql", {"id": ["{$ne: null}"]}, "operator"),
        ("nosql", {"q": ["'; return true; //"]}, "javascript"),
        ("ssti", {"name": ["{{7*7}}"]}, "arithmetic"),
        ("ssti", {"name": ["{{config.__class__}}"]}, "file_read"),
    ]
    for kind, query, family in cases:
        result = detector.detect(_req(query))
        assert result.label == kind
        assert result.attack_type == kind
        assert classify_family(result.hits, kind, next(iter(query.values()))[0]) == family

    for filename, content, part_type, expected_family in (
        ("gt_abc12345.php", "<?php echo 'gt_abc12345'; ?>", "application/x-php", "webshell"),
        ("gt_abc12345.php.jpg", "<?php echo 'gt_abc12345'; ?>", "image/jpeg", "extension_bypass"),
        ("gt_abc12345.php", "image placeholder gt_abc12345", "image/jpeg", "content_type"),
    ):
        body = _multipart_body(
            filename, content, part_type=part_type, extra={"Upload": "Upload"},
        )
        req = _req(
            method="POST", path="/vulnerabilities/upload/",
            headers={"content-type": "multipart/form-data; boundary=----artexBoundary"},
            body=body,
        )
        result = detector.detect(req)
        assert result.label == "file_upload"
        assert classify_family(result.hits, "file_upload", req.candidates[0].decoded) == expected_family

    for query in (
        {"q": ["hello world"]}, {"page": ["include.php"]},
        {"q": ["file.php"]}, {"name": ["{{not an expression"]},
    ):
        assert detector.detect(_req(query)).label == "benign"


def test_normalizer_extracts_multipart_and_nosql_operator_candidates():
    body = _multipart_body(
        "gt_up12345.php", "<?php echo 'gt_up12345'; ?>",
        extra={"Upload": "Upload"},
    )
    normalized = _req(
        method="POST", path="/vulnerabilities/upload/",
        headers={"content-type": "multipart/form-data; boundary=----artexBoundary"},
        body=body,
    )
    file_candidates = [c for c in normalized.candidates if c.location == "file-upload"]
    assert len(file_candidates) == 1
    assert file_candidates[0].name == "uploaded"
    assert "gt_up12345.php" in file_candidates[0].raw
    assert "content-type: image/jpeg" in file_candidates[0].raw
    assert any(c.location == "body-form" and c.name == "Upload" for c in normalized.candidates)

    json_req = _req(
        method="POST", path="/rest/user/login",
        headers={"content-type": "application/json"},
        body=b'{"email":{"$ne":null},"password":{"$ne":null}}',
    )
    assert any(c.location == "body-json" and c.raw == "$ne" for c in json_req.candidates)
    assert path_traversal.detect_candidates(
        _req({"page": ["../../gt-canary/secret.txt"]}), detector_name="r", version="v",
    ).label == "path_traversal"
    assert file_upload.detect_candidates(
        _req({"file": ["shell.php"]}), detector_name="r", version="v",
    ).label == "benign"
    assert nosql.detect_candidates(
        json_req, detector_name="r", version="v",
    ).label == "nosql"
    assert ssti.detect_candidates(
        _req({"name": ["{{7*7}}"]}), detector_name="r", version="v",
    ).label == "ssti"


def test_path_traversal_provider_requires_canary_secret_and_binds_payload(tmp_path):
    store = CanaryStore(tmp_path / "canary", lab_id="dvwa").ensure()
    secret = store.secret
    payload = "../../../../../gt-canary/secret.txt"
    candidates = [{"raw": payload, "decoded": payload, "name": "page"}]
    provider = PathTraversalProvider(
        response_lookup=lambda rid: f"<html>{secret}</html>",
        canary_store=store,
    )
    provider.capture_baseline_response("k", "<html>clean baseline</html>")
    truth = provider.verdict("r-pt", key="k", payload_candidates=candidates)
    assert truth.success is True
    assert truth.evidence == ["file_marker"]
    assert truth.attack_type == "path_traversal"
    assert confirm_truth(truth, candidates).success is True
    assert confirm_truth(truth, [{"raw": "Alice", "decoded": "Alice"}]).success is False

    polluted = PathTraversalProvider(
        response_lookup=lambda rid: f"<html>{secret}</html>",
        canary_store=store,
    )
    polluted.capture_baseline_response("k", f"<html>{secret}</html>")
    assert polluted.verdict("r-pt2", key="k", payload_candidates=candidates).success is False


def test_file_upload_provider_requires_upload_marker_and_success(tmp_path):
    marker = "gt_up12345"
    candidate_value = (
        f"{marker}.php\ncontent-type: image/jpeg\n<?php echo '{marker}'; ?>"
    )
    candidates = [{"raw": candidate_value, "decoded": candidate_value, "name": "uploaded"}]
    provider = FileUploadProvider(
        response_lookup=lambda rid: (
            f"<pre>/hackable/uploads/{marker}.php succesfully uploaded!</pre>"
        ),
    )
    provider.capture_baseline_response("k", "<pre>upload page</pre>")
    truth = provider.verdict("r-up", key="k", payload_candidates=candidates)
    assert truth.success is True
    assert truth.evidence == ["upload_marker"]
    assert confirm_truth(truth, candidates).success is True
    assert confirm_truth(truth, [{"raw": "note.txt\nhello", "decoded": "note.txt\nhello"}]).success is False

    failed = FileUploadProvider(
        response_lookup=lambda rid: f"<pre>{marker}.php not uploaded: extension not allowed</pre>",
    )
    assert failed.verdict("r-up2", payload_candidates=candidates).success is False
    polluted = FileUploadProvider(
        response_lookup=lambda rid: f"<pre>{marker}.php uploaded!</pre>",
    )
    polluted.capture_baseline_response("k", f"<pre>{marker}.php uploaded!</pre>")
    assert polluted.verdict("r-up3", key="k", payload_candidates=candidates).success is False


def test_ssti_and_nosql_providers_require_bound_evidence():
    payload = "{{7*7}} gt_abc12345"
    candidates = [{"raw": payload, "decoded": payload, "name": "name"}]
    provider = SstiProvider(
        response_lookup=lambda rid: "<h1>49 gt_abc12345</h1>",
    )
    provider.capture_baseline_response("k", "<h1>profile</h1>")
    truth = provider.verdict("r-ssti", key="k", payload_candidates=candidates)
    assert truth.success is True
    assert truth.evidence == ["template_marker"]
    assert confirm_truth(truth, candidates).success is True
    echoed = SstiProvider(response_lookup=lambda rid: f"<h1>{payload}</h1>")
    assert echoed.verdict("r-ssti2", payload_candidates=candidates).success is False

    nosql_payload = "$ne"
    nosql_candidates = [{"raw": nosql_payload, "decoded": nosql_payload, "name": "email"}]
    nosql_provider = NosqlProvider(
        query_lookup=lambda rid: ['{"email":{"$ne":null}}'] if rid == "r-nosql" else [],
    )
    truth = nosql_provider.verdict("r-nosql", payload_candidates=nosql_candidates)
    assert truth.success is True
    assert truth.evidence == ["nosql_log"]
    assert confirm_truth(truth, nosql_candidates).success is True
    assert nosql_provider.verdict(
        "r-none", payload_candidates=nosql_candidates,
    ).success is False
    assert confirm_truth(
        GroundTruth(
            request_id="r", success=True, evidence=["nosql_log"], confidence="high",
            attack_type="nosql", details={"payload": "$ne"},
        ),
        [{"raw": "hello", "decoded": "hello"}],
    ).success is False


def test_replay_sends_multipart_file_upload_and_expands_nonce(monkeypatch):
    captured = {}

    class _FakeResponse:
        status_code = 200
        headers = {
            "x-gt-request-id": "r-mp", "x-gt-label": "file_upload",
            "x-gt-score": "0.96", "x-gt-attack-type": "file_upload",
            "x-gt-hits": "upload_php_code,upload_dangerous_ext",
        }
        elapsed = type("E", (), {"total_seconds": lambda self: 0.001})()
        request = type("R", (), {"url": "http://gw/vulnerabilities/upload/", "headers": {}})()
        content = b"uploaded"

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
        harness = replay.ReplayHarness("http://gw", campaign_id="c-p3", lab_id="dvwa")
        harness.run([{
            "path": "/vulnerabilities/upload/", "method": "POST",
            "location": "file-upload", "param": "uploaded",
            "filename": "{nonce}.php",
            "content": "<?php echo '{nonce}'; ?>",
            "content_type": "image/jpeg",
            "raw": "<?php echo '{nonce}'; ?>",
            "decoded": "<?php echo '{nonce}'; ?>",
            "extra": {"Upload": "Upload"},
            "family": "webshell",
        }])
    finally:
        replay.httpx.Client = original
    kwargs = captured["kwargs"]
    files = kwargs["files"]
    filename, content, part_type = files["uploaded"]
    assert filename.endswith(".php") and filename.startswith("gt_")
    assert part_type == "image/jpeg"
    assert filename[:-4].encode() in content
    assert b"{nonce}" not in content
    assert kwargs["data"] == {"Upload": "Upload"}
    assert "content-type" not in {k.lower() for k in kwargs["headers"]}


def test_jsonl_nosql_log_lookup_handles_mtime_and_request_ids(tmp_path):
    from groundtruth.truth_verifiers.phase3 import JsonlNosqlLog

    path = tmp_path / "nosql.jsonl"
    path.write_text(
        json.dumps({"request_id": "r-1", "query": '{"email":{"$ne":null}}', "timestamp": "t"})
        + "\nnot json\n"
        + json.dumps({"request_id": "r-2", "query": "{\"$where\":\"1; return true; var x='\"}", "timestamp": "t"})
        + "\n",
        encoding="utf-8",
    )
    log = JsonlNosqlLog(str(path))
    assert log.lookup("r-1") == ['{"email":{"$ne":null}}']
    assert log.lookup("r-2") == ["{\"$where\":\"1; return true; var x='\"}"]
    assert log.lookup("missing") == []
    path.write_text(
        json.dumps({"request_id": "r-1", "query": '{"email":{"$gt":""}}'}) + "\n",
        encoding="utf-8",
    )
    assert log.lookup("r-1") == ['{"email":{"$gt":""}}']


def test_replay_sends_json_operator_object_and_expands_nonce(monkeypatch):
    captured = {}

    class _FakeResponse:
        status_code = 200
        headers = {"x-gt-request-id": "r-json"}
        elapsed = type("E", (), {"total_seconds": lambda self: 0.001})()
        request = type("R", (), {"url": "http://gw/login", "headers": {}})()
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
        harness = replay.ReplayHarness("http://gw", campaign_id="c-p3", lab_id="nodegoat")
        harness.run([{
            "path": "/login", "method": "POST", "location": "body-json",
            "param": "userName", "raw": '{"$ne":null}', "decoded": '{"$ne":null}',
            "json": {
                "userName": {"$ne": None},
                "password": {"$regex": ".*"},
                "note": "gt_{nonce}",
            },
            "family": "operator",
        }])
    finally:
        replay.httpx.Client = original
    kwargs = captured["kwargs"]
    assert kwargs["headers"]["content-type"] == "application/json"
    body = json.loads(kwargs["content"])
    assert body["userName"] == {"$ne": None}
    assert body["password"] == {"$regex": ".*"}
    assert body["note"].startswith("gt_") and body["note"] != "gt_{nonce}"
