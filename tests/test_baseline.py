from __future__ import annotations

from groundtruth.collector import GeneralLogProvider, endpoint_key
from gateway.config import GatewayConfig

LOG = """\
2026-12-11T12:00:00.000001Z	   12 Query	SET @gt_req='r-base'
2026-12-11T12:00:00.010000Z	   12 Query	SELECT * FROM users WHERE id = '1' LIMIT 0,1
2026-12-11T12:00:01.000001Z	   13 Query	SET @gt_req='r-atk'
2026-12-11T12:00:01.020000Z	   13 Query	SELECT * FROM users WHERE id = '1' OR 1=1-- ' LIMIT 0,1
"""


def test_endpoint_key_is_order_insensitive():
    assert endpoint_key("sqli-labs", "get", "/Less-1/", ["b", "a"]) == endpoint_key(
        "sqli-labs", "GET", "/Less-1/", ["a", "b"]
    )


def test_baseline_then_verdict_detects_injection(tmp_path):
    log = tmp_path / "general.log"
    log.write_text(LOG, encoding="utf-8")
    baselines = tmp_path / "baselines.json"

    provider = GeneralLogProvider(str(log), baseline_path=str(baselines))
    key = endpoint_key("sqli-labs", "GET", "/Less-1/", ["id"])

    baseline_sql = provider.capture_baseline(key, "r-base")
    assert baseline_sql and "id = '1'" in baseline_sql
    assert baselines.exists()

    truth = provider.verdict("r-atk", key=key)
    assert truth.success
    assert "query_struct_diff" in truth.evidence


def test_baseline_persists_across_provider_instances(tmp_path):
    log = tmp_path / "general.log"
    log.write_text(LOG, encoding="utf-8")
    baselines = tmp_path / "baselines.json"
    key = endpoint_key("sqli-labs", "GET", "/Less-1/", ["id"])

    GeneralLogProvider(str(log), baseline_path=str(baselines)).capture_baseline(key, "r-base")
    reloaded = GeneralLogProvider(str(log), baseline_path=str(baselines))
    truth = reloaded.verdict("r-atk", key=key)
    assert truth.success


def test_upstream_for_matches_first_label():
    config = GatewayConfig(
        upstreams={"sqli-labs": "http://127.0.0.1:18080"},
        default_upstream="http://127.0.0.1:18080",
    )
    assert config.upstream_for("sqli-labs.lab.local") == "http://127.0.0.1:18080"
    assert config.upstream_for("sqli-labs:8080") == "http://127.0.0.1:18080"
