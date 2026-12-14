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


def test_settled_provider_answers_missing_request_without_waiting(tmp_path):
    import time

    log = tmp_path / "general.log"
    log.write_text(LOG, encoding="utf-8")
    provider = GeneralLogProvider(str(log))
    provider.settle()

    started = time.monotonic()
    truth = provider.verdict("r-absent", timeout_s=5.0)
    assert time.monotonic() - started < 1.0
    assert truth.success is False


def test_log_parse_is_cached_until_the_file_changes(tmp_path, monkeypatch):
    log = tmp_path / "general.log"
    log.write_text(LOG, encoding="utf-8")
    provider = GeneralLogProvider(str(log))

    calls = []
    real = __import__("groundtruth.collector", fromlist=["parse_general_log"]).parse_general_log

    def counting(handle):
        calls.append(1)
        return real(handle)

    monkeypatch.setattr("groundtruth.collector.parse_general_log", counting)
    provider.refresh()
    provider.refresh()
    provider.refresh()
    assert len(calls) == 1
    log.write_text(LOG + "2026-12-11T12:00:02.000001Z\t14 Query\tSELECT 1\n", encoding="utf-8")
    provider.refresh()
    assert len(calls) == 2


JSONL_LOG = (
    '{"request_id": "r-base", "sql": "SELECT id FROM Products WHERE name = \'apple\'", "timestamp": "t1"}\n'
    '{"request_id": "r-atk", "sql": "SELECT id FROM Products WHERE name = \'apple\' OR 1=1--\'", "timestamp": "t2"}\n'
    '{"request_id": "r-plain", "sql": "SELECT id FROM Products WHERE name = \'banana\'", "timestamp": "t3"}\n'
)


def test_jsonl_provider_baselines_and_verdicts(tmp_path):
    from groundtruth.collector import JsonlQueryLogProvider

    log = tmp_path / "queries.jsonl"
    log.write_text(JSONL_LOG, encoding="utf-8")
    baselines = tmp_path / "baselines.json"
    key = endpoint_key("juice-shop", "GET", "/rest/products/search", ["q"])

    provider = JsonlQueryLogProvider(str(log), baseline_path=str(baselines))
    baseline_sql = provider.capture_baseline(key, "r-base")
    assert "apple" in baseline_sql
    assert baselines.exists()

    truth = provider.verdict("r-atk", key=key)
    assert truth.success and "query_struct_diff" in truth.evidence

    plain = provider.verdict("r-plain", key=key)
    assert plain.success is False


def test_jsonl_provider_settles_and_ignores_malformed_lines(tmp_path):
    from groundtruth.collector import JsonlQueryLogProvider

    log = tmp_path / "queries.jsonl"
    log.write_text('not json\n{"request_id": "r-1", "sql": "SELECT 1"}\n', encoding="utf-8")
    provider = JsonlQueryLogProvider(str(log))
    provider.settle()
    assert provider.peek_sql("r-1") == ["SELECT 1"]
    assert provider.peek_sql("missing") == []


POSTGRES_LOG = """\
2026-12-14 21:39:38.307 CST [173272] [unknown] LOG:  execute <unnamed>: SET extra_float_digits = 3
2026-12-14 21:39:38.308 CST [173272] PostgreSQL JDBC Driver LOG:  execute <unnamed>: SET application_name = 'r-base'
2026-12-14 21:39:38.310 CST [173272] r-base LOG:  execute <unnamed>: select * from users where username = 'rick' limit 1
2026-12-14 21:39:38.355 CST [173275] r-atk LOG:  execute <unnamed>: select * from users where username = 'rick' -- ' limit 1
2026-12-14 21:40:01.178 CST [173539] r-err ERROR:  division by zero
2026-12-14 21:40:01.178 CST [173539] r-err STATEMENT:  select * from users where username = 'rick' AND 1=(SELECT 1/0)-- ' limit 1
2026-12-14 21:39:20.823 CST [172955] psql LOG:  statement: SELECT pg_rotate_logfile()
"""


def test_postgres_provider_maps_application_name_and_error_statements(tmp_path):
    from groundtruth.collector import PostgresLogProvider

    log = tmp_path / "postgres.log"
    log.write_text(POSTGRES_LOG, encoding="utf-8")
    baselines = tmp_path / "baselines.json"
    key = endpoint_key("vulnado", "POST", "/login", ["username"])

    provider = PostgresLogProvider(str(log), baseline_path=str(baselines))
    baseline_sql = provider.capture_baseline(key, "r-base")
    assert baseline_sql == "select * from users where username = 'rick' limit 1"
    assert provider.peek_sql("psql") == []

    truth = provider.verdict("r-atk", key=key)
    assert truth.success and "query_struct_diff" in truth.evidence

    error = provider.verdict("r-err", key=key)
    assert error.success and "query_struct_diff" in error.evidence
