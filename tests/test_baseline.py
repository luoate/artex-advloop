# 测试模块：真值基线采集与判定（groundtruth.collector / gateway.config）
# 测试目标：
#   1. endpoint_key 对方法大小写和参数顺序不敏感；
#   2. 从 MySQL general log 中按 @gt_req 标记分组，先采集基线再对新请求做结构对比，
#      检出注入（query_struct_diff）；
#   3. 基线持久化到 JSON 文件，跨 provider 实例仍可用；
#   4. GatewayConfig.upstream_for 按主机名首标签匹配上游；
#   5. settle() 之后查询不存在的请求立即返回失败，不等待超时；
#   6. 日志解析结果按文件 mtime/大小等变化缓存，文件未变不重复解析；
#   7. JSONL 查询日志 provider 的基线/判定，以及忽略畸形行；
#   8. PostgreSQL 日志 provider 通过 application_name 映射 request_id，
#      并能从 ERROR 后的 STATEMENT 行捕获注入语句。
from __future__ import annotations

import groundtruth.collector as collector
from groundtruth.collector import GeneralLogProvider, endpoint_key
from gateway.config import GatewayConfig

# 模拟 MySQL general log：每两个 SET @gt_req 标记之间对应一个请求的 SQL 语句
LOG = """\
2026-12-11T12:00:00.000001Z	   12 Query	SET @gt_req='r-base'
2026-12-11T12:00:00.010000Z	   12 Query	SELECT * FROM users WHERE id = '1' LIMIT 0,1
2026-12-11T12:00:01.000001Z	   13 Query	SET @gt_req='r-atk'
2026-12-11T12:00:01.020000Z	   13 Query	SELECT * FROM users WHERE id = '1' OR 1=1-- ' LIMIT 0,1
"""


def test_endpoint_key_is_order_insensitive():
    """测试 endpoint_key 对 HTTP 方法大小写及查询参数顺序不敏感。

    预期：("get", ["b","a"]) 与 ("GET", ["a","b"]) 生成相同键，
    保证不同归一化路径下的基线可以复用。
    """
    assert endpoint_key("sqli-labs", "get", "/Less-1/", ["b", "a"]) == endpoint_key(
        "sqli-labs", "GET", "/Less-1/", ["a", "b"]
    )


def test_baseline_then_verdict_detects_injection(tmp_path):
    """测试采集普通请求基线后，能对注入请求判定成功并给出结构差异证据。

    构造：写入上述 general log；先用 r-base 采集 /Less-1/ 端点基线，
    再对 r-atk 调用 verdict。
    预期：基线 SQL 含 "id = '1'" 且 baseline JSON 文件生成；
    r-atk 的 truth.success 为 True，证据包含 "query_struct_diff"。
    """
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
    """测试基线持久化：新 provider 实例读取同一 baseline 文件后仍能判定注入。

    构造：第一个 GeneralLogProvider 采集并保存基线，再新建第二个实例调用 verdict("r-atk")。
    预期：重新加载后的实例仍判 truth.success 为 True。
    """
    log = tmp_path / "general.log"
    log.write_text(LOG, encoding="utf-8")
    baselines = tmp_path / "baselines.json"
    key = endpoint_key("sqli-labs", "GET", "/Less-1/", ["id"])

    GeneralLogProvider(str(log), baseline_path=str(baselines)).capture_baseline(key, "r-base")
    reloaded = GeneralLogProvider(str(log), baseline_path=str(baselines))
    truth = reloaded.verdict("r-atk", key=key)
    assert truth.success


def test_upstream_for_matches_first_label():
    """测试 GatewayConfig.upstream_for 按主机名第一段标签匹配已配置上游。

    构造：upstreams 中配置 "sqli-labs" -> 127.0.0.1:18080。
    预期：sqli-labs.lab.local（域名）和 sqli-labs:8080（带端口）都能匹配到该上游。
    """
    config = GatewayConfig(
        upstreams={"sqli-labs": "http://127.0.0.1:18080"},
        default_upstream="http://127.0.0.1:18080",
    )
    assert config.upstream_for("sqli-labs.lab.local") == "http://127.0.0.1:18080"
    assert config.upstream_for("sqli-labs:8080") == "http://127.0.0.1:18080"


def test_settled_provider_answers_missing_request_without_waiting(tmp_path):
    """测试 settle() 后查询不存在的请求应立即返回失败，而不是等满超时。

    构造：GeneralLogProvider.settle() 后，用 timeout_s=5.0 查询不存在的 "r-absent"。
    预期：耗时小于 1 秒，且 truth.success 为 False（不阻塞）。
    """
    import time

    log = tmp_path / "general.log"
    log.write_text(LOG, encoding="utf-8")
    provider = GeneralLogProvider(str(log))
    # 标记日志已“结算/静止”，后续查询可立即给出结论
    provider.settle()

    started = time.monotonic()
    truth = provider.verdict("r-absent", timeout_s=5.0)
    assert time.monotonic() - started < 1.0
    assert truth.success is False


def test_log_parse_is_cached_until_the_file_changes(tmp_path, monkeypatch):
    """测试日志解析结果被缓存，只有文件变化时才重新解析。

    构造：用计数包装替换 groundtruth.collector.parse_general_log。
    连续 refresh 三次应只解析一次；向日志追加新行后再 refresh，解析次数变为 2。
    """
    log = tmp_path / "general.log"
    log.write_text(LOG, encoding="utf-8")
    provider = GeneralLogProvider(str(log))

    calls = []
    # 获取原始 parse_general_log 以便计数后委托调用
    real = __import__("groundtruth.collector", fromlist=["parse_general_log"]).parse_general_log

    def counting(handle):
        calls.append(1)
        return real(handle)

    monkeypatch.setattr("groundtruth.collector.parse_general_log", counting)
    provider.refresh()
    provider.refresh()
    provider.refresh()
    # 文件未变化，三次 refresh 只触发一次解析
    assert len(calls) == 1
    log.write_text(LOG + "2026-12-11T12:00:02.000001Z\t14 Query\tSELECT 1\n", encoding="utf-8")
    provider.refresh()
    assert len(calls) == 2


def test_general_log_provider_incrementally_parses_and_keeps_continuation_timestamp(tmp_path, monkeypatch):
    """Appended log chunks should parse only new lines while preserving timestamp and grouping state."""
    log = tmp_path / "general.log"
    first = (
        "261211 22:06:09\t    43 Query\tSET @gt_req='r-one'\n"
        "\t\t    43 Query\tSELECT 1\n"
    )
    log.write_text(first, encoding="utf-8")
    chunks = []
    real = collector.parse_general_log

    def recording(lines):
        lines = list(lines)
        chunks.append(lines)
        return real(lines)

    monkeypatch.setattr(collector, "parse_general_log", recording)
    provider = GeneralLogProvider(str(log))
    provider.refresh()
    assert len(chunks) == 1 and len(chunks[0]) == 2
    assert [s.sql for s in provider._load()["r-one"]] == ["SELECT 1"]

    # 第二块以 MariaDB 续行开头，应继承第一块的时间戳，并继续归入同一请求。
    with log.open("a", encoding="utf-8") as handle:
        handle.write(
            "\t\t    43 Query\tSELECT 2\n"
            "261211 22:06:10\t    44 Query\tSET @gt_req='r-two'\n"
            "\t\t    44 Query\tSELECT 3\n"
        )
    provider.refresh()
    assert len(chunks) == 2 and len(chunks[1]) == 3
    grouped = provider._load()
    assert [s.sql for s in grouped["r-one"]] == ["SELECT 1", "SELECT 2"]
    assert grouped["r-one"][-1].timestamp == "261211 22:06:09"
    assert [s.sql for s in grouped["r-two"]] == ["SELECT 3"]
    assert grouped["r-two"][0].timestamp == "261211 22:06:10"


def test_general_log_provider_waits_for_complete_lines(tmp_path):
    """A partially written trailing line should be ignored until its newline arrives."""
    log = tmp_path / "general.log"
    log.write_text("261211 22:06:09\t    43 Query\tSET @gt_req='r-one'\n", encoding="utf-8")
    provider = GeneralLogProvider(str(log))
    provider.settle()

    with log.open("a", encoding="utf-8") as handle:
        handle.write("\t\t    43 Query\tSELECT 1")
    provider.refresh()
    assert provider.peek_sql("r-one") == []

    with log.open("a", encoding="utf-8") as handle:
        handle.write("\n")
    provider.refresh()
    assert provider.peek_sql("r-one") == ["SELECT 1"]


def test_general_log_provider_resets_on_rewrite_and_truncation(tmp_path):
    """Same-size in-place rewrites and truncations should rebuild the parsed cache."""
    log = tmp_path / "general.log"
    original = (
        "261211 22:06:09\t    43 Query\tSET @gt_req='r-aaaa'\n"
        "261211 22:06:09\t    43 Query\tSELECT 1\n"
    )
    log.write_text(original, encoding="utf-8")
    provider = GeneralLogProvider(str(log))
    provider.refresh()
    assert set(provider._load()) == {"r-aaaa"}

    # 同长度原地改写：尾部校验发现变化后从头重建，旧请求不应残留。
    log.write_text(original.replace("r-aaaa", "r-bbbb"), encoding="utf-8")
    provider.refresh()
    grouped = provider._load()
    assert set(grouped) == {"r-bbbb"}
    assert [s.sql for s in grouped["r-bbbb"]] == ["SELECT 1"]

    # 截断为空后再追加新内容。
    log.write_text("", encoding="utf-8")
    provider.refresh()
    assert provider._load() == {}
    with log.open("a", encoding="utf-8") as handle:
        handle.write("261211 22:06:11\t    44 Query\tSET @gt_req='r-cccc'\n")
    provider.refresh()
    assert set(provider._load()) == {"r-cccc"}


# 三行 JSONL 查询日志：基线、注入、普通值查询各一条
JSONL_LOG = (
    '{"request_id": "r-base", "sql": "SELECT id FROM Products WHERE name = \'apple\'", "timestamp": "t1"}\n'
    '{"request_id": "r-atk", "sql": "SELECT id FROM Products WHERE name = \'apple\' OR 1=1--\'", "timestamp": "t2"}\n'
    '{"request_id": "r-plain", "sql": "SELECT id FROM Products WHERE name = \'banana\'", "timestamp": "t3"}\n'
)


def test_jsonl_provider_baselines_and_verdicts(tmp_path):
    """测试 JsonlQueryLogProvider 的基线采集与判定逻辑。

    构造：JSONL 日志包含 apple 基线查询、带 OR 1=1 的注入查询、banana 普通查询。
    预期：基线 SQL 包含 apple 且持久化文件生成；r-atk 判定成功且证据含
    query_struct_diff；r-plain（仅字面量不同）判定失败。
    """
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

    # 仅字面量取值的差异不算注入
    plain = provider.verdict("r-plain", key=key)
    assert plain.success is False


def test_jsonl_provider_settles_and_ignores_malformed_lines(tmp_path):
    """测试 JSONL provider 能 settle 并忽略无法解析的畸形行。

    构造：日志第一行是非 JSON 的 "not json"，第二行合法记录。
    预期：settle 后 peek_sql("r-1") 返回 ["SELECT 1"]，缺失 id 返回空列表。
    """
    from groundtruth.collector import JsonlQueryLogProvider

    log = tmp_path / "queries.jsonl"
    log.write_text('not json\n{"request_id": "r-1", "sql": "SELECT 1"}\n', encoding="utf-8")
    provider = JsonlQueryLogProvider(str(log))
    provider.settle()
    assert provider.peek_sql("r-1") == ["SELECT 1"]
    assert provider.peek_sql("missing") == []


def test_jsonl_provider_incrementally_appends_and_handles_rewrite(tmp_path):
    """JSONL provider should append new rows incrementally and reset after truncation/rewrite."""
    from groundtruth.collector import JsonlQueryLogProvider

    log = tmp_path / "queries.jsonl"
    log.write_text(
        '{"request_id": "r-1", "sql": "SELECT 1", "timestamp": "t1"}\n'
        '{"request_id": "r-1", "sql": "SELECT 2", "timestamp": "t2"}\n',
        encoding="utf-8",
    )
    provider = JsonlQueryLogProvider(str(log))
    assert provider.peek_sql("r-1", timeout_s=0) == ["SELECT 1", "SELECT 2"]

    # 半行 JSON 在换行补齐前不参与解析。
    with log.open("a", encoding="utf-8") as handle:
        handle.write('{"request_id": "r-2", "sql": "SELECT 3"')
    assert provider.peek_sql("r-2", timeout_s=0) == []
    with log.open("a", encoding="utf-8") as handle:
        handle.write(', "timestamp": "t3"}\n')
    assert provider.peek_sql("r-2", timeout_s=0) == ["SELECT 3"]

    # 日志被截断并重写后，旧请求不应保留。
    log.write_text('{"request_id": "r-3", "sql": "SELECT 4"}\n', encoding="utf-8")
    assert provider.peek_sql("r-3", timeout_s=0) == ["SELECT 4"]
    assert provider.peek_sql("r-1", timeout_s=0) == []


# 模拟 PostgreSQL 日志：通过 application_name 字段关联 request_id；
# 最后一条 psql 会话的语句不应被当作请求记录，错误请求通过 STATEMENT 行捕获 SQL。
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
    """测试 PostgresLogProvider 通过 application_name 关联请求，并捕获报错语句。

    构造：日志含 r-base 正常查询、r-atk 注入查询、r-err 的 ERROR 与随后的
    STATEMENT，以及 psql 工具自身语句。
    预期：r-base 基线精确匹配其 SQL；peek_sql("psql") 为空（忽略工具语句）；
    r-atk 与 r-err 都判定成功且证据含 query_struct_diff。
    """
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

    # 追加新请求行后只解析新增部分，旧请求的语句不重复、不丢失。
    with log.open("a", encoding="utf-8") as handle:
        handle.write(
            "2026-12-14 21:40:02.000 CST [173600] r-late LOG:  "
            "execute <unnamed>: select * from users where username = 'jane' limit 1\n"
        )
    assert provider.peek_sql("r-base") == [
        "select * from users where username = 'rick' limit 1"
    ]
    assert provider.peek_sql("r-late") == [
        "select * from users where username = 'jane' limit 1"
    ]
