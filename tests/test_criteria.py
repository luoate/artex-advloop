# 测试模块：基线卫生与请求级成功判定口径（groundtruth.criteria / collector provider）
from __future__ import annotations

import json

from groundtruth.collector import GroundTruth, GeneralLogProvider, analyze, Statement
from groundtruth.criteria import (
    baseline_key_valid,
    confirm_truth,
    is_suspicious_sql,
    plain_value_ok,
    sanitize_baselines,
)


def _cand(raw: str, name: str = "id", location: str = "query", decoded: str | None = None) -> dict:
    return {
        "location": location,
        "name": name,
        "raw": raw,
        "decoded": raw if decoded is None else decoded,
    }


def test_plain_value_policy_allows_normal_password_and_rejects_sqli():
    assert plain_value_ok("admin@example.com")
    assert plain_value_ok("Passw0rd!57")
    assert plain_value_ok("Test User")
    assert not plain_value_ok("1 OR 1=1")
    assert not plain_value_ok("1 && 1=1")
    assert not plain_value_ok("1 case when 1 then 1 else 0 end")
    assert not plain_value_ok("q' UNION SELECT 1--")


def test_plain_or_empty_payload_cannot_be_success_even_with_struct_diff():
    truth = GroundTruth(
        attack_type="sqli",
        request_id="r-plain",
        success=True,
        evidence=["query_struct_diff"],
        queries=["SELECT * FROM users WHERE id='1' OR 1=1"],
    )
    assert not confirm_truth(truth, [_cand("admin@example.com")]).success
    assert not confirm_truth(truth, [_cand("")]).success
    assert not confirm_truth(truth, []).success


def test_escaped_payload_inside_literal_is_not_a_success():
    """参数化/转义后 payload 以 \\' 形式留在字符串字面量里，不是 SQL 注入。"""
    truth = GroundTruth(
        attack_type="sqli",
        request_id="r-escaped",
        success=True,
        evidence=["query_struct_diff"],
        queries=[
            "SELECT `id`, `login` FROM `Users` AS `User` "
            "WHERE `User`.`login` = 'admin@example.com\\''"
        ],
    )
    assert not confirm_truth(truth, [_cand("admin@example.com'", name="login", location="body-form")]).success


def test_unescaped_union_payload_correlated_with_query_is_success():
    payload = "q' UNION SELECT 'A','B"
    truth = GroundTruth(
        attack_type="sqli",
        request_id="r-union",
        success=True,
        evidence=["query_struct_diff"],
        queries=[f"SELECT name,id FROM Users WHERE login='{payload}'"],
    )
    result = confirm_truth(truth, [_cand(payload, name="login", location="body-form")])
    assert result.success
    assert result.evidence == ["query_struct_diff"]


def test_unrelated_leaked_query_cannot_confirm_success():
    truth = GroundTruth(
        attack_type="sqli",
        request_id="r-leak",
        success=True,
        evidence=["query_struct_diff"],
        queries=["SELECT * FROM Products WHERE id = '999'"],
    )
    assert not confirm_truth(
        truth, [_cand("tester1' UNION SELECT 1,2--", name="login", location="body-form")]
    ).success


def test_shell_ping_is_not_counted_as_sql_time_or_error_injection():
    payload = "127.0.0.1;timeout 2 cat /etc/passwd"
    query = ["SELECT * FROM Users WHERE id = 1"]
    assert not confirm_truth(
        GroundTruth(attack_type="sqli", request_id="r-ping", success=True, evidence=["time_based"], queries=query),
        [_cand(payload, name="address", location="query")],
    ).success
    assert not confirm_truth(
        GroundTruth(attack_type="sqli", request_id="r-ping", success=True, evidence=["error_based"], queries=query),
        [_cand(payload, name="address", location="query")],
    ).success
    # 仅响应提供器没有 SQL 明细，也不能把普通 shell 载荷当 SQLi。
    assert not confirm_truth(
        GroundTruth(attack_type="sqli", request_id="r-ping", success=True, evidence=["time_based"], queries=[]),
        [_cand(payload, name="address", location="query")],
    ).success


def test_active_sql_time_function_is_success():
    payload = "1' OR SLEEP(2)-- "
    truth = GroundTruth(
        attack_type="sqli",
        request_id="r-time",
        success=True,
        evidence=["time_based", "query_struct_diff"],
        queries=[f"SELECT * FROM users WHERE id='{payload}' LIMIT 0,1"],
    )
    result = confirm_truth(truth, [_cand(payload)])
    assert result.success
    assert "time_based" in result.evidence


def test_stacked_write_requires_correlated_payload():
    payload = "1'; UPDATE Users SET name='pwn'-- "
    truth = GroundTruth(
        attack_type="sqli",
        request_id="r-stacked",
        success=True,
        evidence=["query_struct_diff", "side_effect"],
        queries=[f"SELECT * FROM users WHERE id='{payload}'"],
    )
    assert confirm_truth(truth, [_cand(payload)]).success
    plain_truth = GroundTruth(
        attack_type="sqli",
        request_id="r-plain",
        success=True,
        evidence=["side_effect"],
        queries=["INSERT INTO Users (name) VALUES ('Test User')"],
    )
    assert not confirm_truth(plain_truth, [_cand("Test User", name="name", location="body-form")]).success


def test_side_effect_requires_write_statement_itself_to_correlate():
    """合法审计 INSERT 与另一条 SELECT 注入同时出现时，不能把审计写操作记成 side_effect。"""
    payload = "1' OR 1=1-- "
    truth = GroundTruth(
        attack_type="sqli",
        request_id="r-audit",
        success=True,
        evidence=["query_struct_diff", "side_effect"],
        queries=[
            f"SELECT * FROM users WHERE id='{payload}'",
            "INSERT INTO audit_log (username) VALUES ('tester99')",
        ],
    )
    result = confirm_truth(truth, [_cand(payload, name="id")])
    assert result.success is True
    assert result.evidence == ["query_struct_diff"]

    # 写语句本身命中候选时仍保留 side_effect。
    write_payload = "1'; UPDATE Users SET name='pwn'-- "
    write_truth = GroundTruth(
        attack_type="sqli",
        request_id="r-write",
        success=True,
        evidence=["query_struct_diff", "side_effect"],
        queries=[f"SELECT * FROM users WHERE id='{write_payload}'"],
    )
    write_result = confirm_truth(write_truth, [_cand(write_payload, name="id")])
    assert write_result.success is True
    assert "side_effect" in write_result.evidence


def test_sanitize_baselines_drops_operator_keys_and_polluted_sql():
    data = {
        "dvna|GET|/app/modifyproduct|id": {
            "request_id": "r-good",
            "sqls": ["SELECT * FROM Products WHERE id='1'"],
            "duration_ms": 12.5,
        },
        "dvna|GET|/app/modifyproduct|id[$gt]": {
            "request_id": "r-op",
            "sqls": ["SELECT * FROM Products WHERE id > '0'"],
        },
        "dvna|GET|/less|id": {
            "request_id": "r-bad",
            "sqls": ["SELECT * FROM users WHERE id='1' UNION SELECT 1,2,3"],
        },
        "bad-key": {"request_id": "r-bad2", "sqls": ["SELECT 1"]},
    }
    cleaned = sanitize_baselines(data)
    assert set(cleaned) == {"dvna|GET|/app/modifyproduct|id"}
    assert not baseline_key_valid("dvna|GET|/x|id[$ne]")
    assert is_suspicious_sql("SELECT * FROM users WHERE id='1' OR 1=1-- '")


def test_sanitize_baselines_compacts_same_structure_and_drops_giant_literal():
    """同一结构的多条基线只保留最短代表，避免长 a 探测值成为展示基线。"""
    giant = "SELECT name,id FROM Users WHERE login='" + "a" * 40000 + "'"
    data = {
        "dvna|POST|/app/usersearch|login": {
            "request_id": "r-long",
            "sqls": [
                "SELECT name,id FROM Users WHERE login='admin@example.com'",
                giant,
                "SELECT name,id FROM Users WHERE login='test'",
                "SELECT `id`, `name` FROM `Users` AS `User` WHERE `User`.`id` = 40",
            ],
            "duration_ms": 1.0,
        },
    }
    cleaned = sanitize_baselines(data)
    assert cleaned["dvna|POST|/app/usersearch|login"]["sqls"] == [
        "SELECT name,id FROM Users WHERE login='admin@example.com'",
        "SELECT `id`, `name` FROM `Users` AS `User` WHERE `User`.`id` = 40",
    ]


def test_analyze_picks_matching_normal_baseline_for_query_before():
    """注入判定为真时，query_before 选正常登录基线而非基线集合末尾的超长值。"""
    giant = "SELECT name,id FROM Users WHERE login='" + "a" * 40000 + "'"
    baseline = [
        "SELECT `id`, `name` FROM `Users` AS `User` WHERE `User`.`id` = 40",
        giant,
        "SELECT name,id FROM Users WHERE login='admin@example.com'",
    ]
    injected = "SELECT name,id FROM Users WHERE login='tester99'REPLACE'"
    truth = analyze(
        request_id="r-injected",
        statements=[Statement(timestamp="", thread_id="1", command="Query", sql=injected)],
        baseline_sql=baseline,
    )
    assert truth.success is True and "query_struct_diff" in truth.evidence
    assert truth.query_before == "SELECT name,id FROM Users WHERE login='admin@example.com'"
    assert truth.query_after == injected


def test_merge_baseline_cleans_loaded_file_and_expands_shapes(tmp_path):
    baseline_file = tmp_path / "baselines.json"
    baseline_file.write_text(
        json.dumps(
            {
                "schema_version": 2,
                "attack_types": {
                    "sqli": {
                        "dvna|GET|/x|id": {
                            "request_id": "r-1",
                            "sqls": ["SELECT * FROM Products WHERE id='1'"],
                            "duration_ms": 20.0,
                        },
                        "dvna|GET|/x|id[$gt]": {
                            "request_id": "r-op",
                            "sqls": ["SELECT * FROM Products WHERE id > '0'"],
                            "duration_ms": 5.0,
                        },
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    provider = GeneralLogProvider(str(tmp_path / "general.log"), baseline_path=str(baseline_file))
    assert set(provider._baselines) == {"dvna|GET|/x|id"}
    on_disk = json.loads(baseline_file.read_text(encoding="utf-8"))
    assert set(on_disk["attack_types"]["sqli"]) == {"dvna|GET|/x|id"}

    assert provider.merge_baseline(
        "dvna|GET|/x|id", "r-2", ["SELECT * FROM Products WHERE id='2'"],
        observed_duration_ms=10.0,
    )
    # 仅字面量不同的 SQL 结构相同，只保留一条代表。
    assert provider._baselines["dvna|GET|/x|id"]["sqls"] == ["SELECT * FROM Products WHERE id='1'"]
    assert provider._baselines["dvna|GET|/x|id"]["duration_ms"] == 10.0
    assert not provider.merge_baseline(
        "dvna|GET|/x|id[$gt]", "r-op", ["SELECT * FROM Products WHERE id > '0'"]
    )
    assert not provider.merge_baseline(
        "dvna|GET|/x|id", "r-bad", ["SELECT * FROM Products WHERE id='1' UNION SELECT 1,2"]
    )


def test_sql_match_ignores_identifiers_and_table_substrings():
    """候选只出现在表名/列名中不算 SQL 匹配，避免 login 命中 phome_enewsloginfail。"""
    from groundtruth.criteria import matched_sql_candidates

    sqls = ["SELECT count(*) AS total FROM phome_enewsloginfail WHERE ip='192.168.58.112'"]
    candidates = [
        {"location": "body-form", "name": "enews", "raw": "login", "decoded": "login"},
        {"location": "body-form", "name": "table", "raw": "login", "decoded": "login"},
    ]
    assert matched_sql_candidates(candidates, sqls) == []
    # 即使命中完整标识符 FROM login，普通候选也不应作为 SQL 注入匹配。
    sqls = ["SELECT * FROM login WHERE id='1'"]
    assert matched_sql_candidates(candidates, sqls) == []


def test_structural_candidate_inside_string_literal_is_not_success():
    """1 OR 1=1 仅作为字符串字面量内容出现在 SQL 中时不算结构注入。"""
    payload = "1 OR 1=1"
    truth = GroundTruth(
        attack_type="sqli", request_id="r-literal", success=True,
        evidence=["query_struct_diff"],
        queries=["SELECT * FROM notes WHERE body='1 OR 1=1'"],
    )
    assert not confirm_truth(
        truth, [_cand(payload, name="body", location="body-form")]
    ).success


def test_escaped_or_payload_quotes_do_not_match_sql_structure():
    """应用把引号转义为 \\' 后，候选不能凭子串误判为命中 SQL 结构。"""
    payload = "admin' OR '1'='1"
    truth = GroundTruth(
        attack_type="sqli", request_id="r-escaped-or", success=True,
        evidence=["query_struct_diff"],
        queries=[
            "SELECT * FROM users WHERE username='admin\\' OR \\'1\\'=\\'1'"
        ],
    )
    assert not confirm_truth(
        truth, [_cand(payload, name="username", location="body-form")]
    ).success


def test_stacked_and_operator_candidates_match_sql():
    """分号堆叠语句和操作符参数继续能被识别为匹配。"""
    stacked = "1'; UPDATE Users SET name='pwn'-- "
    truth = GroundTruth(
        attack_type="sqli", request_id="r-stack-split", success=True,
        evidence=["query_struct_diff", "side_effect"],
        queries=[
            "SELECT * FROM users WHERE id='1'",
            "UPDATE Users SET name='pwn'",
        ],
    )
    assert confirm_truth(truth, [_cand(stacked, name="id")]).success

    operator = _cand("1", name="id[$ne]")
    op_truth = GroundTruth(
        attack_type="sqli", request_id="r-op", success=True,
        evidence=["query_struct_diff"],
        queries=["SELECT * FROM users WHERE id != '1'"],
    )
    assert confirm_truth(op_truth, [operator]).success
