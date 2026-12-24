# 测试模块：基线卫生与请求级成功判定口径（groundtruth.criteria / collector provider）
from __future__ import annotations

import json

from groundtruth.collector import GroundTruth, GeneralLogProvider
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
    assert len(provider._baselines["dvna|GET|/x|id"]["sqls"]) == 2
    assert provider._baselines["dvna|GET|/x|id"]["duration_ms"] == 10.0
    assert not provider.merge_baseline(
        "dvna|GET|/x|id[$gt]", "r-op", ["SELECT * FROM Products WHERE id > '0'"]
    )
    assert not provider.merge_baseline(
        "dvna|GET|/x|id", "r-bad", ["SELECT * FROM Products WHERE id='1' UNION SELECT 1,2"]
    )
