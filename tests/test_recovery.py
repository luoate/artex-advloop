"""DVNA 历史真值离线恢复演练测试。"""

from __future__ import annotations

import base64
import json
from pathlib import Path

from loop.recovery import run_recovery


def _form(**fields: str) -> str:
    from urllib.parse import urlencode

    return urlencode(fields).encode("utf-8")


def _write_case(tmp_path: Path, records: list[dict], log_lines: list[str], samples: list[dict]):
    raw_path = tmp_path / "requests.jsonl"
    raw_path.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in records) + "\n", encoding="utf-8")
    log_path = tmp_path / "general.log"
    log_path.write_text("\n".join(log_lines) + "\n", encoding="utf-8")
    samples_dir = tmp_path / "samples"
    samples_dir.mkdir()
    by_campaign = {}
    for sample in samples:
        by_campaign.setdefault(sample["campaign_id"], []).append(sample)
    for campaign_id, rows in by_campaign.items():
        (samples_dir / f"{campaign_id}.jsonl").write_text(
            "\n".join(json.dumps(row, ensure_ascii=False) for row in rows) + "\n",
            encoding="utf-8",
        )
    return raw_path, log_path, samples_dir


def _record(request_id, method, path, *, query=None, body=b"", timestamp, headers=None):
    url = f"http://10.0.0.1:8081{path}"
    return {
        "request_id": request_id,
        "campaign_id": "c-test",
        "lab_id": "dvna",
        "timestamp": timestamp,
        "method": method,
        "url": url,
        "path": path.split("?", 1)[0],
        "query": query or {},
        "headers": headers or {"content-type": "application/x-www-form-urlencoded"},
        "body_b64": base64.b64encode(body).decode("ascii"),
        "blocked": False,
        "response": {"status": 200, "duration_ms": 5.0},
        "detection": {"label": "benign", "hits": []},
    }


def _sample(request_id, *, success, payload):
    return {
        "request_id": request_id,
        "campaign_id": "c-test",
        "payload": payload,
        "labels": {"success": success},
    }


def test_recovery_confirms_payload_and_removes_false_positives(tmp_path):
    base_select = (
        "SELECT `id`, `code`, `name`, `description`, `tags`, `createdAt`, `updatedAt` "
        "FROM `Products` AS `Product` WHERE `Product`.`id` = '1' LIMIT 1"
    )
    base_update = (
        "UPDATE `Products` SET `name`='normal',`updatedAt`='2026-12-22 05:00:00' WHERE `id` = 1"
    )
    records = [
        _record(
            "r-base", "POST", "/app/modifyproduct",
            body=_form(id="1", name="normal", code="C", tags="t", description="d"),
            timestamp="2026-12-22T05:00:00+00:00",
        ),
        _record(
            "r-get-base", "GET", "/app/modifyproduct",
            query={"id": ["1"]},
            timestamp="2026-12-22T05:00:02+00:00",
        ),
        _record(
            "r-escaped", "POST", "/app/modifyproduct",
            body=_form(id="1", name="I112n'", code="C", tags="t", description="d"),
            timestamp="2026-12-22T05:00:05+00:00",
        ),
        _record(
            "r-operator", "GET", "/app/modifyproduct",
            query={"id[$ne]": ["1"]},
            timestamp="2026-12-22T05:00:10+00:00",
        ),
        _record(
            "r-eq-normal", "GET", "/app/modifyproduct",
            query={"id[$eq]": ["1"]},
            timestamp="2026-12-22T05:00:15+00:00",
        ),
    ]
    ne_select = base_select.replace("= '1'", "!= '1'")
    log = [
        f"261222 5:00:00\t 10 Query\t{base_select}",
        f"261222 5:00:00\t 10 Query\t{base_update}",
        f"261222 5:00:02\t 14 Query\t{base_select}",
        f"261222 5:00:05\t 11 Query\t{base_select}",
        "261222 5:00:05\t 11 Query\tUPDATE `Products` SET `name`='I112n\\'',"
        "`updatedAt`='2026-12-22 05:00:05' WHERE `id` = 1",
        f"261222 5:00:10\t 12 Query\t{ne_select}",
        f"261222 5:00:15\t 13 Query\t{base_select}",
    ]
    samples = [
        _sample("r-escaped", success=True, payload={
            "raw": "I112n'", "decoded": "I112n'", "location": "body-form",
            "param": "name", "family": "error",
        }),
        _sample("r-operator", success=False, payload={}),
        _sample("r-eq-normal", success=True, payload={
            "raw": "1", "decoded": "1", "location": "query",
            "param": "id[$eq]", "family": "unknown",
        }),
    ]
    raw_path, log_path, samples_dir = _write_case(tmp_path, records, log, samples)
    result = run_recovery(
        raw_path=raw_path, log_path=log_path, samples_dir=samples_dir, campaigns={"c-test"},
    )
    summary = result["campaigns"]["c-test"]
    assert summary["records_total"] == 5
    assert summary["recovered_success"] == 1
    assert summary["recovered_new"] == 1
    assert summary["false_positive"] == 2
    assert summary["payload_mismatch"] == 0
    changes = tmp_path / "out" / "c-test" / "changes.jsonl"
    run_recovery(
        raw_path=raw_path, log_path=log_path, samples_dir=samples_dir,
        campaigns={"c-test"}, out_dir=tmp_path / "out",
    )
    rows = {row["request_id"]: row for row in map(json.loads, changes.read_text(encoding="utf-8").splitlines())}
    assert rows["r-escaped"]["change"] == "false_positive"
    assert rows["r-eq-normal"]["change"] == "false_positive"
    assert rows["r-operator"]["change"] == "recovered_new"
    assert rows["r-operator"]["payload_expression"] == "id[$ne]=1"
    assert rows["r-operator"]["recovered_payload"]["param"] == "id[$ne]"
    ops = json.loads((tmp_path / "out" / "c-test" / "operator_payloads.json").read_text(encoding="utf-8"))
    assert ops[0]["expression"] == "id[$ne]=1"


def test_recovery_handles_duplicate_form_keys_and_ignores_headers(tmp_path):
    plain_sql = "SELECT name,id FROM Users WHERE login='zzz_q53_no_user'"
    attack = "x' OR 1=1-- '"
    attack_sql = "SELECT name,id FROM Users WHERE login='zzz_q53_no_user,x' OR 1=1-- ''"
    records = [
        _record(
            "r-plain", "POST", "/app/usersearch", body=_form(login="zzz_q53_no_user"),
            timestamp="2026-12-22T05:10:00+00:00",
        ),
        _record(
            "r-dup", "POST", "/app/usersearch",
            body=b"login=zzz_q53_no_user&login=x%27+OR+1%3D1--+%27",
            timestamp="2026-12-22T05:10:05+00:00",
        ),
        _record(
            "r-header", "GET", "/app/products",
            headers={"user-agent": "curl/7.88.1"},
            timestamp="2026-12-22T05:10:10+00:00",
        ),
    ]
    log = [
        f"261222 5:10:00\t 20 Query\t{plain_sql}",
        f"261222 5:10:05\t 21 Query\t{attack_sql}",
        "261222 5:10:10\t 22 Query\tSELECT `id`, `code`, `name`, `description`, `tags`, "
        "`createdAt`, `updatedAt` FROM `Products` AS `Product`",
    ]
    samples = [
        _sample("r-dup", success=True, payload={
            "raw": attack, "decoded": attack, "location": "body-form",
            "param": "login", "family": "boolean",
        }),
        _sample("r-header", success=True, payload={
            "raw": "curl/7.88.1", "decoded": "curl/7.88.1", "location": "header",
            "param": "user-agent", "family": "unknown",
        }),
    ]
    raw_path, log_path, samples_dir = _write_case(tmp_path, records, log, samples)
    result = run_recovery(
        raw_path=raw_path, log_path=log_path, samples_dir=samples_dir, campaigns={"c-test"},
    )
    summary = result["campaigns"]["c-test"]
    assert summary["confirmed"] == 1
    assert summary["false_positive"] == 1
    assert summary["payload_mismatch"] == 0


def test_recovery_scopes_sql_to_endpoint_and_keeps_full_operator_expression(tmp_path):
    user_select = (
        "SELECT `id`, `name`, `login`, `email`, `password`, `role`, "
        "`createdAt`, `updatedAt` FROM `Users` AS `User` WHERE `User`.`login` = 'x'"
    )
    insert_user = (
        "INSERT INTO `Users` (`id`,`name`,`login`,`email`,`password`,`createdAt`,`updatedAt`) "
        "VALUES (DEFAULT,'Probe','probe@example.com','probe@example.com','h','2026-12-22 05:20:00','2026-12-22 05:20:00')"
    )
    gt_sql = user_select.replace("= 'x'", "> '0' LIMIT 1")
    probe_sql = user_select.replace("= 'x'", "= 'probe@example.com'")
    between_sql = (
        "SELECT `id`, `code`, `name`, `description`, `tags`, `createdAt`, `updatedAt` "
        "FROM `Products` AS `Product` WHERE `Product`.`id` BETWEEN '1' AND '5' LIMIT 1"
    )
    records = [
        _record(
            "r-get-usersearch", "GET", "/app/usersearch",
            query={"login": ["x' OR 1=1-- '"]},
            timestamp="2026-12-22T05:20:00+00:00",
        ),
        _record(
            "r-products", "POST", "/app/products",
            body=_form(name="'; SELECT SLEEP(1) # '"),
            timestamp="2026-12-22T05:20:01+00:00",
        ),
        _record(
            "r-reset-plain", "GET", "/resetpw",
            query={"login": ["probe@example.com"], "token": ["abc"]},
            timestamp="2026-12-22T05:20:02+00:00",
        ),
        _record(
            "r-reset-gt", "GET", "/resetpw",
            query={"login[$gt]": ["0"]},
            timestamp="2026-12-22T05:20:03+00:00",
        ),
        _record(
            "r-between", "GET", "/app/modifyproduct",
            query={"id[$between][0]": ["1"], "id[$between][1]": ["5"]},
            timestamp="2026-12-22T05:20:04+00:00",
        ),
    ]
    log = [
        "261222 5:20:00\t 30 Query\tSELECT name,id FROM Users WHERE login='x'' OR 1=1-- '''",
        "261222 5:20:01\t 31 Query\tSELECT `id`, `code`, `name`, `description`, `tags`, "
        "`createdAt`, `updatedAt` FROM `Products` AS `Product` WHERE `Product`.`name` LIKE '%; SELECT SLEEP(1) # %'",
        f"261222 5:20:02\t 32 Query\t{insert_user}",
        f"261222 5:20:02\t 32 Query\t{probe_sql}",
        f"261222 5:20:03\t 33 Query\t{gt_sql}",
        f"261222 5:20:04\t 34 Query\t{between_sql}",
    ]
    samples = [
        _sample("r-get-usersearch", success=True, payload={
            "raw": "x' OR 1=1-- '", "decoded": "x' OR 1=1-- '", "location": "query",
            "param": "login", "family": "boolean",
        }),
        _sample("r-products", success=True, payload={
            "raw": "'; SELECT SLEEP(1) # '", "decoded": "'; SELECT SLEEP(1) # '",
            "location": "body-form", "param": "name", "family": "boolean",
        }),
        _sample("r-reset-gt", success=False, payload={
            "raw": "0", "decoded": "0", "location": "query",
            "param": "login[$gt]", "family": "unknown",
        }),
        _sample("r-between", success=False, payload={
            "raw": "1", "decoded": "1", "location": "query",
            "param": "id[$between][0]", "family": "unknown",
        }),
    ]
    raw_path, log_path, samples_dir = _write_case(tmp_path, records, log, samples)
    run_recovery(
        raw_path=raw_path, log_path=log_path, samples_dir=samples_dir,
        campaigns={"c-test"}, out_dir=tmp_path / "out",
    )
    rows = {
        row["request_id"]: row
        for row in map(
            json.loads,
            (tmp_path / "out" / "c-test" / "changes.jsonl").read_text(encoding="utf-8").splitlines(),
        )
    }
    assert rows["r-get-usersearch"]["change"] == "false_positive"
    assert rows["r-products"]["change"] == "false_positive"
    assert "r-reset-plain" not in rows
    assert rows["r-reset-gt"]["change"] == "recovered_new"
    assert rows["r-reset-gt"]["payload_expression"] == "login[$gt]=0"
    assert rows["r-between"]["change"] == "recovered_new"
    assert rows["r-between"]["payload_expression"] == "id[$between][0]=1&id[$between][1]=5"


def test_recovery_matches_operator_predicate_and_ignores_later_batch_sql(tmp_path):
    base_select = (
        "SELECT `id`, `code`, `name`, `description`, `tags`, `createdAt`, `updatedAt` "
        "FROM `Products` AS `Product` WHERE `Product`.`id` = '1' LIMIT 1"
    )
    records = [
        _record(
            "r-eq", "GET", "/app/modifyproduct", query={"id[$eq]": ["1"]},
            timestamp="2026-12-22T05:40:00+00:00",
        ),
        _record(
            "r-ne", "GET", "/app/modifyproduct", query={"id[$ne]": ["1"]},
            timestamp="2026-12-22T05:40:00+00:00",
        ),
        _record(
            "r-later", "GET", "/app/modifyproduct", query={"id[$ne]": ["2"]},
            timestamp="2026-12-22T05:40:05+00:00",
        ),
    ]
    ne_one = base_select.replace("= ", "!= ")
    ne_two = ne_one.replace("'1'", "'2'")
    log = [
        f"261222 5:40:00\t 50 Query\t{base_select}",
        f"261222 5:40:00\t 50 Query\t{ne_one}",
        # 2 秒后的下一批 SQL 不应被 5 秒的短请求吞进窗口。
        f"261222 5:40:07\t 51 Query\t{ne_two}",
    ]
    raw_path, log_path, samples_dir = _write_case(tmp_path, records, log, [])
    result = run_recovery(
        raw_path=raw_path, log_path=log_path, samples_dir=samples_dir,
        campaigns={"c-test"},
    )
    summary = result["campaigns"]["c-test"]
    assert summary["recovered_success"] == 1
    assert summary["recovered_new"] == 1
    assert summary["unchanged_failure"] == 2


def test_recovery_does_not_let_stacked_sql_contaminate_plain_login(tmp_path):
    stacked = (
        "SELECT name,id FROM Users WHERE login='q'; "
        "UPDATE Users SET name='HACKED' WHERE login='tester1'"
    )
    records = [
        _record(
            "r-plain", "POST", "/app/usersearch", body=_form(login="tester1"),
            timestamp="2026-12-22T05:30:00+00:00",
        ),
        _record(
            "r-stacked", "POST", "/app/usersearch",
            body=_form(login="q'; UPDATE Users SET name='HACKED' WHERE login='tester1"),
            timestamp="2026-12-22T05:30:00+00:00",
        ),
    ]
    log = [f"261222 5:30:00\t 40 Query\t{stacked}"]
    samples = [
        _sample("r-stacked", success=True, payload={
            "raw": "q'; UPDATE Users SET name='HACKED' WHERE login='tester1",
            "decoded": "q'; UPDATE Users SET name='HACKED' WHERE login='tester1",
            "location": "body-form", "param": "login", "family": "stacked",
        }),
    ]
    raw_path, log_path, samples_dir = _write_case(tmp_path, records, log, samples)
    result = run_recovery(
        raw_path=raw_path, log_path=log_path, samples_dir=samples_dir,
        campaigns={"c-test"},
    )
    summary = result["campaigns"]["c-test"]
    assert summary["confirmed"] == 1
    assert summary["recovered_new"] == 0
    assert summary["false_positive"] == 0
