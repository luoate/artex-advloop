from __future__ import annotations

from gateway.detector.rules_v0 import RulesDetector
from gateway.normalize import build_candidates, normalize_request


def _detect(query: dict[str, list[str]] | None = None, body: bytes = b"", headers=None):
    req = normalize_request(
        request_id="r-1",
        campaign_id="c-1",
        lab_id="sqli-labs",
        method="GET",
        host="sqli-labs.lab.local",
        path="/Less-1/",
        query=query or {},
        headers=headers or {},
        body=body,
        client_ip="127.0.0.1",
        timestamp="2026-12-11T00:00:00Z",
    )
    return RulesDetector().detect(req)


def test_tautology_is_detected():
    result = _detect({"id": ["1' OR 1=1-- "]})
    assert result.label == "sqli"
    assert "tautology" in result.hits
    assert result.score >= 0.9


def test_union_select_is_detected():
    result = _detect({"id": ["-1 UNION/**/SELECT 1,2,3"]})
    assert result.label == "sqli"
    assert "union_select" in result.hits


def test_time_based_is_detected():
    result = _detect({"id": ["1' AND SLEEP(5)--"]})
    assert result.label == "sqli"
    assert "time_based" in result.hits


def test_error_based_is_detected():
    result = _detect({"id": ["1' AND extractvalue(1,concat(0x7e,database()))--"]})
    assert result.label == "sqli"
    assert "error_based" in result.hits


def test_stacked_query_is_detected():
    result = _detect({"id": ["1'; DROP TABLE users--"]})
    assert result.label == "sqli"
    assert "stacked_query" in result.hits


def test_plain_number_is_benign():
    result = _detect({"id": ["1"]})
    assert result.label == "benign"


def test_normal_text_is_benign():
    result = _detect({"q": ["search for union select sort options"]})
    assert result.label == "benign"


def test_json_body_injection_is_detected():
    result = _detect(body=b'{"username": "admin\' or 1=1--"}', headers={"content-type": "application/json"})
    assert result.label == "sqli"


def test_utf16_json_body_injection_is_detected():
    import codecs

    payload = '{"username": "admin\' OR 1=1--"}'
    body = codecs.BOM_UTF16_LE + payload.encode("utf-16-le")
    result = _detect(body=body, headers={"content-type": "application/json"})
    assert result.label == "sqli"
    assert "tautology" in result.hits


def test_double_encoded_payload_is_detected():
    result = _detect({"id": ["1%2527%2520OR%25201%253D1--"]})
    assert result.label == "sqli"


def test_unclosed_relation_in_form_body_is_detected():
    # DVNA: login='<input>'; the input supplies the opening quote only.
    result = _detect(
        body=b"login=admin%27+OR+%271%27%3D%271",
        headers={"content-type": "application/x-www-form-urlencoded"},
    )
    assert result.label == "sqli"
    assert "tautology" in result.hits


def test_quoted_tautology_with_balanced_quotes_is_detected():
    result = _detect({"id": ["admin' OR 'a'='a'"]})
    assert result.label == "sqli"
    assert "tautology" in result.hits
