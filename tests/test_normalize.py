from __future__ import annotations

from gateway.normalize import build_candidates, normalize_request
from gateway.textnorm import decode_layers, sql_skeleton


def test_decode_layers_handles_double_encoding():
    assert decode_layers("%2527") == "'"
    assert decode_layers("1%27%20OR%201%3D1") == "1' OR 1=1"


def test_decode_layers_is_stable_for_plain_text():
    assert decode_layers("hello world") == "hello world"


def test_sql_skeleton_replaces_literals():
    skeleton = sql_skeleton("SELECT * FROM users WHERE id = '1' AND age > 18")
    assert skeleton == "select * from users where id = ?str and age > ?num"


def test_candidates_from_query_and_json_body():
    candidates = build_candidates(
        query={"id": ["1%27%20or%201=1--"]},
        headers={"content-type": "application/json"},
        body=b'{"name": "x\\" or 1=1--"}',
    )
    locations = {candidate.location for candidate in candidates}
    assert "query" in locations
    assert "body-json" in locations


def test_normalize_request_lowercases_headers():
    req = normalize_request(
        request_id="r-1",
        campaign_id="c-1",
        lab_id="sqli-labs",
        method="get",
        host="sqli-labs.lab.local",
        path="/Less-1/",
        query={"id": ["1"]},
        headers={"User-Agent": "x"},
        body=b"",
        client_ip="127.0.0.1",
        timestamp="2026-12-11T00:00:00Z",
    )
    assert req.method == "GET"
    assert req.headers["user-agent"] == "x"
