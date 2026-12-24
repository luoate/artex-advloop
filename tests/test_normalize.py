from __future__ import annotations

# 测试目标：验证 gateway 的文本归一化与请求候选参数抽取（gateway.normalize / gateway.textnorm）。
# 覆盖：
#   - decode_layers 能处理多重 URL 编码，并对普通文本保持稳定（幂等不误伤）；
#   - sql_skeleton 会用占位符替换字符串/数字字面量，以便结构比较；
#   - build_candidates 能从 query 与 JSON body 中抽取候选参数；
#   - normalize_request 会把方法大写、请求头键名小写；
#   - UTF-16（LE/BE、带/不带 BOM）以及显式声明 charset 的请求体都能被正确解码并抽取 body-json 候选。

import codecs

from gateway.normalize import build_candidates, normalize_request
from gateway.textnorm import decode_layers, sql_skeleton


def test_decode_layers_handles_double_encoding():
    """测试多层解码：双重 URL 编码（%25 -> %）应被逐层还原。

    输入 "%2527" 两次编码后应还原为单引号；
    输入 "1%27%20OR%201%3D1" 应还原为 "1' OR 1=1"。
    """
    assert decode_layers("%2527") == "'"
    assert decode_layers("1%27%20OR%201%3D1") == "1' OR 1=1"


def test_decode_layers_is_stable_for_plain_text():
    """测试普通文本稳定性：不含编码的文本经解码后保持不变，避免误改正常内容。"""
    assert decode_layers("hello world") == "hello world"


def test_sql_skeleton_replaces_literals():
    """测试 SQL 骨架化：字符串与数字字面量分别替换为 ?str 与 ?num，关键字小写。

    输入：包含字符串字面量 '1' 和数字字面量 18 的 SELECT 语句。
    预期：骨架为 "select * from users where id = ?str and age > ?num"。
    """
    skeleton = sql_skeleton("SELECT * FROM users WHERE id = '1' AND age > 18")
    assert skeleton == "select * from users where id = ?str and age > ?num"


def test_candidates_from_query_and_json_body():
    """测试候选参数抽取：同时覆盖 query 与 JSON 请求体。

    输入：query 中 id 为编码后的注入串；content-type 为 application/json，body 为含转义引号的 JSON。
    预期：抽取结果的 location 集合中同时包含 "query" 与 "body-json"。
    """
    candidates = build_candidates(
        query={"id": ["1%27%20or%201=1--"]},
        headers={"content-type": "application/json"},
        body=b'{"name": "x\\" or 1=1--"}',
    )
    locations = {candidate.location for candidate in candidates}
    # 两种来源位置都应被识别
    assert "query" in locations
    assert "body-json" in locations


def test_normalize_request_lowercases_headers():
    """测试请求标准化：HTTP 方法大写化，请求头键名小写化。

    输入：method="get"，headers 键为 "User-Agent"。
    预期：req.method == "GET"，且 req.headers["user-agent"] 存在且值为 "x"。
    """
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
    # 方法统一转为大写
    assert req.method == "GET"
    # 请求头键统一转为小写
    assert req.headers["user-agent"] == "x"


def test_utf16_json_body_is_decoded_into_body_json_candidates():
    """测试 UTF-16 JSON 请求体解码：带 BOM 的 LE/BE 以及无 BOM（按 NUL 字节奇偶检测）均需支持。

    构造：同一 JSON 载荷分别编码为 UTF-16-LE+BOM、UTF-16-BE+BOM、纯 UTF-16-LE 三种字节串。
    预期：每种都能解出 body-json 候选 ("body-json", "username", "admin' OR '1'='1")。
    回归点：此前可能只处理 UTF-8 或带 BOM 的情况，导致 UTF-16 载荷漏检。
    """
    payload = '{"username": "admin\' OR \'1\'=\'1", "password": "testpass"}'
    bodies = (
        codecs.BOM_UTF16_LE + payload.encode("utf-16-le"),
        codecs.BOM_UTF16_BE + payload.encode("utf-16-be"),
        payload.encode("utf-16-le"),  # 无 BOM：通过 NUL 字节的奇偶位置检测编码
    )
    for body in bodies:
        candidates = build_candidates(
            query={}, headers={"content-type": "application/json"}, body=body,
        )
        # 收集所有来自 body-json 的候选三元组 (location, name, decoded)
        body_json = {(c.location, c.name, c.decoded) for c in candidates if c.location == "body-json"}
        # 解码后的 username 值应与原始注入内容一致
        assert ("body-json", "username", "admin' OR '1'='1") in body_json


def test_declared_utf16_charset_is_honored():
    """测试显式 charset 声明：content-type 中的 charset=UTF-16BE 应优先用于解码（无 BOM 场景）。

    输入：以 UTF-16-BE 编码的 JSON 字节串（不含 BOM），头部声明 charset=UTF-16BE。
    预期：能抽取出 location=="body-json" 且 decoded=="x' OR 1=1--" 的候选。
    """
    payload = '{"username": "x\' OR 1=1--"}'
    body = payload.encode("utf-16-be")
    candidates = build_candidates(
        query={}, headers={"content-type": "application/json; charset=UTF-16BE"}, body=body,
    )
    assert any(c.location == "body-json" and c.decoded == "x' OR 1=1--" for c in candidates)


def test_candidates_preserve_wire_encoding_for_query_form_and_json():
    """测试候选保留线上原始编码 wire，同时 decoded 仍为多层解码后的值。

    构造：
      - query：原始 query_raw 中 ``apple%27`` 与 ``%2527+OR+1%3D1``；
      - body-form：``login=admin%27+OR+%271%27%3D%271``；
      - body-json：JSON 字符串中使用 ``\\u0027`` 与 ``\\u0041`` 转义。
    预期：raw/decoded 与既有行为一致；wire 分别保留 ``%27``、``%2527``、
      ``%27+...`` 与 ``\\u0027``/``\\u0041`` 原始形态。
    """
    query_candidates = build_candidates(
        {"q": ["apple'", "' OR 1=1"]},
        {},
        b"",
        query_raw="q=apple%27&q=%2527+OR+1%3D1",
    )
    assert [(c.raw, c.wire, c.decoded) for c in query_candidates] == [
        ("apple'", "apple%27", "apple'"),
        ("' OR 1=1", "%2527+OR+1%3D1", "' OR 1=1"),
    ]

    form_candidates = build_candidates(
        {},
        {"content-type": "application/x-www-form-urlencoded"},
        b"login=admin%27+OR+%271%27%3D%271&x=1",
    )
    login = next(c for c in form_candidates if c.name == "login")
    assert login.raw == login.decoded == "admin' OR '1'='1"
    assert login.wire == "admin%27+OR+%271%27%3D%271"

    body = b'{"username":"admin\\u0027 OR 1=1","note":"\\u0041"}'
    json_candidates = build_candidates(
        {}, {"content-type": "application/json"}, body,
    )
    username = next(c for c in json_candidates if c.name == "username")
    note = next(c for c in json_candidates if c.name == "note")
    assert username.raw == username.decoded == "admin' OR 1=1"
    assert username.wire == "admin\\u0027 OR 1=1"
    assert note.wire == "\\u0041"
    assert note.decoded == "A"


def test_record_candidate_dicts_keeps_cookie_header_and_all_parameters():
    """网关记录重建候选时不做展示过滤：cookie、header 与多参数全部保留并带 wire。"""
    from gateway.normalize import record_candidate_dicts

    record = {
        "url": "http://gw/Less-20/?id=1%27&title=Iron",
        "path": "/Less-20/",
        "query": {"id": ["1'"], "title": ["Iron"]},
        "headers": {
            "cookie": "a=1; probe=x%27%20OR%201%3D1--",
            "user-agent": "x' OR '1'='1",
        },
        "body_b64": "",
    }
    rows = record_candidate_dicts(record)
    by_key = {(row["location"], row["name"], row["wire"]): row for row in rows}
    assert ("query", "id", "1%27") in by_key
    assert ("query", "title", "Iron") in by_key
    cookie = by_key[("header", "cookie", " probe=x%27%20OR%201%3D1--")]
    assert cookie["decoded"] == " probe=x' OR 1=1--"
    assert ("header", "user-agent", "x' OR '1'='1") in by_key
    # 记录中没有 query_raw 时，从 url 的 query 串回退还原 wire。
    assert by_key[("query", "id", "1%27")]["decoded"] == "1'"
