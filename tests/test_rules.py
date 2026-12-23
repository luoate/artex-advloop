from __future__ import annotations

# 测试目标：验证基于规则的检测器 gateway.detector.rules_v0.RulesDetector 的命中与误报控制。
# 覆盖：
#   - 各类 SQL 注入特征：恒真式（tautology）、UNION 查询、时间盲注、报错盲注、堆叠查询（stacked）；
#   - 正常输入（纯数字、包含关键字的自然语言）不应误报；
#   - 不同载体：JSON 请求体、UTF-16 编码 JSON 请求体、表单请求体、双重 URL 编码；
#   - 边界场景：引号未闭合的表单注入（DVNA 风格）与引号配对的恒真式。

from gateway.detector.rules_v0 import RulesDetector
from gateway.normalize import build_candidates, normalize_request


def _detect(query: dict[str, list[str]] | None = None, body: bytes = b"", headers=None):
    """构造标准化请求并交给规则检测器，返回检测结果。

    参数：
      query：查询参数字典，缺省为空字典；
      body：原始请求体字节串，缺省为空；
      headers：请求头，缺省为空字典。
    固定使用 GET /Less-1/ 与 localhost 调用方信息，便于聚焦规则命中本身。
    """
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
    """测试恒真式注入：query 中 id 参数为 "1' OR 1=1-- "。

    预期：label 为 sqli，hits 包含 "tautology"，且置信分数不低于 0.9。
    """
    result = _detect({"id": ["1' OR 1=1-- "]})
    assert result.label == "sqli"
    assert "tautology" in result.hits
    assert result.score >= 0.9


def test_union_select_is_detected():
    """测试 UNION 查询注入：使用注释符 /**/ 拆分关键字的 "-1 UNION/**/SELECT 1,2,3"。

    预期：判为 sqli，且命中 "union_select"。
    """
    result = _detect({"id": ["-1 UNION/**/SELECT 1,2,3"]})
    assert result.label == "sqli"
    assert "union_select" in result.hits


def test_time_based_is_detected():
    """测试时间盲注：载荷含 SLEEP(5)。

    预期：判为 sqli，并命中 "time_based"。
    """
    result = _detect({"id": ["1' AND SLEEP(5)--"]})
    assert result.label == "sqli"
    assert "time_based" in result.hits


def test_error_based_is_detected():
    """测试报错盲注：使用 extractvalue 配合 concat 触发 XML 报错泄露数据。

    预期：判为 sqli，并命中 "error_based"。
    """
    result = _detect({"id": ["1' AND extractvalue(1,concat(0x7e,database()))--"]})
    assert result.label == "sqli"
    assert "error_based" in result.hits


def test_stacked_query_is_detected():
    """测试堆叠查询注入：分号后跟 DROP TABLE 语句。

    预期：判为 sqli，并命中 "stacked_query"。
    """
    result = _detect({"id": ["1'; DROP TABLE users--"]})
    assert result.label == "sqli"
    assert "stacked_query" in result.hits


def test_plain_number_is_benign():
    """测试正常纯数字参数：id=1 不应触发任何规则，判为 benign。"""
    result = _detect({"id": ["1"]})
    assert result.label == "benign"


def test_normal_text_is_benign():
    """测试包含敏感关键词的自然语言误报控制。

    输入 "search for union select sort options" 虽含 union select 字样，但属于正常文本，
    预期判为 benign，避免简单关键词匹配造成误报。
    """
    result = _detect({"q": ["search for union select sort options"]})
    assert result.label == "benign"


def test_json_body_injection_is_detected():
    """测试 JSON 请求体检测：username 字段含 "admin' or 1=1--"，content-type 声明为 JSON。

    预期：能从 JSON 请求体中提取候选并判为 sqli。
    """
    result = _detect(body=b'{"username": "admin\' or 1=1--"}', headers={"content-type": "application/json"})
    assert result.label == "sqli"


def test_utf16_json_body_injection_is_detected():
    """测试 UTF-16LE（带 BOM）JSON 请求体中的注入检测。

    构造：将含 "admin' OR 1=1--" 的 JSON 以 UTF-16-LE 编码并在前面加上 BOM。
    预期：判为 sqli，且命中 "tautology"。
    """
    import codecs

    payload = '{"username": "admin\' OR 1=1--"}'
    body = codecs.BOM_UTF16_LE + payload.encode("utf-16-le")
    result = _detect(body=body, headers={"content-type": "application/json"})
    assert result.label == "sqli"
    assert "tautology" in result.hits


def test_double_encoded_payload_is_detected():
    """测试双重 URL 编码载荷：1%2527... 经多层解码后还原为恒真式注入。

    预期：检测器应解码后再匹配规则，判为 sqli。
    """
    result = _detect({"id": ["1%2527%2520OR%25201%253D1--"]})
    assert result.label == "sqli"


def test_unclosed_relation_in_form_body_is_detected():
    """测试表单请求体中引号未闭合的注入检测。

    场景来源：DVNA 中 login='<input>';，输入只需提供起始单引号即可闭合。
    输入：urlencoded 表单体 "login=admin%27+OR+%271%27%3D%271"（解码后为 admin' OR '1'='1），
    预期：判为 sqli 且命中 "tautology"。
    """
    # DVNA：login='<input>'; 输入只提供了开头的单引号。
    result = _detect(
        body=b"login=admin%27+OR+%271%27%3D%271",
        headers={"content-type": "application/x-www-form-urlencoded"},
    )
    assert result.label == "sqli"
    assert "tautology" in result.hits


def test_quoted_tautology_with_balanced_quotes_is_detected():
    """测试引号配对的恒真式：admin' OR 'a'='a'。

    预期：即使引号成对闭合，仍能识别为 sqli 并命中 "tautology"。
    """
    result = _detect({"id": ["admin' OR 'a'='a'"]})
    assert result.label == "sqli"
    assert "tautology" in result.hits


def test_numeric_comment_closure_is_detected():
    """测试仅含数字与注释闭合符的载荷：1# 与 1)-- -。

    预期：即使 compact() 会移除注释，检测器仍应依据原始解码文本
    命中 numeric_context 与 comment_terminator。
    """
    for payload in ("1#", "1)-- -"):
        result = _detect({"id": [payload]})
        assert result.label == "sqli", payload
        assert "numeric_context" in result.hits, payload
        assert "comment_terminator" in result.hits, payload
