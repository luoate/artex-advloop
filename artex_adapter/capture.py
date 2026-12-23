"""从网关捕获记录中挖掘 SQL 注入载荷并做家族归类。

网关会把每个经过的请求（含检测结果、请求头、请求体）以 JSONL 记录保存。
本模块读取这些记录，只保留检测器判定为 SQLi 的请求，重新规范化并逐候选
验证后抽取载荷，输出可用于回放/训练/统计的样本列表。

注意：这里只使用已有的 ``detection`` 结果做筛选，不重新判定整条请求，
然后再对单个候选调用规则检测器以确认其确实命中规则，策略偏保守。
"""

from __future__ import annotations

import base64
import json
from collections import Counter
from dataclasses import replace

from gateway.detector.rules.command_injection import classify_command_injection_family
from gateway.detector.rules.csrf import classify_csrf_family
from gateway.detector.rules.file_upload import classify_file_upload_family
from gateway.detector.rules.nosql import classify_nosql_family
from gateway.detector.rules.open_redirect import classify_open_redirect_family
from gateway.detector.rules.path_traversal import classify_path_traversal_family
from gateway.detector.rules.ssrf import classify_ssrf_family
from gateway.detector.rules.ssti import classify_ssti_family
from gateway.detector.rules.xss import classify_xss_family
from gateway.detector.rules.xxe import classify_xxe_family
from gateway.detector.rules_v0 import RulesDetector
from gateway.normalize import normalize_request
from groundtruth.attack_types import DEFAULT_ATTACK_TYPE, is_positive_label


def load_records(path: str) -> list[dict]:
    """读取网关记录的 JSONL 文件。

    参数:
        path: JSONL 文件路径，每行一个 JSON 对象。

    返回:
        记录字典列表；空行会被跳过。

    异常:
        OSError: 文件无法打开。
        json.JSONDecodeError: 存在非法 JSON 行时向上抛出。
    """
    records: list[dict] = []
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    return records


def classify_family(hits: list[str], attack_type: str = DEFAULT_ATTACK_TYPE,
                    value: str = "") -> str:
    """根据规则命中标签与载荷文本推断攻击技术家族。

    参数:
        hits: 规则检测器返回的命中标签列表。
        attack_type: 攻击类型；默认 SQLi（保持旧调用口径）。
        value: 候选载荷文本，供规则命中的次要推断（如 XSS 家族）使用。

    返回:
        SQLi：``union``、``time``、``error``、``stacked``、``boolean``；
        XSS：``script``、``event``、``attribute``、``javascript_uri``、``svg``；
        没有匹配到任何已知标签时返回 ``unknown``。
    """
    if attack_type == "xss":
        return classify_xss_family(hits or [], value)
    if attack_type == "command_injection":
        return classify_command_injection_family(hits or [], value)
    if attack_type == "ssrf":
        return classify_ssrf_family(hits or [], value)
    if attack_type == "xxe":
        return classify_xxe_family(hits or [], value)
    if attack_type == "path_traversal":
        return classify_path_traversal_family(hits or [], value)
    if attack_type == "file_upload":
        return classify_file_upload_family(hits or [], value)
    if attack_type == "nosql":
        return classify_nosql_family(hits or [], value)
    if attack_type == "ssti":
        return classify_ssti_family(hits or [], value)
    if attack_type == "csrf":
        return classify_csrf_family(hits or [], value)
    if attack_type == "open_redirect":
        return classify_open_redirect_family(hits or [], value)
    # 元组顺序即优先级：同时命中多类标签时取靠前的家族。
    for family, tags in (
        ("union", {"union_select"}),
        ("time", {"time_based"}),
        ("error", {"error_based"}),
        ("stacked", {"stacked_query"}),
        ("boolean", {"tautology", "boolean_blind"}),
    ):
        if tags & set(hits):
            return family
    return "unknown"


def extract_payloads(records: list[dict], detector: RulesDetector | None = None,
                     attack_type: str = DEFAULT_ATTACK_TYPE) -> list[dict]:
    """从网关记录中提取被判为指定攻击类型（默认 SQLi）的具体载荷。

    该过程刻意保持保守：只从检测器标记为正类的请求中挖掘。
    记录本身已带有检测结果，因此直接复用。
    """
    detector = detector or RulesDetector(attack_types=(attack_type,))
    payloads: list[dict] = []
    # 用 (path|location|name|decoded) 去重，避免同一载荷重复出现。
    seen: set[str] = set()

    for record in records:
        detection = record.get("detection") or {}
        record_type = detection.get("attack_type") or attack_type
        if not is_positive_label(detection.get("label"), record_type):
            # 非目标攻击类型请求不参与载荷挖掘。
            continue

        query = record.get("query") or {}
        headers = record.get("headers") or {}
        # 请求体以 base64 存储，解码得到原始字节；缺失时按空字节处理。
        body = base64.b64decode(record.get("body_b64") or "")
        # 把网关记录还原为统一的请求对象（含候选片段列表）。
        normalized = normalize_request(
            request_id=record.get("request_id", ""),
            campaign_id=record.get("campaign_id", ""),
            lab_id=record.get("lab_id", ""),
            method=record.get("method", "GET"),
            host=record.get("path", ""),
            path=record.get("path", ""),
            query=query,
            headers=headers,
            body=body,
            client_ip=record.get("client_ip", ""),
            timestamp=record.get("timestamp", ""),
        )

        for candidate in normalized.candidates:
            # 构造只包含当前候选的副本，单独调用规则检测器验证。
            result = detector.detect(replace(normalized, candidates=[candidate]))
            if not is_positive_label(result.label, record_type):
                # 整条请求虽被判为正类，但单个候选未必命中，跳过。
                continue
            key = f"{record.get('path')}|{candidate.location}|{candidate.name}|{candidate.decoded}"
            if key in seen:
                continue
            seen.add(key)
            payloads.append(
                {
                    "request_id": record.get("request_id"),
                    "campaign_id": record.get("campaign_id"),
                    "lab_id": record.get("lab_id"),
                    "method": record.get("method"),
                    "url": record.get("url"),
                    "path": record.get("path"),
                    "location": candidate.location,
                    "param": candidate.name,
                    "raw": candidate.raw,
                    "decoded": candidate.decoded,
                    "attack_type": record_type,
                    "family": classify_family(result.hits, record_type, candidate.decoded),
                    "hits": result.hits,
                    "score": result.score,
                }
            )

    return payloads


def family_histogram(payloads: list[dict]) -> dict[str, int]:
    """统计各注入家族在载荷列表中的数量。

    参数:
        payloads: ``extract_payloads`` 返回的载荷字典列表。

    返回:
        ``{family: count}`` 计数；没有载荷时返回空字典。
    """
    return dict(Counter(payload["family"] for payload in payloads))
