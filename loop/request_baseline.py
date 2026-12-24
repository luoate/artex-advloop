# 本模块实现 HTTP 请求离线基线：读取冻结的带标签 HTTP 用例（JSONL），
# SQLi 专用隔离工具：规则 v0 历史基线复现固定以 sqli 为目标，不参与多攻击类型公共闭环。
# 可选地绑定本机网关捕获文件（captures JSONL，按行摘要校验），用规则检测器
# rules v0 打分，并通过 archive_offline_evaluation 冻结为离线评估档案。
# 用途：在没有实时网关/靶场的情况下，对 HTTP 请求级检测能力做可复现回归基线。
#
# 流程：
#   1. 读取 cases JSONL，计算整文件 sha256；
#   2. 若用例声明了 capture_sha256，则要求 --captures 提供捕获文件并逐行摘要匹配，
#      得到该请求真实的 method/path/query/headers/body；
#   3. 无捕获的用例使用用例内联的 request 上下文（method/route/query/content_type/body）；
#   4. 统一经 gateway.normalize.normalize_request 归一化后交给 RulesDetector 检测；
#   5. 生成与文本基线一致的离线档案（含 request_dataset 元数据，报告附带按位置统计）。
from __future__ import annotations

import base64
import json
from collections.abc import Iterator
from hashlib import sha256
from pathlib import Path

from gateway.detector.base import NormalizedRequest
from gateway.detector.rules_v0 import RulesDetector
from gateway.normalize import normalize_request
from loop.archive import archive_offline_evaluation


def _json_records(content: bytes) -> Iterator[tuple[dict, str]]:
    """逐行解析 JSONL 字节内容，产出 (对象, 该行 sha256)。

    参数：
      content: JSONL 原始字节，允许 UTF-8 BOM。
    返回：
      生成器，逐项产出 (data, digest)，其中 digest 是去掉首尾空白后的 JSON 行
      UTF-8 字节的 sha256 十六进制串（用于与冻结的 capture_sha256 对照）。
    异常：
      ValueError: 某行不是合法 JSON、不是对象、缺少非空 request_id，
                  错误信息带 "JSONL line N:" 行号前缀。
    说明：
      空行会被跳过，但仍占用原始行号计数。
    """
    for number, line in enumerate(content.decode("utf-8-sig").split("\n"), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            data = json.loads(line)
            if not isinstance(data, dict):
                raise ValueError("expected a JSON object")
            request_id = data.get("request_id")
            if not isinstance(request_id, str) or not request_id.strip():
                raise ValueError("request_id is required")
        except ValueError as exc:
            raise ValueError(f"JSONL line {number}: {exc}") from exc
        yield data, sha256(line.encode("utf-8")).hexdigest()


def _selected_captures(cases: list[dict], captures_path: Path | None) -> dict[str, dict]:
    """加载并校验被用例按摘要引用的网关捕获记录。

    参数：
      cases       : 用例字典列表；含 capture_sha256 字段的用例期望绑定对应捕获。
      captures_path: captures JSONL 文件路径；无任何用例引用捕获时可为 None。
    返回：
      {request_id: capture 字典}，仅包含用例实际引用的捕获。
    异常：
      ValueError: 有用例引用捕获但未提供 captures_path；
                  捕获出现重复 request_id 或行摘要不等于用例声明的 capture_sha256；
                  有冻结捕获缺失（报缺失数量与最小 request_id）。
    说明：
      captures 文件中未被任何用例引用的额外记录会被忽略（允许共享更大的捕获库）。
      摘要校验保证评测所用的真实请求内容与冻结时一致，防止捕获文件被替换。
    """
    expected = {case["request_id"]: case["capture_sha256"] for case in cases if "capture_sha256" in case}
    if not expected:
        return {}
    if captures_path is None:
        raise ValueError("--captures is required for cases with capture_sha256")

    matched = {}
    for capture, digest in _json_records(captures_path.read_bytes()):
        request_id = capture["request_id"]
        if request_id not in expected:
            continue
        if request_id in matched or expected[request_id] != digest:
            raise ValueError(f"capture is duplicated or does not match its frozen digest: {request_id}")
        matched[request_id] = capture
    # 缺失时给出数量与一个示例 request_id，便于快速定位。
    if missing := expected.keys() - matched.keys():
        raise ValueError(f"{len(missing)} frozen capture(s) missing, including {min(missing)}")
    return matched


def _normalize_input(
    case: dict, capture: dict | None, campaign_id: str
) -> tuple[NormalizedRequest, str]:
    """把一条用例（及可选捕获）转换为统一的 NormalizedRequest。

    参数：
      case       : 用例字典，需含 request_id 与 request 上下文对象。
      capture    : 绑定的捕获字典或 None；非 None 时优先使用捕获中的真实请求字段。
      campaign_id: 写入归一化请求的 campaign 标识。
    返回：
      (NormalizedRequest, route 字符串)。
    异常：
      ValueError: request 上下文缺失、缺少 route、字段类型不合法、
                  capture.body_b64 不是合法 base64，或 query 结构不符。
    说明：
      - 无 capture：使用内联字段 method/route/query/content_type/body（body 必须是文本）；
      - 有 capture：使用 method/path/query/headers（取小写 content-type）/body_b64
        （严格 base64 解码，validate=True 拒绝脏字节）；
      - 离线请求的 lab_id 固定 "offline-request"，host/client_ip/timestamp 置空，
        仅保留 content-type 头。
    """
    context = case.get("request")
    if not isinstance(context, dict):
        raise ValueError("request context is required")
    route = context.get("route")
    if not isinstance(route, str) or not route:
        raise ValueError("request.route is required")
    if capture is None:
        method = context.get("method")
        path = route
        query = context.get("query", {})
        content_type = context.get("content_type", "")
        body = context.get("body", "")
        if not isinstance(body, str):
            raise ValueError("request.body must be text")
        body = body.encode("utf-8")
    else:
        method = capture.get("method")
        path = capture.get("path")
        query = capture.get("query", {})
        headers = capture.get("headers", {})
        if not isinstance(headers, dict):
            raise ValueError("capture headers must be an object")
        content_type = headers.get("content-type", "")
        encoded_body = capture.get("body_b64", "")
        if not isinstance(encoded_body, str):
            raise ValueError("capture body_b64 must be text")
        # validate=True 拒绝非法 base64 字符，保证捕获数据完整可信。
        body = base64.b64decode(encoded_body, validate=True)

    if not all(isinstance(value, str) and value for value in (method, path)):
        raise ValueError("request method and path are required")
    if not isinstance(content_type, str):
        raise ValueError("request content_type must be text")
    # query 必须是 {参数名: [字符串, ...]} 结构，供 normalize_request 展开候选值。
    if not isinstance(query, dict) or any(
        not isinstance(values, list) or any(not isinstance(value, str) for value in values)
        for values in query.values()
    ):
        raise ValueError("request query must map parameter names to lists of strings")

    request = normalize_request(
        request_id=case["request_id"],
        campaign_id=campaign_id,
        lab_id="offline-request",
        method=method,
        host="",
        path=path,
        query=query,
        headers={"content-type": content_type},
        body=body,
        client_ip="",
        timestamp="",
    )
    return request, route


def _score(
    cases: list[dict], captures: dict[str, dict], detector: RulesDetector, campaign_id: str
) -> Iterator[dict]:
    """对全部用例逐条归一化并使用规则检测器打分，产出归档样本字典。

    参数：
      cases       : 用例列表。
      captures    : {request_id: capture} 映射。
      detector    : 规则检测器实例（rules v0）。
      campaign_id : 由用例摘要派生出的 campaign 标识。
    返回：
      生成器，逐条产出符合 archive 规范的样本：
        request_id, request{method, route, locations}, request_label,
        label_source, label_version, prediction{label, score}, server_outcome。
    异常：
      ValueError: 某个用例归一化失败，错误包装为 "case <request_id>: ..."。
    说明：
      locations 取归一化后所有候选输入位置的去重排序集合；
      有捕获时服务端结果记为 "unknown"，无捕获的内联用例没有真实服务端交互，记为
      "not_observed"；本函数不做真值判定，因此不设置 label_source 以外的真值来源。
    """
    for case in cases:
        capture = captures.get(case["request_id"])
        try:
            request, route = _normalize_input(case, capture, campaign_id)
        except ValueError as exc:
            raise ValueError(f"case {case['request_id']}: {exc}") from exc
        result = detector.detect(request)
        yield {
            "request_id": case["request_id"],
            "campaign_id": campaign_id,
            "lab_id": "offline-request",
            "request": {
                "method": request.method,
                "route": route,
                "locations": sorted({candidate.location for candidate in request.candidates}),
            },
            "request_label": case.get("request_label", "unknown"),
            "label_source": case.get("label_source"),
            "label_version": case.get("label_version"),
            "prediction": {"label": result.label, "score": result.score},
            # 使用真实捕获的用例在归档中标记为 unknown，内联用例未实际观测服务端。
            "server_outcome": "unknown" if capture is not None else "not_observed",
        }


def run_request_baseline(cases_path: Path, destination: Path, captures_path: Path | None = None) -> dict:
    """运行请求基线并生成离线评估档案。

    参数：
      cases_path   : HTTP 用例 JSONL 文件路径。
      destination  : 输出档案目录（必须不存在，否则 FileExistsError）。
      captures_path: 可选的本机网关捕获 JSONL 路径（用例引用 capture_sha256 时必填）。
    返回：
      archive_offline_evaluation 生成的评估报告字典（同时写入档案 report.json）。
    异常：
      FileExistsError: 目标目录已存在。
      OSError/ValueError: 文件读取、用例/捕获校验失败。
    副作用：
      创建档案目录（manifest.json、samples.jsonl、report.json）。
    说明：
      campaign_id 由检测器版本和用例文件 sha256 前 12 位构成，保证同一份冻结用例
      得到稳定可追溯的标识；metadata 中记录用例来源、内联/捕获数量与评估状态。
    """
    if destination.exists():
        raise FileExistsError(f"archive already exists: {destination}")
    content = cases_path.read_bytes()
    digest = sha256(content).hexdigest()
    cases = [case for case, _ in _json_records(content)]
    captures = _selected_captures(cases, captures_path)
    detector = RulesDetector(attack_types=("sqli",))
    campaign_id = f"request-rules-{detector.version}-{digest[:12]}"
    metadata = {
        "campaign_id": campaign_id,
        "source": "labeled-http-cases",
        "lab_id": "offline-request",
        "lab_profile": "query-and-body-v1",
        "attack_type": "sqli",
        "gateway_mode": "offline",
        "detector": {"name": detector.name, "version": detector.version, "threshold": detector.threshold},
        "baseline_version": None,
        "request_dataset": {
            "file": cases_path.name,
            "sha256": digest,
            "captures_file": captures_path.name if captures else None,
            "captures": len(captures),
            "inline_cases": len(cases) - len(captures),
            "evaluation_status": "regression_usage_history_unverified",
        },
    }
    return archive_offline_evaluation(metadata, _score(cases, captures, detector, campaign_id), destination)
