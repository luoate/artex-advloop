"""请求视图与评估视图的只读投影（read-only projections）。

本模块负责从样本归档 JSONL 与离线评估报告中读取数据，并将其规范化、
裁剪成前端/接口可安全展示的结构（不泄露原始敏感字段，同时限制超大字段
长度），主要提供：
- 样本摘要 ``sample_summary``、实时轨迹 ``trace_samples`` /
  ``campaign_trace``；
- 旧版请求列表的筛选统计 ``filter_sample_rows``；
- 离线评估报告的读取与指标校验 ``evaluation_reports``。

与项目其他模块的关系：
- gateway.detector.rules_v0.RULES 提供规则 ID 列表；
- dashboard/review.py 复用本模块的 EVIDENCE、METHODS、PAYLOAD_LOCATIONS
  以及若干字段规范化辅助函数；
- dashboard/server.py 的 ``/requests``、``/trace``、``/live-requests``、
  ``/evaluation-reports`` 等接口调用这些函数。
"""

from __future__ import annotations

import base64
import json
import math
import re
from collections import deque
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import urlsplit

from gateway.detector.rules_v0 import RULES

# 离线评估报告标识 → 展示标题（对应 dataset/samples/<key>/report.json）。
REPORTS = {
    "http-baseline-rules-v0": "HTTP 请求回归",
    "text-baseline-rules-v0": "文本基准",
}
# 允许出现在请求摘要中的 HTTP 方法白名单。
METHODS = {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}
# 真值证据类型枚举（与 ground_truth.evidence 对应），顺序即输出顺序。
EVIDENCE = ("query_struct_diff", "time_based", "error_based", "canary_exfil", "side_effect")
# 规则检测器所有规则 ID，按 RULES 定义顺序导出（用于按固定顺序展示命中规则）。
RULE_IDS = tuple(name for name, _, _ in RULES)
# 攻击 payload 可能出现的输入位置枚举。
PAYLOAD_LOCATIONS = ("query", "body-form", "body-json", "body", "header")


def _object(value) -> dict:
    """仅当值为 dict 时原样返回，否则返回空字典，保证后续字段访问安全。"""
    return value if isinstance(value, dict) else {}


def _number(value) -> int | float | None:
    """把值规范化为 JSON 安全的数字；非法值返回 None。

    - 严格 int（排除 bool）且绝对值不超过 2**53-1（JS 安全整数）才接受；
    - float 必须是有限值（排除 NaN/Infinity，它们不是合法 JSON 数字）；
    - 其余类型返回 None。
    """
    if type(value) is int and abs(value) <= 2**53 - 1:
        return value
    if type(value) is float and math.isfinite(value):
        return value
    return None


def _identifier(value) -> str:
    """校验并返回安全标识符字符串；不合法返回空字符串。

    只允许 ASCII 字符集中 ``[A-Za-z0-9_.-]``，长度 1~100。该约束防止把
    任意用户输入拼接进接口/前端时出现注入或超长内容。
    """
    return value if isinstance(value, str) and re.fullmatch(r"[\w.-]{1,100}", value, re.ASCII) else ""


def _payload_text(value) -> str | None:
    """返回攻击 payload 的实际文本，并截断到 2000 字符以内。

    超长请求体可能包含大块正常数据，必须限制长度防止单个请求撑爆视图或缓存；
    去除首尾空白后为空则返回 None（表示没有 payload）。
    （原英文 docstring：The actual attack string, capped so one enormous request cannot bloat the view.）
    """
    if not isinstance(value, str):
        return None
    text = value.strip()
    return text[:2000] if text else None


def _records(path: Path) -> Iterator[dict]:
    """逐行流式读取 JSONL 文件，容忍缺失文件、BOM、坏行与非对象行。

    与 export._iter_jsonl 类似：utf-8-sig 兼容 BOM、errors="replace" 防止
    非法字节中断读取、解析失败的行跳过、只产出 dict。``FileNotFoundError``
    时生成器静默结束（返回空迭代）。
    """
    try:
        handle = path.open(encoding="utf-8-sig", errors="replace")
    except FileNotFoundError:
        return
    with handle:
        for line in handle:
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if isinstance(row, dict):
                yield row


def recent_samples(path: Path, limit: int = 60) -> list[dict]:
    """返回最新（文件末尾）的至多 ``limit`` 条样本，顺序为最新在前。

    使用固定长度的 deque 作为滑动窗口，避免把大文件全部读入内存；
    最后反转使最新记录排在列表第一位。
    """
    return list(reversed(deque(_records(path), maxlen=limit)))


def sample_records(path: Path) -> list[dict]:
    """读取归档文件中的全部样本记录（按文件原始顺序）。"""
    return list(_records(path))


def filter_sample_rows(rows: list[dict], mode: str = "all", query: str = "") -> tuple[list[dict], dict]:
    """按模式与关键词筛选请求摘要，并返回供控制台展示的各分类计数。

    分类说明：
    - attack：非明确 benign 的请求（``labels.is_attack is not False``，缺失时
      按攻击处理，兼容旧归档）；
    - benign：明确非攻击的请求；
    - evaded / bypassed：``labels.evaded is True``；
    - blocked / forwarded：网关动作；
    - success：``ground_truth.success is True``。

    参数 ``mode`` 为分类名（未知分类回退为全部行），``query`` 为不区分大小写
    的关键词，匹配 payload 的 raw/decoded、路由、request_id、SQLi 技术族。
    返回 ``(selected, counts)``；counts 始终基于未经过 query 筛选前的 rows 统计。
    （原英文 docstring：Filter request summaries and return the counts shown by the console.）
    """

    def is_attack(row: dict) -> bool:
        """判断一行是否为攻击请求：只有 labels.is_attack 显式为 False 才算 benign。"""
        # is_attack 只有显式为 False 才算 benign；缺失或 True 都归为攻击。
        return (row.get("labels") or {}).get("is_attack") is not False

    counts = {
        "all": len(rows),
        "attack": sum(1 for row in rows if is_attack(row)),
        "evaded": sum(1 for row in rows if (row.get("labels") or {}).get("evaded") is True),
        "blocked": sum(1 for row in rows if (row.get("gateway") or {}).get("action") == "blocked"),
        "forwarded": sum(1 for row in rows if (row.get("gateway") or {}).get("action") == "forwarded"),
        "benign": sum(1 for row in rows if not is_attack(row)),
        "success": sum(1 for row in rows if (row.get("ground_truth") or {}).get("success") is True),
    }
    selected = {
        "all": rows,
        "attack": [row for row in rows if is_attack(row)],
        "evaded": [row for row in rows if (row.get("labels") or {}).get("evaded") is True],
        "bypassed": [row for row in rows if (row.get("labels") or {}).get("evaded") is True],
        "blocked": [row for row in rows if (row.get("gateway") or {}).get("action") == "blocked"],
        "forwarded": [row for row in rows if (row.get("gateway") or {}).get("action") == "forwarded"],
        "benign": [row for row in rows if not is_attack(row)],
        "success": [row for row in rows if (row.get("ground_truth") or {}).get("success") is True],
    }.get(mode, rows)

    text = (query or "").strip().lower()
    if text:
        def haystack(row: dict) -> str:
            """把可搜索字段拼成一个字符串便于做子串匹配。"""
            # 把可搜索字段拼成一个字符串便于做子串匹配。
            payload = row.get("payload") or {}
            request = row.get("request") or {}
            labels = row.get("labels") or {}
            return " ".join(str(value) for value in (
                payload.get("raw") or "", payload.get("decoded") or "",
                request.get("route") or "", row.get("request_id") or "",
                labels.get("sqli_family") or "",
            )).lower()
        selected = [row for row in selected if text in haystack(row)]
    return selected, counts


def _route(value, known_paths: set[str] | frozenset[str]) -> str | None:
    """从 URL 或路径中提取合法路由；无法识别时返回 None。

    只接受三类安全路由：根路径 ``/``、已知靶场路径集合中的路径，或
    SQLi-Labs 的 ``/Less-<数字>`` 形式。这样做既能展示靶场路由，又避免把
    任意 URL 路径（可能含敏感信息）暴露到视图中。
    """
    if not isinstance(value, str):
        return None
    try:
        path = urlsplit(value).path
    except ValueError:
        return None
    if path == "/" or path in known_paths or re.fullmatch(r"/Less-[0-9]{1,3}[a-z]?/?", path):
        return path
    return None


def trace_samples(path: Path, known_paths: set[str], selected_route: str) -> tuple[list[dict], list[str]]:
    """按路由筛选并返回最近的样本轨迹（最多 60 条，最新在前）及全部路由选项。

    仅保留当前选定路由（空字符串表示不过滤）的样本，同时收集所有出现过的
    路由（缺失归为 "unavailable"）用于前端下拉筛选。
    """
    rows = deque(maxlen=60)
    routes = set()
    for sample in _records(path):
        request = _object(sample.get("request"))
        route = _route(request.get("route") or request.get("url"), known_paths) or "unavailable"
        routes.add(route)
        if not selected_route or selected_route == route:
            rows.append(sample)
    return list(reversed(rows)), sorted(routes)


def sample_summary(sample: dict, known_paths: set[str]) -> dict:
    """把一条样本归档记录规范化为面向前端的请求摘要。

    主要字段：request_id/source/campaign_id、请求方法与路由、检测结果、
    真值、旧版 labels、payload 摘要、网关动作与状态码。所有字段均经过类型
    校验和白名单限制，非法值归一化为空/None，保证输出结构稳定且不泄露
    无关敏感字段。

    特殊逻辑：
    - 旧归档没有 ``labels.is_attack`` 时，按评估器相同的规则推导
      （ground_truth.success 为 True 或检测器判为 sqli）；
    - 网关 blocked 判定先看 gateway.blocked，若状态码 403 且响应体前 200
      字节同时含 JSON 键 ``"blocked"`` 与 ``"reason"`` 也视为被网关拦截
      （兼容早期未写 blocked 字段的网关录制）。
    """
    request = _object(sample.get("request"))
    detection = _object(sample.get("detection"))
    truth = _object(sample.get("ground_truth"))
    labels = _object(sample.get("labels"))
    payload = _object(sample.get("payload"))
    gateway = _object(sample.get("gateway"))
    response = _object(sample.get("response"))
    evidence = truth.get("evidence")
    label = detection.get("label")
    method = request.get("method")
    is_attack = labels.get("is_attack")
    if type(is_attack) is not bool:
        # 旧版归档早于 labels.is_attack 字段；按评估器的相同口径推导，
        # 避免正常页面加载被显示为未经验证的命中。
        is_attack = truth.get("success") is True or label == "sqli"

    server_status = gateway.get("server_status")
    if type(server_status) is not int:
        server_status = response.get("status")
    if type(server_status) is not int or not 100 <= server_status <= 599:
        server_status = None
    blocked = gateway.get("blocked") is True
    if not blocked and server_status == 403:
        # 兼容旧录制：网关拦截时返回 403 与 {"blocked": ..., "reason": ...} JSON。
        body = base64.b64decode(response.get("body_b64") or "")[:200]
        blocked = b'"blocked"' in body and b'"reason"' in body
    return {
        "request_id": _identifier(sample.get("request_id")),
        "source": _identifier(sample.get("source")),
        "campaign_id": _identifier(sample.get("campaign_id")),
        "request": {
            "method": method if isinstance(method, str) and method in METHODS else "",
            "route": _route(request.get("route") or request.get("url"), known_paths),
        },
        "detection": {
            "label": label if label in ("sqli", "benign") else None,
            "score": _number(detection.get("score")),
            "detector_name": _identifier(detection.get("detector_name")),
            "detector_version": _identifier(detection.get("detector_version")),
        },
        "ground_truth": {
            "success": truth.get("success") if type(truth.get("success")) is bool else None,
            "evidence": [item for item in EVIDENCE if item in evidence] if isinstance(evidence, list) else [],
        },
        "labels": {
            # sqli_family 优先取标签，缺失时回退到 payload.family。
            "sqli_family": _identifier(labels.get("sqli_family") or payload.get("family")),
            "evaded": labels.get("evaded") if type(labels.get("evaded")) is bool else None,
            "is_attack": is_attack,
        },
        "payload": {
            "raw": _payload_text(payload.get("raw")),
            "decoded": _payload_text(payload.get("decoded")),
            "family": _identifier(payload.get("family")),
            "location": payload.get("location") if payload.get("location") in PAYLOAD_LOCATIONS else None,
            "parameter": _identifier(payload.get("param")),
        },
        "gateway": {
            # 动作推断：拦截 > 有后端状态码即转发 > 未知(None)。
            "action": "blocked" if blocked else "forwarded" if server_status is not None else None,
            # 被拦截时请求未到后端，不展示状态码。
            "server_status": None if blocked else server_status,
        },
    }


def _payload_summary(sample: dict, capture: dict) -> dict:
    """汇总一条样本的 payload 位置、参数名、查询参数数量与命中的规则列表。

    - ``hits``：优先取样本检测结果的 hits，缺失时回退到原始网关录制 captures
      的 detection.hits，并只保留预定义 RULE_IDS 中的规则且按固定顺序输出；
    - 输入位置 ``locations``：结合 payload.location、原始捕获中的 query 字典
      以及请求体 Content-Type（form / JSON / 其他 body）推断所有可能位置；
    - 若 payload.location 不在允许枚举内，则同时清空 location 与 parameter。
    用于在时间线/轨迹视图中直观展示攻击面。
    """
    payload = _object(sample.get("payload"))
    detection = _object(sample.get("detection"))
    capture_detection = _object(capture.get("detection"))
    hits = detection.get("hits")
    if not isinstance(hits, list):
        hits = capture_detection.get("hits")
    location = payload.get("location")
    parameter = _identifier(payload.get("param"))
    if location not in PAYLOAD_LOCATIONS:
        location, parameter = None, ""

    query = capture.get("query")
    input_locations = {location} if location else set()
    if isinstance(query, dict) and query:
        input_locations.add("query")
    if capture.get("body_b64"):
        content_type = _object(capture.get("headers")).get("content-type")
        # 只取媒体类型（去掉 charset 等参数），并据此映射到 body-form/body-json/body。
        media_type = content_type.split(";", 1)[0].strip().lower() if isinstance(content_type, str) else ""
        input_locations.add({
            "application/x-www-form-urlencoded": "body-form",
            "application/json": "body-json",
        }.get(media_type, "body"))
    return {
        # 按 PAYLOAD_LOCATIONS 固定顺序输出命中的位置。
        "locations": [value for value in PAYLOAD_LOCATIONS if value in input_locations],
        "parameter": parameter or None,
        "query_count": len(query) if isinstance(query, dict) else None,
        "rule_hits": [rule for rule in RULE_IDS if rule in hits] if isinstance(hits, list) else [],
        "raw": _payload_text(payload.get("raw")),
        "decoded": _payload_text(payload.get("decoded")),
    }


def campaign_trace(campaign: dict, samples: list[dict], capture_path: Path, known_paths: set[str]) -> dict:
    """构造一轮实验的请求轨迹视图：把样本与原始网关录制记录关联起来。

    参数：
    - ``campaign``：campaign 记录（含 campaign_id/task_id/task_status）；
    - ``samples``：本轮样本列表（通常来自 ``trace_samples``）；
    - ``capture_path``：网关原始录制 JSONL 路径；
    - ``known_paths``：已知靶场路由集合。

    关联逻辑：只读取 request_id 属于本轮样本且 campaign_id 匹配（或缺失）的
    原始录制记录；同一 request_id 若在录制中重复出现，则标记为 duplicates，
    该请求不使用任何录制记录（避免取错响应），改由样本自身 gateway 字段回退。
    对每个样本合并 gateway_mode/gateway_action/server_status/payload_summary，
    跳过 request_id 无效或 campaign_id 属于其他轮次的样本。
    返回 ``{campaign_id, task_id, task_status, items}``。
    """
    campaign_id = campaign["campaign_id"]
    request_ids = {sample["request_id"] for sample in samples if _identifier(sample.get("request_id"))}
    captures: dict[str, dict] = {}
    duplicates: set[str] = set()
    if request_ids:
        for record in _records(capture_path):
            request_id = _identifier(record.get("request_id"))
            if request_id not in request_ids:
                continue
            if record.get("campaign_id") not in (None, "", campaign_id):
                continue
            if request_id in captures:
                duplicates.add(request_id)
            else:
                captures[request_id] = record

    items = []
    for sample in samples:
        row = sample_summary(sample, known_paths)
        request_id = row["request_id"]
        if not request_id or row["campaign_id"] not in ("", campaign_id):
            continue
        # 重复 request_id 的录制记录不可靠，置空让下方走样本自身 gateway 信息。
        capture = {} if request_id in duplicates else captures.get(request_id, {})
        sample_gateway = _object(sample.get("gateway"))
        if capture:
            response = _object(capture.get("response"))
            status = response.get("status")
            status = status if type(status) is int and 100 <= status <= 599 else None
            blocked = capture.get("blocked") is True
            mode = capture.get("mode")
            action = "blocked" if blocked else "forwarded" if status else "unknown"
        else:
            # 旧归档可能没有匹配的网关录制记录；此时样本自身记录了网关行为。
            status = sample_gateway.get("server_status")
            status = status if type(status) is int and 100 <= status <= 599 else None
            blocked = sample_gateway.get("blocked") is True
            mode = None
            action = "blocked" if blocked else "forwarded" if status is not None else "unknown"
        row.update(
            gateway_mode=mode if mode in ("observe", "block") else None,
            gateway_action=action,
            server_status=None if blocked else status,
            payload_summary=_payload_summary(sample, capture),
        )
        items.append(row)

    return {
        "campaign_id": campaign_id,
        "task_id": _identifier(campaign.get("task_id")),
        "task_status": _identifier(campaign.get("task_status")),
        "items": items,
    }


def _report_metrics(data: dict) -> dict:
    """规范化并校验离线评估报告中的混淆矩阵计数与派生指标。

    - tp/fp/tn/fn/total/known_labels 只接受非负 int，否则为 None；
    - 四个混淆矩阵计数齐全时重新计算 total（不信任文件里的旧 total）；
    - recall = tp/(tp+fn)、precision = tp/(tp+fp)、fpr = fp/(fp+tn)，
      分母为 0 或计数缺失时返回 None；数值四舍五入到 4 位小数；
    - valid_prediction_coverage = total/known_labels，要求 known_labels 非零、
      total 存在且 known_labels >= total（覆盖率不能超过 100%），否则 None。
    只有真实观测到的样本才计入分母。
    （原英文 docstring：Only actual observations contribute to denominators.）
    """
    metrics = {}
    for key in ("tp", "fp", "tn", "fn", "total", "known_labels"):
        value = _number(data.get(key))
        metrics[key] = value if type(value) is int and value >= 0 else None
    if all(metrics[key] is not None for key in ("tp", "fp", "tn", "fn")):
        metrics["total"] = sum(metrics[key] for key in ("tp", "fp", "tn", "fn"))
    for key, numerator, other in (("recall", "tp", "fn"), ("precision", "tp", "fp"), ("fpr", "fp", "tn")):
        a, b = metrics[numerator], metrics[other]
        # 仅当分子分母都有效且分母之和非零时计算比率，避免除零。
        metrics[key] = round(a / (a + b), 4) if a is not None and b is not None and a + b else None
    total, known = metrics["total"], metrics["known_labels"]
    metrics["valid_prediction_coverage"] = (
        round(total / known, 4) if known and total is not None and known >= total else None
    )
    return metrics


def evaluation_reports(samples_root: Path) -> list[dict]:
    """读取并校验各离线评估子目录下的 report.json，返回报告摘要列表。

    对每个 REPORTS 配置项：
    - report.json 不存在 → status="missing"；
    - 读取/JSON 解析失败 → status="invalid"；
    - 校验失败（samples 非非负 int、混淆矩阵缺失、total > samples、文件里的
      total 与四者之和不一致、known_labels 超出 [total, samples] 范围）→
      status="invalid"；
    - 通过校验 → status="available"，附带 samples、dataset_status、detector
      (name/version/threshold)、detection 指标以及按 payload 位置分组的
      by_location 指标（query/body-form/body-json/header/no_candidates）。
    这种严格校验防止损坏或手工修改的报告被当作可信评估结果展示。
    """
    reports = []
    for key, title in REPORTS.items():
        path = samples_root / key / "report.json"
        try:
            with path.open(encoding="utf-8-sig") as handle:
                data = _object(json.load(handle))
        except FileNotFoundError:
            reports.append({"id": key, "title": title, "status": "missing"})
            continue
        except (OSError, ValueError):
            reports.append({"id": key, "title": title, "status": "invalid"})
            continue
        archive = _object(data.get("archive"))
        detector = _object(archive.get("detector"))
        # 兼容旧报告：请求数据集字段可能叫 text_dataset。
        dataset = _object(archive.get("request_dataset") or archive.get("text_dataset"))
        detection = _object(data.get("detection"))
        samples = _number(data.get("samples"))
        metrics = _report_metrics(detection)
        # 一致性校验：样本数、混淆矩阵、total 与 known_labels 必须自洽。
        if (type(samples) is not int or samples < 0
                or any(metrics[k] is None for k in ("tp", "fp", "tn", "fn"))
                or metrics["total"] > samples
                or ("total" in detection and detection["total"] != metrics["total"])
                or ("known_labels" in detection and (metrics["known_labels"] is None
                                                      or not metrics["total"] <= metrics["known_labels"] <= samples))):
            reports.append({"id": key, "title": title, "status": "invalid"})
            continue
        groups = _object(data.get("detection_by_location"))
        reports.append({
            "id": key,
            "title": title,
            "status": "available",
            "samples": data["samples"],
            "dataset_status": _identifier(dataset.get("evaluation_status")),
            "detector": {
                "name": _identifier(detector.get("name")),
                "version": _identifier(detector.get("version")),
                "threshold": _number(detector.get("threshold")),
            },
            "detection": metrics,
            # 只包含非空且合法的分组（海象赋值过滤空字典/非 dict）。
            "by_location": {
                location: _report_metrics(group)
                for location in ("query", "body-form", "body-json", "header", "no_candidates")
                if (group := _object(groups.get(location)))
            },
        })
    return reports
