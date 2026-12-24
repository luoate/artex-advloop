"""请求视图与评估视图的只读投影（read-only projections）。

本模块负责从样本归档 JSONL 与离线评估报告中读取数据，并将其规范化、
裁剪成前端/接口可安全展示的结构（不泄露原始敏感字段，同时限制超大字段
长度），主要提供：
- 样本摘要 ``sample_summary``；
- 离线评估报告的读取与指标校验 ``evaluation_reports``。

与项目其他模块的关系：
- dashboard/review.py 复用本模块的 EVIDENCE、METHODS、PAYLOAD_LOCATIONS
  以及若干字段规范化辅助函数；
- dashboard/server.py 的 ``/api/state``、``/api/evaluation-reports`` 等接口
  调用这些函数。
"""

from __future__ import annotations

import json
import math
import re
from collections import deque
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import urlsplit

from groundtruth.attack_types import (
    all_evidence_types,
    all_payload_locations,
    is_known_attack_type,
    is_positive_label,
)


# 离线评估报告标识 → 展示标题（对应 dataset/samples/<key>/report.json）。
REPORTS = {
    "http-baseline-rules-v0": "HTTP 请求回归",
    "text-baseline-rules-v0": "文本基准",
}
# 允许出现在请求摘要中的 HTTP 方法白名单。
METHODS = {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}
# 真值证据类型枚举由攻击类型注册表聚合生成，顺序即输出顺序。
EVIDENCE = all_evidence_types()
# 攻击 payload 可能出现的输入位置枚举由攻击类型注册表聚合生成。
PAYLOAD_LOCATIONS = all_payload_locations()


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


def normalize_scores(value) -> dict[str, float]:
    """规范化多攻击类型分数映射：仅保留已知类型且处于 0~1 的有限数字。"""
    if not isinstance(value, dict):
        return {}
    scores = {}
    for kind, raw in value.items():
        if not is_known_attack_type(kind):
            continue
        score = _number(raw)
        if score is not None and 0 <= score <= 1:
            scores[kind] = float(score)
    return scores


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


def payload_candidate_rows(value) -> list[dict]:
    """规范化样本中的全部输入候选（``payload_candidates``），供复核接口返回。

    每项保留 location/name/raw/wire/decoded/skeleton；文本按展示口径截断到
    2000 字符，非法字段统一归一化为 None 或空串，防止异常样本撑爆响应。
    """
    if not isinstance(value, list):
        return []
    rows: list[dict] = []
    for item in value:
        if not isinstance(item, dict):
            continue
        location = item.get("location")
        rows.append({
            "location": location if location in PAYLOAD_LOCATIONS else None,
            "name": _identifier(item.get("name")),
            "raw": _payload_text(item.get("raw")),
            "wire": _payload_text(item.get("wire")),
            "decoded": _payload_text(item.get("decoded")),
            "skeleton": _payload_text(item.get("skeleton")),
        })
    return rows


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


def sample_summary(sample: dict, known_paths: set[str]) -> dict:
    """把一条样本归档记录规范化为面向前端的请求摘要。

    主要字段：request_id/source/campaign_id、请求方法与路由、检测结果、
    真值、labels、payload 摘要、网关动作与状态码。所有字段均经过类型
    校验和白名单限制，非法值归一化为空/None，保证输出结构稳定且不泄露
    无关敏感字段。
    """
    request = _object(sample.get("request"))
    prediction = _object(sample.get("prediction"))
    truth = _object(sample.get("ground_truth"))
    labels = _object(sample.get("labels"))
    payload = _object(sample.get("payload"))
    response = _object(sample.get("response"))
    evidence = truth.get("evidence")
    label = prediction.get("label")
    attack_type = _identifier(
        labels.get("attack_type") or sample.get("attack_type")
        or prediction.get("attack_type") or truth.get("attack_type")
    ) or "unknown"
    if label != "benign" and (
        not is_known_attack_type(attack_type) or not is_positive_label(label, attack_type)
    ):
        label = None
    method = request.get("method")
    is_attack = labels.get("is_attack") is True
    family = _identifier(labels.get("family") or payload.get("family"))

    server_status = sample.get("server_status")
    if type(server_status) is not int:
        server_status = response.get("status")
    if type(server_status) is not int or not 100 <= server_status <= 599:
        server_status = None
    action = sample.get("gateway_action")
    if action not in ("blocked", "forwarded", "forward_error"):
        action = "unknown"
    return {
        "request_id": _identifier(sample.get("request_id")),
        "source": _identifier(sample.get("source")),
        "campaign_id": _identifier(sample.get("campaign_id")),
        "request": {
            "method": method if isinstance(method, str) and method in METHODS else "",
            "route": _route(request.get("route") or request.get("url"), known_paths),
        },
        "attack_type": attack_type,
        "prediction": {
            "label": label,
            "attack_type": attack_type,
            "score": _number(prediction.get("score")),
            "scores": normalize_scores(prediction.get("scores")),
            "detector_name": _identifier(prediction.get("detector_name")),
            "detector_version": _identifier(prediction.get("detector_version")),
        },
        "ground_truth": {
            "success": truth.get("success") if type(truth.get("success")) is bool else None,
            "evidence": [item for item in EVIDENCE if item in evidence] if isinstance(evidence, list) else [],
            "attack_type": _identifier(truth.get("attack_type")) or attack_type,
        },
        "labels": {
            "attack_type": attack_type,
            "family": family,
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
        "payload_candidates": payload_candidate_rows(sample.get("payload_candidates")),
        "gateway_action": action,
        # 被拦截时请求未到后端，不展示状态码。
        "server_status": None if action == "blocked" else server_status,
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
