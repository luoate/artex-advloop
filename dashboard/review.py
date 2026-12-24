"""针对单轮实验归档的只读评审投影（review projection）。

评审投影会刻意暴露攻击 payload 供人工检查，但永不返回请求体、请求头、URL
（含凭据等敏感信息）以及标注日志内部字段（以下划线 ``_`` 开头的键）。
它将只读的样本归档（dataset/samples/<campaign_id>.jsonl）与追加式人工标注
日志（dashboard/annotations.py）合并，供控制台评审页做筛选、分页与统计。

与项目其他模块的关系：
- dashboard/annotations.py：提供 ``decisions``（人工历史决策）、``fingerprint``、
  ``revision``（版本校验）、``source_fingerprint``；
- dashboard/read_views.py：复用其证据枚举、HTTP 方法集合、payload 位置枚举
  以及 ``_object``/``_number``/``_identifier``/``_payload_text``/``_route``
  等字段规范化工具；
- loop.archive：提供合法标签来源 ``LABEL_SOURCES`` 与
  统计报告函数 ``detection_report``；
- dashboard/server.py：``review_page`` / ``reviewed_rows`` /
  ``reviewed_selection`` / ``review_summary`` 被评审、导出、标注与数据集
  冻结等接口调用。

性能与安全：使用 ``lru_cache`` 按 (归档路径, campaign_id, 路径集合, 版本戳)
缓存“安全投影”结果，最多保留 12 个快照；缓存中不含请求正文、凭据或 URL。
每次读写都通过版本戳检测归档是否在读取期间被修改。
"""

from __future__ import annotations

import json
import sqlite3
from collections import Counter
from functools import lru_cache
from pathlib import Path

from dashboard.annotations import decisions, fingerprint, revision, source_fingerprint
from dashboard.read_views import (
    EVIDENCE, METHODS, PAYLOAD_LOCATIONS, _identifier, _number, _object, _payload_text,
    _route, normalize_scores,
)
from groundtruth.attack_types import is_known_attack_type, is_positive_label, labels_for
from loop.archive import LABEL_SOURCES, detection_report


def _review_row(sample: dict, paths: frozenset[str]) -> dict:
    """把归档中的一条原始样本规范化为评审投影行。

    处理要点：
    - 标签合法性：``request_label`` 必须属于该攻击类型的合法标签、``label_source`` 必须在
      LABEL_SOURCES 中、``label_version`` 为非空字符串，否则统一视为 unknown；
    - 预测合法性：prediction 的 label 必须合法且没有 error，否则置 None；
    - 网关动作：读取样本记录的 gateway_action，非法值统一为 unknown；
    - 服务端结果（server_outcome）：被拦截时必为 not_observed；仅当已转发、
      有文档化的 evidence_ref 且样本给出 success/failure 时才采信；
    - 额外生成 ``_fingerprint`` / ``_source_digest``（内部字段，返回给前端前
      会被过滤掉）供人工标注绑定与一致性校验；
    - ``undetected`` 仅表示检测器判为 benign（见下方行内注释）。
    """
    request = _object(sample.get("request"))
    labels = _object(sample.get("labels"))
    prediction = _object(sample.get("prediction"))
    truth = _object(sample.get("ground_truth"))
    attack_type = _identifier(
        labels.get("attack_type") or sample.get("attack_type")
        or prediction.get("attack_type") or truth.get("attack_type")
    )
    if not is_known_attack_type(attack_type):
        raise ValueError("样本缺少有效的 attack_type")
    allowed_labels = labels_for(attack_type)
    label = sample.get("request_label")
    source, version = sample.get("label_source"), sample.get("label_version")
    # 三项元数据必须同时合法，否则整组标签视为未知，避免部分字段造成误导。
    if (label not in allowed_labels or source not in LABEL_SOURCES
            or not isinstance(version, str) or not version.strip()):
        label, source, version = "unknown", None, None

    answer = prediction.get("label")
    if answer not in allowed_labels or prediction.get("error") is not None:
        answer = None

    status = sample.get("server_status")
    # 状态码必须是 100~599 的严格 int（排除 bool 与非 HTTP 状态）。
    status = status if type(status) is int and 100 <= status <= 599 else None
    action = sample.get("gateway_action")
    if action not in ("blocked", "forwarded", "forward_error"):
        action = "unknown"

    keys = truth.get("evidence")
    # 只保留预定义枚举中的证据类型，并按 EVIDENCE 的固定顺序输出。
    evidence = [key for key in EVIDENCE if key in keys] if isinstance(keys, list) else []
    ref = sample.get("evidence_ref")
    documented = isinstance(ref, str) and bool(ref.strip())
    outcome = "not_observed" if action == "blocked" else "unknown"
    if action == "forwarded" and documented and sample.get("server_outcome") in ("success", "failure"):
        outcome = sample["server_outcome"]
    truth_status = (
        truth.get("status")
        if truth.get("status") in ("success", "fail", "uncertain")
        else None
    )

    method = request.get("method")
    payload = _object(sample.get("payload"))
    location = payload.get("location")
    raw_payload = _payload_text(payload.get("raw"))
    decoded_payload = _payload_text(payload.get("decoded"))
    payload_present = bool(raw_payload or decoded_payload)
    # 只报告“观察到的事实”，不下结论："undetected" 仅表示检测器给出了
    # benign 判定；该请求究竟算攻击、正常流量还是绕过，交给人工复核者判断。
    undetected = answer == "benign"
    return {
        # 以下划线开头的字段仅后端内部使用（绑定标注/校验源指纹），不会暴露给前端。
        "_fingerprint": fingerprint(sample),
        "_source_digest": source_fingerprint(sample),
        "request_id": _identifier(sample.get("request_id")),
        "attack_type": attack_type,
        "method": method if isinstance(method, str) and method in METHODS else "",
        "route": _route(request.get("route") or request.get("url"), paths),
        "payload": {
            "raw": raw_payload,
            "decoded": decoded_payload,
            "family": _identifier(payload.get("family") or labels.get("family")),
            "parameter": _identifier(payload.get("param")),
            "location": location if location in PAYLOAD_LOCATIONS else None,
        },
        "payload_present": payload_present,
        "undetected": undetected,
        "request_label": label,
        "label_source": source,
        "label_version": _identifier(version),
        "prediction": {
            "label": answer,
            "score": _number(prediction.get("score")),
            "scores": normalize_scores(prediction.get("scores")),
        },
        "gateway_action": action,
        # 仅转发成功时才展示后端状态码（被拦截时展示无意义）。
        "status": status if action == "forwarded" else None,
        "server_outcome": outcome,
        "truth_status": truth_status,
        # 被网关拦截时请求未到达后端，证据一律为空。
        "evidence": evidence if action != "blocked" else [],
        "has_evidence": action != "blocked" and (bool(evidence) or documented),
    }


@lru_cache(maxsize=12)
def _snapshot(path: Path, campaign_id: str, paths: frozenset[str], stamp: str) -> tuple[list[dict], dict]:
    """加载、合并并缓存某轮归档的评审投影与汇总统计。

    参数 ``path`` 归档路径、``campaign_id`` 轮次 ID、``paths`` 已知路由集合、
    ``stamp`` 调用方读取到的版本号（同时充当缓存键的一部分，归档/标注变化会
    自然失效）。返回 ``(rows, summary)``，其中 rows 已按归档逆序（最新在前）。

    异常处理：
    - 归档行不是 JSON 对象 → 抛 ValueError（"invalid archive row"）；
    - campaign_id 不属于本轮的样本计数为 conflicts 并跳过；
    - 标注日志数据库损坏 → 抛 OSError（"annotation journal unreadable"）；
    - 读取期间归档/标注发生变化 → 抛 OSError（"archive changed during read"），
      调用方据此提示用户重试；
    - 归档不存在（stamp == "missing"）时 rows 为空、present 为 False。
    """
    # 只缓存安全投影，绝不缓存请求体、凭据或 URL。
    rows = []
    conflicts = 0
    if stamp != "missing":
        with path.open(encoding="utf-8-sig") as stream:
            for line in stream:
                if not line.strip():
                    continue
                sample = json.loads(line)
                if not isinstance(sample, dict):
                    raise ValueError("invalid archive row")
                # 属于其他轮次的样本计为冲突并跳过。
                if sample.get("campaign_id") != campaign_id:
                    conflicts += 1
                    continue
                rows.append(_review_row(sample, paths))
    try:
        history = decisions(path) if stamp != "missing" else {}
    except sqlite3.Error as exc:
        raise OSError("annotation journal unreadable") from exc
    # 读取完成后再次校验版本，防止读写竞态返回不一致快照。
    if revision(path) != stamp:
        raise OSError("archive changed during read")
    # 归档最新样本在文件末尾，反转后让最新请求排在最前。
    rows.reverse()
    # 统计 request_id 出现次数：只有唯一出现的请求才允许被唯一识别与标注。
    ids = Counter(row["request_id"] for row in rows)
    for row in rows:
        rid = row["request_id"]
        row["campaign_id"] = campaign_id
        # identifiable 要求 request_id 非空且在本轮中唯一。
        row["identifiable"] = bool(rid) and ids[rid] == 1
        # 不可唯一定位的请求不合并人工决策，避免把标注错配到其他请求。
        events = history.get(row["_fingerprint"], []) if row["identifiable"] else []
        row["decision_seq"] = 0
        row["decisions"] = events
        if events:
            # decisions 已按 seq 降序返回，events[0] 是最新一条人工决策。
            last = events[0]
            row["decision_seq"] = last["seq"]
            row["request_label"] = last["label"]
            row["label_source"] = "human_review"
            row["label_version"] = f"review-{last['seq']}"
        # 可进入训练/导出的样本条件：可唯一识别、标签已知、检测器有有效预测。
        row["eligible"] = (row["identifiable"] and row["request_label"] != "unknown"
                           and row["prediction"]["label"] is not None)
    # detection_report 只统计可唯一识别的样本，避免重复 ID 重复计数。
    unique = [row for row in rows if row["identifiable"]]
    attack_type = next(
        (row.get("attack_type") for row in rows if is_known_attack_type(row.get("attack_type"))),
        "unknown",
    )
    if is_known_attack_type(attack_type):
        detection = detection_report(unique, attack_type)
    else:
        detection = {
            "attack_type": "unknown", "total": 0, "tp": 0, "fp": 0, "tn": 0, "fn": 0,
            "recall": None, "precision": None, "fpr": None, "accuracy": None,
            "end_to_end_detection_rate": None, "valid_prediction_coverage": None,
            "known_labels": 0,
            "excluded": {"pending_label": 0, "missing_or_failed_prediction": 0},
            "missing_or_failed_positive_predictions": 0,
            "missing_or_failed_negative_predictions": 0,
        }
    return rows, {
        "present": stamp != "missing",
        "total": len(rows),
        "conflicts": conflicts,
        "ambiguous": len(rows) - len(unique),
        "attack_type": attack_type,
        "evidence": sum(row["has_evidence"] for row in rows),
        "pending": sum(row["request_label"] == "unknown" for row in rows),
        "detection": detection,
    }


def review_summary(path: Path, campaign_id: str, known_paths: set[str]) -> dict:
    """返回某轮评审归档的汇总统计（不包含具体行数据）。

    内部读取当前版本号并调用 ``_snapshot`` 取第二个返回值；已知路由集合被
    转成 frozenset 以便作为可哈希缓存键。异常语义与 ``_snapshot`` 一致。
    """
    return _snapshot(path, campaign_id, frozenset(known_paths), revision(path))[1]


def reviewed_rows(path: Path, campaign_id: str, known_paths: set[str], stamp: str) -> list[dict]:
    """按调用方持有的版本号返回评审行列表；版本过期时抛 ValueError。

    用于人工标注提交前的读取：若归档或标注日志在页面加载后被修改，直接拒绝
    （HTTP 409），要求用户刷新后重新复核。版本戳为 "missing" 时同样拒绝。
    """
    if revision(path) != stamp or stamp == "missing":
        raise ValueError("归档或标注已更新，请刷新页面")
    return _snapshot(path, campaign_id, frozenset(known_paths), stamp)[0]


def _status_key(row: dict) -> str:
    """把行的 HTTP 状态码转换为筛选项键：无状态码用 ``"none"``。"""
    return str(row["status"]) if row["status"] is not None else "none"


def _matches_status(row: dict, status: str) -> bool:
    """判断行是否满足状态码筛选条件。

    - 空字符串或 ``"all"``：全部匹配；
    - ``"none"``：仅匹配没有状态码（None）的行；
    - 其余要求是整数字符串并精确匹配状态码；非数字输入返回 False。
    """
    if not status or status == "all":
        return True
    if status == "none":
        return row["status"] is None
    try:
        wanted = int(status)
    except ValueError:
        return False
    return row["status"] == wanted


def _select_rows(rows: list[dict], *, route: str = "", query: str = "", category: str = "all",
                 payload_only: bool = False, status: str = "") -> tuple[list[dict], list[str], list[str], dict, list[dict]]:
    """对评审行应用组合筛选条件，并计算路由/状态码候选与各分类计数。

    参数：
    - ``rows``：``_snapshot`` 返回的全量评审行；
    - ``route``：按路由过滤（空表示不限；缺失路由归类为 "unavailable"）；
    - ``query``：不区分大小写的全文搜索，匹配 request_id、路由以及 payload
      的 raw/decoded/family/parameter 拼接文本；
    - ``category``：分类筛选，取值为 all/undetected/success/detected；
    - ``payload_only``：只保留含 payload 的样本（请求归档范围）；
    - ``status``：状态码筛选，见 ``_matches_status``。

    返回值五元组：
    ``(visible, routes, statuses, counts, selected)``，其中 counts 是按
    “路由+状态+关键词”过滤后（scoped）但尚未应用 category 的各分类数量，
    因此前端在切换分类标签时各标签计数保持稳定。

    说明：payload_only 是请求归档（request-archive）范围；正常页面加载对
    检测器评估没有信息量，在这里只会给列表增加噪音。
    """
    visible = [row for row in rows if row["payload_present"]] if payload_only else rows
    # 路由下拉选项：去重后排序，"unavailable" 兜底缺失路由。
    routes = sorted({row["route"] or "unavailable" for row in visible})
    # 状态码选项排序规则：纯数字状键按整数升序，"none" 固定排最后。
    statuses = sorted({_status_key(row) for row in visible},
                      key=lambda value: (value == "none", int(value) if value.isdigit() else 0))
    needle = query.strip().casefold()
    filters = {
        "all": lambda row: True,
        "undetected": lambda row: row["undetected"],
        "success": lambda row: row["server_outcome"] == "success",
        "detected": lambda row: (
            is_positive_label(row["prediction"]["label"], row["attack_type"])
            if is_known_attack_type(row.get("attack_type")) else False
        ),
    }
    scoped = [row for row in visible
              if (not route or (row["route"] or "unavailable") == route)
              and _matches_status(row, status)
              and (not needle
                   or needle in row["request_id"].casefold()
                   or needle in (row["route"] or "").casefold()
                   # filter(None, ...) 去掉空字符串，避免多余空格影响匹配。
                   or needle in " ".join(filter(None, (
                       row["payload"]["raw"] or "",
                       row["payload"]["decoded"] or "",
                       row["payload"]["family"] or "",
                       row["payload"]["parameter"] or "",
                   ))).casefold())]
    counts = {key: sum(test(row) for row in scoped) for key, test in filters.items()}
    selected = [row for row in scoped if filters[category](row)]
    return visible, routes, statuses, counts, selected


def reviewed_selection(path: Path, campaign_id: str, known_paths: set[str], *, route: str = "",
                       query: str = "", category: str = "all", payload_only: bool = False,
                       status: str = "") -> list[dict]:
    """返回匹配当前筛选条件的全部评审行（跨所有分页）。

    导出接口使用该函数获取完整选中集合；内部取当前版本号并复用 ``_snapshot``
    缓存。筛选参数含义同 ``_select_rows``。
    （原英文 docstring：Every review row matching the current filters, across all pages.）
    """
    stamp = revision(path)
    rows, _ = _snapshot(path, campaign_id, frozenset(known_paths), stamp)
    return _select_rows(rows, route=route, query=query, category=category,
                        payload_only=payload_only, status=status)[4]


def review_page(path: Path, campaign_id: str, known_paths: set[str], *, offset: int = 0, limit: int = 10,
                route: str = "", query: str = "", category: str = "all", request_id: str = "",
                payload_only: bool = False, status: str = "") -> dict:
    """返回评审列表的单页数据及汇总信息（供评审页/实时面板归档模式使用）。

    分页规则：
    - ``limit`` 被限制在 1~100；
    - ``offset`` 不是行偏移，而是“请求的分页偏移”，会被对齐到 limit 的整数倍，
      并夹在有效页范围 [0, last] 内（页码 = offset // limit），防止越界；
    - 当指定 ``request_id`` 时，自动定位该请求所在页返回；若该请求不存在或
      ``identifiable`` 为假（ID 重复），抛出 LookupError（HTTP 层转 404）。

    返回值包含 revision（前端提交标注需回传）、summary、routes、statuses、
    scope_total、counts、matched、offset、limit 以及 items（过滤掉所有以
    ``_`` 开头的内部字段）。
    """
    stamp = revision(path)
    rows, summary = _snapshot(path, campaign_id, frozenset(known_paths), stamp)
    visible, routes, statuses, counts, selected = _select_rows(
        rows, route=route, query=query, category=category, payload_only=payload_only, status=status)
    limit = max(1, min(100, limit))
    # 最后一页的页码：无匹配项时为 0。
    last = max(0, len(selected) - 1) // limit
    page = min(last, max(0, offset) // limit)
    if request_id:
        index = next((n for n, row in enumerate(selected) if row["request_id"] == request_id), None)
        if index is None:
            raise LookupError("该轮归档中找不到指定请求")
        if not selected[index]["identifiable"]:
            raise LookupError("该轮归档中请求 ID 重复，无法唯一定位")
        page = index // limit
    offset = page * limit
    return {
        "campaign_id": campaign_id, "revision": stamp, "summary": summary,
        "routes": routes, "statuses": statuses,
        "scope_total": len(visible), "counts": counts, "matched": len(selected),
        "offset": offset, "limit": limit,
        # 输出前剥离内部字段（_fingerprint/_source_digest），避免泄露内部摘要。
        "items": [{key: value for key, value in item.items() if not key.startswith("_")}
                  for item in selected[offset:offset + limit]],
    }
