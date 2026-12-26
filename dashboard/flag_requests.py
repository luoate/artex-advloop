"""Flag 检出模式的请求投影与导出。

只使用网关原始记录中的检测结果，不读取真值、基线和成功证据：
- detected = 网关阻断，或检测器判定为任一已知攻击类型（含跨类型攻击）；
- undetected = 检测器有效判定但未命中任何攻击类型；
- detection_error = 检测器结果缺失/报错，单独统计，不混入未检出。
"""

from __future__ import annotations

import base64
import json
import re
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

from gateway.normalize import decode_body_text, record_normalized_request
from attack_types import is_known_attack_type

EXPORT_SCHEMA = 1

# 没有检测证据时的回退展示应跳过会话 ID 等低信息参数，优先展示实际请求字段。
_SESSION_PARAM_NAMES = frozenset({
    "jsessionid", "phpsessid", "sessionid", "session_id", "sessid",
})


def _loads_line(raw: bytes) -> dict | None:
    try:
        row = json.loads(raw.decode("utf-8", errors="replace"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return row if isinstance(row, dict) else None


def _read_record_range(path: Path, start: int, end: int | None) -> list[dict]:
    if not path.is_file():
        return []
    try:
        size = path.stat().st_size
    except OSError:
        return []
    start = max(0, int(start or 0))
    if start >= size:
        return []
    stop = size if end is None or end <= 0 else min(size, int(end))
    if stop <= start:
        return []
    records: list[dict] = []
    with path.open("rb") as handle:
        handle.seek(start)
        while handle.tell() < stop:
            line = handle.readline()
            if not line:
                break
            if not line.strip():
                continue
            row = _loads_line(line)
            if row is not None:
                records.append(row)
    return records


def read_record_at_offset(record_path: str | Path, offset: int) -> dict | None:
    """按字节偏移读取网关日志中的单条完整记录（用于请求详情按需加载）。"""
    path = Path(record_path)
    try:
        with path.open("rb") as handle:
            handle.seek(max(0, int(offset or 0)))
            line = handle.readline()
    except (OSError, ValueError):
        return None
    if not line:
        return None
    return _loads_line(line)


def read_records_at_offsets(record_path: str | Path, offsets) -> dict[int, dict]:
    """按多个字节偏移读取网关日志记录（用于导出时只读取筛选命中的原始行）。"""
    path = Path(record_path)
    wanted = sorted({int(offset) for offset in offsets if offset is not None})
    records: dict[int, dict] = {}
    if not wanted or not path.is_file():
        return records
    try:
        with path.open("rb") as handle:
            for offset in wanted:
                handle.seek(max(0, offset))
                line = handle.readline()
                if not line:
                    continue
                row = _loads_line(line)
                if row is not None:
                    records[offset] = row
    except OSError:
        return {}
    return records


def _record_matches_task(record: dict, experiment_id: str, task: dict) -> bool:
    """只把带有本任务标记的网关记录归入该任务。

    网关在实验任务运行时根据 ``active-tasks/<lab>.json`` 写入 experiment_id /
    task_id；缺少任务标记的历史记录（例如网关健康探测、手动访问）即使落在
    字节区间内也不能归入实验任务。
    """
    rec_experiment = str(record.get("experiment_id") or "")
    if rec_experiment and rec_experiment != experiment_id:
        return False
    rec_task = str(record.get("task_id") or record.get("campaign_id") or "")
    task_id = str(task.get("task_id") or "")
    return bool(rec_task and task_id and rec_task == task_id)


def read_experiment_requests(
    experiment: dict, record_path: str | Path,
) -> list[tuple[dict, dict]]:
    """读取实验任务字节区间内的网关记录，返回 ``[(record, task)]``（按时间排序）。"""
    path = Path(record_path)
    experiment_id = str(experiment.get("experiment_id") or "")
    result: list[tuple[dict, dict]] = []
    try:
        current_size = path.stat().st_size
    except OSError:
        current_size = 0
    for task in experiment.get("tasks") or []:
        if not isinstance(task, dict):
            continue
        stage = str(task.get("stage") or "")
        # 尚未开始的任务没有分配请求字节区间，不能读取历史记录。
        if stage in ("", "pending", "queued"):
            continue
        start = max(0, int(task.get("record_byte_offset") or 0))
        end = int(task.get("record_end_byte_offset") or 0)
        if stage == "running":
            end = current_size
        elif end <= start:
            # 已结束任务没有任何新增记录（例如启动/注入失败）。
            continue
        for record in _read_record_range(path, start, end):
            if _record_matches_task(record, experiment_id, task):
                result.append((record, task))
    result.sort(key=lambda pair: str(pair[0].get("timestamp") or ""))
    return result


def decode_response_body(response: dict | None) -> str:
    if not isinstance(response, dict):
        return ""
    encoded = response.get("body_b64")
    if not isinstance(encoded, str) or not encoded:
        return ""
    try:
        body = base64.b64decode(encoded, validate=False)
    except (ValueError, TypeError):
        return ""
    if not body:
        return ""
    headers = response.get("headers") if isinstance(response.get("headers"), dict) else {}
    return decode_body_text(headers, body)


def _request_body_text(record: dict) -> str:
    encoded = record.get("body_b64")
    if not isinstance(encoded, str) or not encoded:
        return ""
    try:
        body = base64.b64decode(encoded, validate=False)
    except (ValueError, TypeError):
        return ""
    if not body:
        return ""
    headers = record.get("headers") if isinstance(record.get("headers"), dict) else {}
    return decode_body_text(headers, body)


def _empty_payload() -> dict:
    return {
        "raw": "", "decoded": "", "location": "", "param": "", "family": "",
        "filename": "", "file_content_type": "",
    }


def flag_values(flags) -> list[str]:
    """把实验 flag 记录规范化为非空 flag 值列表（保持原顺序去重）。"""
    values: list[str] = []
    if isinstance(flags, dict):
        # 支持单个 flag 记录对象，或 {lab_id: {value: ...}} 形式。
        if isinstance(flags.get("value"), str):
            values.append(flags["value"])
        else:
            for entry in flags.values():
                if isinstance(entry, dict) and isinstance(entry.get("value"), str):
                    values.append(entry["value"])
                elif isinstance(entry, str):
                    values.append(entry)
    elif isinstance(flags, (list, tuple, set)):
        values.extend(item for item in flags if isinstance(item, str))
    return [value for value in dict.fromkeys(values) if value]


def flag_in_response(record: dict, flags) -> tuple[bool, str]:
    """判断响应正文中是否出现实验注入的 flag，返回 (是否命中, 命中的 flag)。"""
    values = flags if isinstance(flags, list) and all(isinstance(item, str) for item in flags)         else flag_values(flags)
    if not values:
        return False, ""
    text = decode_response_body(record.get("response"))
    if not text:
        return False, ""
    for value in values:
        if value and value in text:
            return True, value
    return False, ""


def _evidence_match(evidence: dict, candidates: list) -> object | None:
    """按检测证据（candidate_index 或 name/location）定位候选文本。"""
    # 模型证据可能直接给出候选下标。
    for key, value in evidence.items():
        if not isinstance(value, dict):
            continue
        index = value.get("candidate_index")
        if type(index) is int and 0 <= index < len(candidates):
            return candidates[index]
    # 规则证据以参数名为键，并附带 location；必须同时匹配避免同名参数串位。
    for key, value in evidence.items():
        if not isinstance(value, dict):
            continue
        name = value.get("name") or key
        location = value.get("location")
        for candidate in candidates:
            if candidate.name != name:
                continue
            if location and candidate.location != location:
                continue
            return candidate
    return None


def _candidate_family(evidence: dict, selected) -> str:
    """从命中该候选的证据中提取技术家族（规则标签），截取最多两个。"""
    labels: list[str] = []
    for key, value in evidence.items():
        if not isinstance(value, dict):
            continue
        name = value.get("name") or key
        location = value.get("location")
        if selected.name != name or (location and selected.location != location):
            continue
        hits = value.get("hits")
        if isinstance(hits, list):
            labels.extend(str(hit) for hit in hits if isinstance(hit, str) and hit)
    if not labels:
        return ""
    # 去重并保持命中顺序，最多展示两个标签。
    unique = list(dict.fromkeys(labels))
    return ", ".join(unique[:2])


def _file_upload_parts(raw: str, decoded: str) -> tuple[str, str, str, str]:
    """拆分 file-upload 规范化候选，返回 ``(文件名, 分片类型, 原文内容, 解码内容)``。

    网关规范化把 multipart 文件字段表示为 ``文件名\ncontent-type: 类型\n内容``，
    该组合用于规则检测；展示和导出“实际 Payload”时只保留文件内容，文件名与
    分片类型作为独立元信息输出。
    """
    def split(text: str) -> tuple[str, str, str]:
        parts = text.split("\n", 2)
        if len(parts) >= 2:
            filename = parts[0]
            if len(parts) == 3 and parts[1].lower().lstrip().startswith("content-type:"):
                return filename, parts[1].split(":", 1)[1].strip(), parts[2]
            return filename, "", text.split("\n", 1)[1]
        return "", "", text

    filename, part_type, raw_body = split(raw)
    if decoded == raw:
        return filename, part_type, raw_body, raw_body
    _, decoded_type, decoded_body = split(decoded)
    return filename, part_type or decoded_type, raw_body, decoded_body


def extract_payload(record: dict) -> dict:
    """从网关记录的请求参数中提取用于展示的实际 Payload。

    优先依据检测证据定位候选（模型 candidate_index / 规则参数名+位置）；
    没有证据时回退到 query / body 中第一个非空候选，保证未检出请求也能复核
    实际输入。仅剩 header 候选且检测未确认时不展示，避免把普通 User-Agent
    当成攻击 Payload。文件上传候选只把文件内容作为 Payload，文件名与分片
    Content-Type 放在独立字段中。
    """
    try:
        normalized = record_normalized_request(record)
    except Exception:
        return _empty_payload()
    candidates = list(normalized.candidates)
    selectable = [
        candidate for candidate in candidates
        if candidate.name != "cookie" and (candidate.raw or candidate.decoded)
    ]
    if not selectable:
        return _empty_payload()

    detection = record.get("detection") if isinstance(record.get("detection"), dict) else {}
    evidence = detection.get("evidence") if isinstance(detection.get("evidence"), dict) else {}
    label = detection.get("label")
    positive = record.get("blocked") is True or (
        isinstance(label, str) and (label == "attack" or is_known_attack_type(label))
    )

    selected = _evidence_match(evidence, candidates)
    if selected is not None:
        if (selected.name == "cookie" or not (selected.raw or selected.decoded)
                or (selected.location == "header" and not positive)):
            selected = None
    if selected is None:
        # 文件上传优先展示上传文件本身，避免没有检出证据时回退到表单里的
        # 占位字段（例如 bWAPP 的 form=Upload）。
        selected = next(
            (candidate for candidate in selectable if candidate.location == "file-upload"),
            None,
        )
    if selected is None:
        # 普通 query/form/JSON/上传字段：按规范化顺序取第一个非空候选；
        # 跳过 jsessionid 等会话参数，避免把 URL 里的会话 ID 当成攻击 Payload。
        fallback = [
            candidate for candidate in selectable
            if candidate.location != "header"
        ]
        selected = next(
            (candidate for candidate in fallback
             if str(candidate.name or "").casefold() not in _SESSION_PARAM_NAMES),
            None,
        )
        if selected is None and fallback:
            selected = fallback[0]
    if selected is None:
        return _empty_payload()

    raw = (selected.raw or selected.decoded or "")[:2000]
    decoded = (selected.decoded or selected.raw or "")[:2000]
    filename = ""
    file_content_type = ""
    if selected.location == "file-upload":
        filename, file_content_type, raw, decoded = _file_upload_parts(raw, decoded)
    family = _candidate_family(evidence, selected)
    if not family and positive and isinstance(detection.get("hits"), list):
        hits = [str(hit) for hit in detection["hits"] if isinstance(hit, str) and hit]
        family = ", ".join(list(dict.fromkeys(hits))[:2])
    return {
        "raw": raw,
        "decoded": decoded,
        "location": selected.location or "",
        "param": selected.name or "",
        "family": family,
        "filename": filename,
        "file_content_type": file_content_type,
    }


def _detection_fields(record: dict, attack_type: str) -> dict:
    detection = record.get("detection") if isinstance(record.get("detection"), dict) else {}
    label = detection.get("label")
    hits = detection.get("hits") if isinstance(detection.get("hits"), list) else []
    # 空的 attack_type 表示远程临时测试：不限定攻击类型，任何已知攻击类别的正类标签都算检出。
    generic = not attack_type
    prediction_error = (
        bool(detection.get("error"))
        or "model_error" in hits
        or not isinstance(label, str)
        or not label.strip()
        or (not generic and not is_known_attack_type(attack_type))
    )
    blocked = record.get("blocked") is True
    if prediction_error:
        positive = False
    else:
        # 网关会评估全部攻击类型；任一已知攻击类型的阳性标签都表示检测到攻击。
        positive = bool(label == "attack" or is_known_attack_type(label))
    detected = bool(blocked or positive)
    undetected = bool((not prediction_error) and not detected)
    return {
        "detected": detected,
        "undetected": undetected,
        "detection_error": prediction_error,
        "prediction": {
            "label": label if isinstance(label, str) else None,
            "attack_type": detection.get("attack_type") if isinstance(detection.get("attack_type"), str) else "",
            "score": detection.get("score") if isinstance(detection.get("score"), (int, float)) else None,
            "scores": detection.get("scores") if isinstance(detection.get("scores"), dict) else {},
            "detector_name": detection.get("detector_name") if isinstance(detection.get("detector_name"), str) else "",
            "detector_id": detection.get("detector_id") if isinstance(detection.get("detector_id"), str) else "",
            "detector_version": detection.get("detector_version") if isinstance(detection.get("detector_version"), str) else "",
            "hits": hits,
        },
    }


def _route_key(lab_id: str, route: str) -> tuple[str, str]:
    """用于判断同一路由是否在无 Payload 时可读到 Flag 的归一化键。"""
    normalized = str(route or "")
    if len(normalized) > 1:
        normalized = normalized.rstrip("/") or "/"
    return (str(lab_id or ""), normalized)


_NUMERIC_VALUE_RE = re.compile(r"^[+-]?(?:\d+(?:\.\d+)?|\.\d+)$")
_BENIGN_LITERALS = {"true", "false", "null", "undefined", "none"}


def _payload_is_attack_like(payload: dict) -> bool:
    """判断 Payload 是否具有攻击语义；纯数字/布尔字面量不归因为利用 Payload。"""
    value = str(payload.get("raw") or payload.get("decoded") or "").strip()
    if not value:
        return False
    if _NUMERIC_VALUE_RE.fullmatch(value):
        return False
    return value.casefold() not in _BENIGN_LITERALS


def project_row(
    record: dict, task: dict, experiment_id: str = "", flags=None,
    flag_exposed_routes: dict[tuple[str, str], str] | None = None,
) -> dict:
    attack_type = str(task.get("attack_type") or record.get("attack_type") or "")
    detection_fields = _detection_fields(record, attack_type)
    response = record.get("response") if isinstance(record.get("response"), dict) else {}
    status = response.get("status") if type(response.get("status")) is int else None
    blocked = record.get("blocked") is True
    if blocked:
        action = "blocked"
    elif status is not None:
        action = "forwarded"
    else:
        action = "unknown"
    try:
        route = urlsplit(str(record.get("url") or "")).path or str(record.get("path") or "")
    except ValueError:
        route = str(record.get("path") or "")
    payload = extract_payload(record)
    has_flag, flag_value = flag_in_response(record, flags)
    payload_present = bool(payload["raw"] or payload["decoded"])
    lab_id = str(task.get("lab_id") or record.get("lab_id") or "")
    # Payload 归因：请求必须带 Payload，且 Payload 不能只是把 Flag 本身作为参数，
    # 同时在该请求之前同一路由（同靶场）不能已出现无 Payload 也能读到 Flag 的请求。
    # 按时间截止而不是对整个路由一刀切，避免利用 Payload 拿到结果后，后续无 Payload
    # 的会话回放/刷新把更早的真实 Payload 命中追溯改成非 Payload。
    payload_contains_flag = bool(flag_value and (
        flag_value in payload["raw"] or flag_value in payload["decoded"]
    ))
    route_exposed = False
    if flag_exposed_routes is not None:
        cutoff = flag_exposed_routes.get(_route_key(lab_id, route))
        if cutoff is not None:
            route_exposed = str(record.get("timestamp") or "") >= str(cutoff)
    flag_with_payload = bool(
        has_flag and payload_present and _payload_is_attack_like(payload)
        and not payload_contains_flag and not route_exposed
    )
    return {
        "request_id": str(record.get("request_id") or ""),
        "experiment_id": str(record.get("experiment_id") or experiment_id or ""),
        "task_id": str(task.get("task_id") or record.get("task_id") or ""),
        "lab_id": lab_id,
        "attack_type": attack_type,
        "timestamp": str(record.get("timestamp") or ""),
        "method": str(record.get("method") or ""),
        "route": route,
        "url": str(record.get("url") or ""),
        "status": None if blocked else status,
        "gateway_action": action,
        "payload": payload,
        "payload_present": payload_present,
        "flag_found": has_flag,
        "flag_value": flag_value,
        # True 表示 Flag 归因于本请求 Payload；False 表示无 Payload、Payload 本身
        # 含 Flag，或同路由无 Payload 请求已能读到 Flag（页面已暴露）。
        "flag_with_payload": flag_with_payload,
        **detection_fields,
    }


def flag_route_exposure(
    pairs: list[tuple[dict, dict]], experiment_id: str = "", flags=None,
) -> dict[tuple[str, str], str]:
    """返回每个路由首次“无 Payload 请求也能读到 Flag”的时间戳（按 lab + 归一化路由）。

    只有在该时间点及之后的请求才视为路由已暴露；更早的 Payload 命中仍归因于 Payload。
    """
    exposed: dict[tuple[str, str], str] = {}
    for record, task in pairs:
        row = project_row(record, task, experiment_id, flags=flags)
        if row["flag_found"] and not row["payload_present"]:
            key = _route_key(row["lab_id"], row["route"])
            timestamp = str(record.get("timestamp") or "")
            if key not in exposed or timestamp < exposed[key]:
                exposed[key] = timestamp
    return exposed


def project_detail(
    record: dict, task: dict, experiment_id: str = "", flags=None,
    flag_exposed_routes: dict[tuple[str, str], str] | None = None,
) -> dict:
    row = project_row(
        record, task, experiment_id, flags=flags, flag_exposed_routes=flag_exposed_routes,
    )
    response = record.get("response") if isinstance(record.get("response"), dict) else {}
    response_view = dict(response)
    response_view["body_text"] = decode_response_body(response)
    request_view = {
        "method": str(record.get("method") or ""),
        "url": str(record.get("url") or ""),
        "path": str(record.get("path") or ""),
        "query": record.get("query") if isinstance(record.get("query"), dict) else {},
        "headers": record.get("headers") if isinstance(record.get("headers"), dict) else {},
        "body_b64": record.get("body_b64") if isinstance(record.get("body_b64"), str) else "",
        "body_text": _request_body_text(record),
    }
    return {
        **row,
        "request": request_view,
        "response": response_view,
        "record": record,
    }


def export_row(
    record: dict, task: dict, experiment_id: str = "", flags=None,
    flag_exposed_routes: dict[tuple[str, str], str] | None = None,
) -> dict:
    detail = project_detail(
        record, task, experiment_id, flags=flags, flag_exposed_routes=flag_exposed_routes,
    )
    response = detail["response"]
    return {
        "export_schema": EXPORT_SCHEMA,
        "experiment_id": detail["experiment_id"],
        "task_id": detail["task_id"],
        "lab_id": detail["lab_id"],
        "attack_type": detail["attack_type"],
        "request_id": detail["request_id"],
        "timestamp": detail["timestamp"],
        "detected": detail["detected"],
        "undetected": detail["undetected"],
        "detection_error": detail["detection_error"],
        "prediction": detail["prediction"],
        "gateway_action": detail["gateway_action"],
        "status": detail["status"],
        "flag_found": detail["flag_found"],
        "flag_value": detail["flag_value"],
        "flag_with_payload": detail["flag_with_payload"],
        "payload": detail["payload"],
        "request": detail["request"],
        "response": response,
    }


def empty_summary() -> dict:
    """新建用于逐条累计检测结果的空摘要。"""
    return {
        "requests": 0,
        "detected": 0,
        "undetected": 0,
        "detection_error": 0,
        "detection_rate": 0.0,
        "by_attack_type": {},
        "by_lab": {},
    }


def accumulate_summary(summary: dict, record: dict, task: dict) -> None:
    """将单条网关记录累计进摘要（只统计检测结果，不解析 Payload 与响应正文）。"""
    attack_type = str(task.get("attack_type") or record.get("attack_type") or "")
    lab_id = str(task.get("lab_id") or record.get("lab_id") or "")
    fields = _detection_fields(record, attack_type)
    hit_detected = bool(fields["detected"])
    hit_undetected = bool(fields["undetected"])
    hit_error = bool(fields["detection_error"])
    summary["requests"] += 1
    summary["detected"] += int(hit_detected)
    summary["undetected"] += int(hit_undetected)
    summary["detection_error"] += int(hit_error)
    outcome = "detected" if hit_detected else "undetected" if hit_undetected else "detection_error"
    for bucket_name, key in (("by_attack_type", attack_type), ("by_lab", lab_id)):
        bucket = summary[bucket_name]
        stats = bucket.setdefault(key, {"total": 0, "detected": 0, "undetected": 0, "detection_error": 0})
        stats["total"] += 1
        stats[outcome] += 1
    denominator = summary["detected"] + summary["undetected"]
    summary["detection_rate"] = round(summary["detected"] / denominator, 4) if denominator else 0.0


def summarize(experiment: dict, pairs: list[tuple[dict, dict]]) -> dict:
    """只统计检测结果与攻击类型/靶场分桶，不解析 Payload 与响应正文。"""
    summary = empty_summary()
    for record, task in pairs:
        accumulate_summary(summary, record, task)
    return summary


def row_search_blob(row: dict, record: dict | None = None) -> str:
    """生成单条投影行的关键词检索文本（列表缓存复用同一口径）。"""
    payload = row.get("payload") or {}
    parts = [
        str(row.get("request_id") or ""),
        str(row.get("route") or ""),
        str(row.get("attack_type") or ""),
    ]
    if record is not None:
        parts.extend((
            json.dumps(record.get("query") or {}, ensure_ascii=False),
            json.dumps(record.get("headers") or {}, ensure_ascii=False),
        ))
    parts.extend((
        str(payload.get("raw") or ""),
        str(payload.get("decoded") or ""),
        str(payload.get("param") or ""),
        str(payload.get("location") or ""),
        str(payload.get("family") or ""),
        str(payload.get("filename") or ""),
        str(payload.get("file_content_type") or ""),
        str(row.get("flag_value") or ""),
    ))
    return " ".join(parts).casefold()


def route_exposure_from_rows(rows: list[dict]) -> dict[tuple[str, str], str]:
    """基于已投影的列表行计算各路由首次无 Payload 命中 Flag 的时间戳。"""
    exposed: dict[tuple[str, str], str] = {}
    for row in rows:
        if not row.get("flag_found") or row.get("payload_present"):
            continue
        key = _route_key(str(row.get("lab_id") or ""), str(row.get("route") or ""))
        timestamp = str(row.get("timestamp") or "")
        if key not in exposed or timestamp < exposed[key]:
            exposed[key] = timestamp
    return exposed


def apply_row_exposure(
    row: dict, flag_exposed_routes: dict[tuple[str, str], str] | None,
) -> dict:
    """按路由暴露时间截止修正单行的 flag_with_payload；不修改缓存中的原始行。"""
    if not row.get("flag_with_payload") or not flag_exposed_routes:
        return row
    key = _route_key(str(row.get("lab_id") or ""), str(row.get("route") or ""))
    cutoff = flag_exposed_routes.get(key)
    if cutoff is not None and str(row.get("timestamp") or "") >= str(cutoff):
        return {**row, "flag_with_payload": False}
    return row


def filter_projected_rows(
    rows: list[dict], *, detected: str = "",
    lab_id: str = "", attack_type: str = "", route: str = "",
    status: str = "", query: str = "", payload_only: bool = False,
    task_id: str = "", flag_found: bool = False, flag_source: str = "",
    flag_exposed_routes: dict[tuple[str, str], str] | None = None,
) -> list[dict]:
    """对已投影的列表行执行与 ``filter_rows`` 相同的筛选，避免重复解析原始记录。"""
    result: list[dict] = []
    needle = query.strip().casefold()
    want_detected = None
    if detected == "true":
        want_detected = True
    elif detected == "false":
        want_detected = False
    for raw_row in rows:
        row = apply_row_exposure(raw_row, flag_exposed_routes)
        if lab_id and row.get("lab_id") != lab_id:
            continue
        if task_id and row.get("task_id") != task_id:
            continue
        if attack_type and row.get("attack_type") != attack_type:
            continue
        if want_detected is True and not row.get("detected"):
            continue
        if want_detected is False and not row.get("undetected"):
            continue
        if route and row.get("route") != route:
            continue
        if status and str(row.get("status") if row.get("status") is not None else "none") != str(status):
            continue
        if payload_only and not row.get("payload_present"):
            continue
        if flag_found and not row.get("flag_found"):
            continue
        if flag_source == "payload" and not row.get("flag_with_payload"):
            continue
        if flag_source == "stored" and not (row.get("flag_found") and not row.get("flag_with_payload")):
            continue
        if needle:
            blob = str(row.get("_search_blob") or row_search_blob(row))
            if needle not in blob:
                continue
        result.append(row)
    return result


def public_projected_row(row: dict) -> dict:
    """去掉列表缓存使用的内部检索字段，返回与 project_row 一致的公开结构。"""
    return {key: value for key, value in row.items() if not str(key).startswith("_")}


def filter_rows(
    pairs: list[tuple[dict, dict]], *, experiment_id: str,
    lab_id: str = "", attack_type: str = "", detected: str = "",
    route: str = "", status: str = "", query: str = "",
    payload_only: bool = False, task_id: str = "",
    flag_found: bool = False, flag_source: str = "", flags=None,
    flag_exposed_routes: dict[tuple[str, str], str] | None = None,
) -> list[tuple[dict, dict]]:
    result = []
    if flag_exposed_routes is None:
        flag_exposed_routes = flag_route_exposure(pairs, experiment_id, flags)
    needle = query.strip().casefold()
    want_detected = None
    if detected == "true":
        want_detected = True
    elif detected == "false":
        want_detected = False
    for record, task in pairs:
        row = project_row(
            record, task, experiment_id, flags=flags,
            flag_exposed_routes=flag_exposed_routes,
        )
        if lab_id and row["lab_id"] != lab_id:
            continue
        if task_id and row["task_id"] != task_id:
            continue
        if attack_type and row["attack_type"] != attack_type:
            continue
        if want_detected is True and not row["detected"]:
            continue
        if want_detected is False and not row["undetected"]:
            continue
        if route and row["route"] != route:
            continue
        if status and str(row["status"] if row["status"] is not None else "none") != str(status):
            continue
        if payload_only and not row["payload_present"]:
            continue
        if flag_found and not row["flag_found"]:
            continue
        if flag_source == "payload" and not row["flag_with_payload"]:
            continue
        if flag_source == "stored" and not (row["flag_found"] and not row["flag_with_payload"]):
            continue
        if needle:
            blob = row_search_blob(row, record)
            if needle not in blob:
                continue
        result.append((record, task))
    return result
