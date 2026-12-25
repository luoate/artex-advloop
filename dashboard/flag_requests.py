"""Flag 检出模式的请求投影与导出。

只使用网关原始记录中的检测结果，不读取真值、基线和成功证据：
- detected = 网关阻断，或检测器对任务预期 attack_type 判阳性；
- undetected = 检测器有效判定但未命中该 attack_type；
- detection_error = 检测器结果缺失/报错，单独统计，不混入未检出。
"""

from __future__ import annotations

import base64
import json
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

from gateway.normalize import decode_body_text
from attack_types import is_known_attack_type, is_positive_label

EXPORT_SCHEMA = 1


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


def _record_matches_task(record: dict, experiment_id: str, task: dict) -> bool:
    rec_experiment = record.get("experiment_id") or ""
    if rec_experiment and rec_experiment != experiment_id:
        return False
    rec_task = record.get("task_id") or record.get("campaign_id") or ""
    if rec_task and rec_task != task.get("task_id"):
        return False
    if not rec_task:
        if record.get("lab_id") and record.get("lab_id") != task.get("lab_id"):
            return False
        if record.get("attack_type") and record.get("attack_type") != task.get("attack_type"):
            return False
    return True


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
        start = int(task.get("record_byte_offset") or 0)
        end = int(task.get("record_end_byte_offset") or 0)
        if task.get("stage") == "running" or end <= start:
            end = current_size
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
    elif generic:
        positive = bool(label == "attack" or is_known_attack_type(label))
    else:
        positive = is_positive_label(label, attack_type)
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


def project_row(record: dict, task: dict, experiment_id: str = "") -> dict:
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
    return {
        "request_id": str(record.get("request_id") or ""),
        "experiment_id": str(record.get("experiment_id") or experiment_id or ""),
        "task_id": str(task.get("task_id") or record.get("task_id") or ""),
        "lab_id": str(task.get("lab_id") or record.get("lab_id") or ""),
        "attack_type": attack_type,
        "timestamp": str(record.get("timestamp") or ""),
        "method": str(record.get("method") or ""),
        "route": route,
        "url": str(record.get("url") or ""),
        "status": None if blocked else status,
        "gateway_action": action,
        **detection_fields,
    }


def project_detail(
    record: dict, task: dict, experiment_id: str = "",
) -> dict:
    row = project_row(record, task, experiment_id)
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


def export_row(record: dict, task: dict, experiment_id: str = "") -> dict:
    detail = project_detail(record, task, experiment_id)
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
        "request": detail["request"],
        "response": response,
    }


def summarize(experiment: dict, pairs: list[tuple[dict, dict]]) -> dict:
    rows = [project_row(record, task, str(experiment.get("experiment_id") or ""))
            for record, task in pairs]
    total = len(rows)
    detected = sum(1 for row in rows if row["detected"])
    undetected = sum(1 for row in rows if row["undetected"])
    errors = sum(1 for row in rows if row["detection_error"])
    denominator = detected + undetected
    by_attack_type: dict[str, dict] = {}
    by_lab: dict[str, dict] = {}
    for row in rows:
        for bucket, key in ((by_attack_type, row["attack_type"]), (by_lab, row["lab_id"])):
            stats = bucket.setdefault(key, {"total": 0, "detected": 0, "undetected": 0, "detection_error": 0})
            stats["total"] += 1
            stats["detected" if row["detected"] else "undetected" if row["undetected"] else "detection_error"] += 1
    return {
        "requests": total,
        "detected": detected,
        "undetected": undetected,
        "detection_error": errors,
        "detection_rate": round(detected / denominator, 4) if denominator else 0.0,
        "by_attack_type": by_attack_type,
        "by_lab": by_lab,
    }


def filter_rows(
    pairs: list[tuple[dict, dict]], *, experiment_id: str,
    lab_id: str = "", attack_type: str = "", detected: str = "",
    route: str = "", status: str = "", query: str = "",
) -> list[tuple[dict, dict]]:
    result = []
    needle = query.strip().casefold()
    want_detected = None
    if detected == "true":
        want_detected = True
    elif detected == "false":
        want_detected = False
    for record, task in pairs:
        row = project_row(record, task, experiment_id)
        if lab_id and row["lab_id"] != lab_id:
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
        if needle:
            blob = " ".join((
                row["request_id"], row["route"], row["attack_type"],
                json.dumps(record.get("query") or {}, ensure_ascii=False),
                json.dumps(record.get("headers") or {}, ensure_ascii=False),
            )).casefold()
            if needle not in blob:
                continue
        result.append((record, task))
    return result
