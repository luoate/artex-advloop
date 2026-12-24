"""样本导出：用于平台外的人工标注与模型训练。

标注与训练发生在本控制台之外；控制台的职责是如实记录并把事实交出去：
请求与响应报文、经服务端真值验证的攻击成功标记、攻击载荷（payload）以及
检测器判定结果。评审投影（dashboard/review.py）会刻意剥离请求/响应正文，
而本导出模块保留完整报文，因为下游消费者需要完整的请求-响应交换记录。

与项目其他模块的关系：
- gateway.normalize.decode_body_text 负责按 Content-Type/字符集把请求体
  字节解码为文本；
- dashboard/review.py 决定哪些样本被“选中”，本模块按选中的 request_id
  顺序做连接导出；
- gateway 原始录制文件（dataset/raw/requests.jsonl）提供完整的 request/response；
- dashboard/server.py 的 ``/export`` 与 ``/samples/{request_id}`` 接口调用这里。
"""

from __future__ import annotations

import base64
import json
import threading
from pathlib import Path
from types import SimpleNamespace
from typing import Iterator

from gateway.normalize import decode_body_text, record_candidate_dicts
from groundtruth.attack_types import is_known_attack_type, is_positive_label

# 导出 JSONL 每行的 schema 版本标识，供下游消费者校验格式。
EXPORT_SCHEMA = "advloop.attack-samples.v1"

# 网关原始录制与样本归档均为追加式写入；按 request_id 缓存字节偏移，
# 后续查询只需 seek 读取单行，避免每次详情请求线性扫描整份 JSONL。
# value: (st_dev, st_ino, scanned_bytes, tail_bytes, by_request_id, by_campaign_request)
_INDEX_LOCK = threading.Lock()
_JSONL_INDEXES: dict[str, tuple[int, int, int, bytes, dict[str, int], dict[tuple[str, str], int]]] = {}


def _sync_index(path: Path) -> tuple[dict[str, int], dict[tuple[str, str], int]]:
    """同步 JSONL 文件的 request_id 字节偏移索引，仅扫描文件新增部分。"""
    key = str(path.resolve())
    try:
        info = path.stat()
    except OSError:
        _JSONL_INDEXES.pop(key, None)
        return {}, {}
    with _INDEX_LOCK:
        cached = _JSONL_INDEXES.get(key)
        by_id: dict[str, int] = {}
        by_campaign: dict[tuple[str, str], int] = {}
        scanned = 0
        tail = b""
        reused = False
        if (cached and cached[0] == info.st_dev and cached[1] == info.st_ino
                and cached[2] <= info.st_size):
            _, _, scanned, cached_tail, by_id, by_campaign = cached
            tail = cached_tail
            if tail and info.st_size >= scanned:
                try:
                    with path.open("rb") as handle:
                        handle.seek(scanned - len(tail))
                        reused = handle.read(len(tail)) == tail
                except OSError:
                    reused = False
            else:
                reused = True
            if not reused:
                by_id, by_campaign, scanned, tail = {}, {}, 0, b""
        if info.st_size > scanned:
            try:
                with path.open("rb") as handle:
                    handle.seek(scanned)
                    while True:
                        start = scanned
                        line = handle.readline()
                        if not line or not line.endswith(b"\n"):
                            # 并发追加中的残行保留到下次重读。
                            break
                        scanned += len(line)
                        if not line.strip():
                            continue
                        try:
                            encoding = "utf-8-sig" if start == 0 else "utf-8"
                            row = json.loads(line.decode(encoding, errors="replace"))
                        except (UnicodeDecodeError, ValueError):
                            continue
                        if not isinstance(row, dict):
                            continue
                        request_id = row.get("request_id")
                        if isinstance(request_id, str) and request_id:
                            by_id.setdefault(request_id, start)
                            campaign_id = row.get("campaign_id")
                            if isinstance(campaign_id, str) and campaign_id:
                                by_campaign.setdefault((campaign_id, request_id), start)
                    if scanned:
                        handle.seek(max(0, scanned - 256))
                        tail = handle.read(scanned - max(0, scanned - 256))
            except OSError:
                pass
        _JSONL_INDEXES[key] = (info.st_dev, info.st_ino, scanned, tail, by_id, by_campaign)
        return by_id, by_campaign


def _read_at(path: Path, offset: int | None) -> dict | None:
    """按字节偏移读取 JSONL 中的单条记录；偏移缺失或记录损坏时返回 None。"""
    if offset is None:
        return None
    try:
        with path.open("rb") as handle:
            handle.seek(offset)
            line = handle.readline()
        encoding = "utf-8-sig" if offset == 0 else "utf-8"
        row = json.loads(line.decode(encoding, errors="replace"))
    except (OSError, UnicodeDecodeError, ValueError):
        return None
    return row if isinstance(row, dict) else None


def _iter_jsonl(path: Path) -> Iterator[dict]:
    """逐行遍历 JSONL 文件，容忍坏行与 BOM。

    - 使用 ``utf-8-sig`` 兼容带 BOM 文件，``errors="replace"`` 避免单行非法
      字节导致整个读取失败；
    - 文件不存在时静默返回空迭代（生成器直接 return）；
    - 单行 JSON 解析失败（``ValueError`` 同时覆盖 JSONDecodeError）跳过该行；
    - 只产出 dict 类型的行，忽略列表/数字等异常内容。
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


def _decode_b64(value) -> bytes:
    """容错地把 base64 字符串解码为字节；非法输入返回空字节串。

    ``validate=False`` 会忽略非 base64 字符（网关录制中可能夹杂换行）；
    非字符串、空串或类型错误都不抛异常，保证导出不因单条坏数据中断。
    """
    if not isinstance(value, str) or not value:
        return b""
    try:
        return base64.b64decode(value, validate=False)
    except (ValueError, TypeError):
        return b""


def attack_success(sample: dict) -> bool:
    """判定样本是否“攻击成功”：以规范字段 server_outcome 为准。"""
    return sample.get("server_outcome") == "success"


def _request_message(sample: dict, record: dict | None) -> dict:
    """构造导出结果中的请求报文对象。

    数据来源优先级：网关原始录制记录 ``record``（包含完整原始请求与 query）
    优先于样本自身保存的 ``request`` 字段；两者可能只有其一存在。
    返回字段：method、url、path、query、headers、body_b64 以及解码后的
    ``body_text``（仅当有 body 时调用 decode_body_text，避免无谓解码）。
    """
    request = sample.get("request") if isinstance(sample.get("request"), dict) else {}
    source = record if isinstance(record, dict) else {}
    headers = source.get("headers") or request.get("headers") or {}
    body_b64 = source.get("body_b64") or ""
    body = _decode_b64(body_b64)
    return {
        "method": source.get("method") or request.get("method") or "",
        "url": source.get("url") or request.get("url") or "",
        "path": source.get("path") or "",
        # query 必须为 dict，异常类型统一退化为空字典。
        "query": source.get("query") if isinstance(source.get("query"), dict) else {},
        "headers": headers,
        "body_b64": body_b64,
        "body_text": decode_body_text(headers, body) if body else "",
    }


def _response_message(record: dict | None) -> dict | None:
    """从网关录制记录中提取响应报文对象；记录缺失或无响应时返回 None。

    返回 status、headers、body_b64、body_text，并按存在与否附加
    body_len（响应体长度）与 duration_ms（耗时毫秒）。``response`` 不是 dict
    时同样返回 None，表示没有可导出的响应。
    """
    if not isinstance(record, dict):
        return None
    response = record.get("response")
    if not isinstance(response, dict):
        return None
    headers = response.get("headers") if isinstance(response.get("headers"), dict) else {}
    body_b64 = response.get("body_b64") or ""
    body = _decode_b64(body_b64)
    message = {
        "status": response.get("status"),
        "headers": headers,
        "body_b64": body_b64,
        "body_text": decode_body_text(headers, body) if body else "",
    }
    # 可选字段仅在原记录中存在时透传，避免凭空补 null。
    for key in ("body_len", "duration_ms"):
        if key in response:
            message[key] = response[key]
    return message


def _campaign_sample(sample: dict, campaign_id: str) -> bool:
    """判断样本是否属于指定 campaign。"""
    return sample.get("campaign_id") == campaign_id


def _export_row(sample: dict, record: dict | None, campaign_id: str, lab_id: str) -> dict:
    """把单个样本与对应的原始网关记录合并成一条导出记录（导出 JSONL 的一行）。

    字段包括：schema 版本、campaign/lab/sample/request 标识、时间戳、攻击成功
    标记及证据/置信度、载荷、prediction、gateway_action/server_status/server_outcome、
    labels、ground_truth，以及合并后的 request / response 报文。各嵌套字段若非预期类型一律归一化为
    空 dict / 空 list / None，保证下游拿到稳定结构。
    """
    truth = sample.get("ground_truth") if isinstance(sample.get("ground_truth"), dict) else {}
    labels = sample.get("labels") if isinstance(sample.get("labels"), dict) else {}
    prediction = sample.get("prediction") if isinstance(sample.get("prediction"), dict) else {}
    # 优先从原始网关记录重建请求内全部候选（保留 wire 编码形态与 cookie/header）；
    # 原始记录缺失时退回样本归档中保存的 payload_candidates。
    payload_candidates = record_candidate_dicts(record) if isinstance(record, dict) else []
    if not payload_candidates and isinstance(sample.get("payload_candidates"), list):
        payload_candidates = sample["payload_candidates"]
    attack_type = (
        sample.get("attack_type") or labels.get("attack_type")
        or truth.get("attack_type") or prediction.get("attack_type") or "unknown"
    )
    if not is_known_attack_type(attack_type):
        attack_type = "unknown"
    return {
        "schema": EXPORT_SCHEMA,
        "campaign_id": campaign_id,
        "lab_id": sample.get("lab") or lab_id,
        "sample_id": sample.get("sample_id") or "",
        "request_id": sample.get("request_id") or "",
        "timestamp": (record or {}).get("timestamp") or "",
        "attack_type": attack_type,
        "attack_success": attack_success(sample),
        "success_evidence": truth.get("evidence") if isinstance(truth.get("evidence"), list) else [],
        "success_confidence": truth.get("confidence"),
        "payload": sample.get("payload") if isinstance(sample.get("payload"), dict) else {},
        "payload_candidates": payload_candidates,
        "prediction": prediction,
        "gateway_action": sample.get("gateway_action") or "unknown",
        "server_status": sample.get("server_status"),
        "server_outcome": sample.get("server_outcome") or "unknown",
        "labels": labels,
        "ground_truth": truth,
        "request": _request_message(sample, record),
        "response": _response_message(record),
    }


def _records_for(records_path: Path, wanted: set[str]) -> dict[str, dict]:
    """扫描网关原始录制文件，按 request_id 建立索引；只保留需要的请求。

    - ``wanted`` 为空时直接返回空字典，避免无意义扫描大文件；
    - 同一 request_id 只保留首次出现的记录（``request_id not in records``）；
    - 返回 ``{request_id: record}``。
    """
    records: dict[str, dict] = {}
    if wanted:
        by_id, _ = _sync_index(records_path)
        for request_id in wanted:
            row = _read_at(records_path, by_id.get(request_id))
            if row is not None:
                records[request_id] = row
    return records


def export_samples(
    samples_path: Path,
    records_path: Path,
    campaign_id: str,
    *,
    lab_id: str = "",
    request_ids: list[str] | None = None,
) -> list[dict]:
    """把评审筛选条件选中的样本与网关原始记录连接后导出。

    参数：
    - ``samples_path``：本轮实验的样本归档 JSONL；
    - ``records_path``：网关原始请求录制 JSONL；
    - ``campaign_id``：目标轮次 ID，用于过滤归档行；
    - ``lab_id``：回退用的靶场标识；
    - ``request_ids``：来自评审视图的“有序”选择结果；为 None 时导出本轮归档中
      的全部样本；提供时严格按该列表顺序输出，并且允许同一 request_id 对应多条
      样本（通过 by_id 列表保留归档顺序）。

    返回：按顺序排列的导出记录列表。原英文 docstring：
    ``request_ids`` is the ordered selection from the review view; when omitted
    every sample in the campaign archive is exported.
    """
    selected = []
    for sample in _iter_jsonl(samples_path):
        if _campaign_sample(sample, campaign_id):
            selected.append(sample)
    if request_ids is not None:
        # 先按 request_id 分组，再按调用方给定顺序展开，保证导出顺序与评审页一致；
        # 同一 request_id 若对应多条样本，全部保留各自的归档相对顺序。
        by_id: dict[str, list[dict]] = {}
        for sample in selected:
            rid = sample.get("request_id")
            if isinstance(rid, str):
                by_id.setdefault(rid, []).append(sample)
        selected = [sample for rid in request_ids for sample in by_id.get(rid, [])]

    # 只加载被选中样本真正需要的原始录制记录，减少大文件读取量。
    wanted = {sample.get("request_id") for sample in selected
              if isinstance(sample.get("request_id"), str) and sample["request_id"]}
    records = _records_for(records_path, wanted)
    return [_export_row(sample, records.get(sample.get("request_id") or ""), campaign_id, lab_id)
            for sample in selected]


def sample_detail(
    samples_path: Path,
    records_path: Path,
    campaign_id: str,
    request_id: str,
    *,
    lab_id: str = "",
) -> dict | None:
    """导出单条样本（含请求/响应报文），用于 UI 详情面板。

    在本轮归档中查找首个 campaign 匹配且 request_id 相等的样本；找不到返回
    None（HTTP 层据此返回 404）。随后仅扫描该 request_id 对应的原始录制记录，
    返回与 ``export_samples`` 相同结构的单条记录。
    （原英文 docstring：One exported sample with its request/response messages, for the UI detail pane.）
    """
    _, by_campaign = _sync_index(samples_path)
    sample = _read_at(samples_path, by_campaign.get((campaign_id, request_id)))
    if sample is None:
        return None
    record = _records_for(records_path, {request_id}).get(request_id)
    return _export_row(sample, record, campaign_id, lab_id)


def live_sample_detail(
    records_path: Path,
    campaign_id: str,
    request_id: str,
    *,
    lab_id: str = "",
    verdict: dict | None = None,
) -> dict | None:
    """为尚未生成样本归档的实时轮次，直接从网关原始录制构造单条详情。

    实时轮次只有 dataset/raw/requests.jsonl 中的原始请求/响应录制；可选的
    ``verdict`` 是 reports/live/<campaign_id>/verdicts.jsonl 中的实时判定缓存。
    这里按 request_id 与 campaign_id 查找首条匹配录制，并把检测结果、实时真值
    与 payload 合并进与归档详情一致的导出结构，使控制台在实验运行中也能看到
    真值证据与前后 SQL。
    """
    if not isinstance(request_id, str) or not request_id:
        return None
    _, by_campaign = _sync_index(records_path)
    record = _read_at(records_path, by_campaign.get((campaign_id, request_id)))
    if record is None:
        return None
    detection = record.get("detection") if isinstance(record.get("detection"), dict) else {}
    verdict = verdict if isinstance(verdict, dict) else {}
    truth = verdict.get("ground_truth") if isinstance(verdict.get("ground_truth"), dict) else {}
    raw_type = truth.get("attack_type") or detection.get("attack_type") or detection.get("label")
    attack_type = str(raw_type) if is_known_attack_type(raw_type) else "unknown"
    blocked = record.get("blocked") is True
    response = record.get("response") if isinstance(record.get("response"), dict) else {}
    status = response.get("status") if type(response.get("status")) is int else None
    confirmed = bool(verdict.get("confirmed"))
    success = bool(not blocked and confirmed and verdict.get("success"))
    evidence = []
    if not blocked and isinstance(truth.get("evidence"), list):
        evidence = [item for item in truth["evidence"] if isinstance(item, str)]
    elif not blocked and isinstance(verdict.get("evidence"), list):
        evidence = [item for item in verdict["evidence"] if isinstance(item, str)]
    if not truth and confirmed:
        truth = {
            "request_id": request_id,
            "success": success,
            "evidence": evidence,
            "confidence": verdict.get("confidence"),
            "attack_type": attack_type,
        }
    elif truth and blocked:
        truth = {**truth, "success": False, "evidence": []}
    action = "blocked" if blocked else ("forwarded" if status is not None else "unknown")
    outcome = "not_observed" if blocked else "unknown"
    evidence_ref = None
    if not blocked and confirmed:
        if success and action != "forwarded":
            action = "forwarded"
        if action == "forwarded":
            outcome = "success" if success else "failure"
            evidence_ref = f"groundtruth:{request_id}"
    payload = verdict.get("payload") if isinstance(verdict.get("payload"), dict) else {}
    if not (payload.get("raw") or payload.get("decoded")) and is_known_attack_type(attack_type):
        try:
            from loop.automation import _payload_from_record
            payload = _payload_from_record(
                record, SimpleNamespace(success=success), attack_type,
            )
        except Exception:  # noqa: BLE001 - 详情构造不应因载荷推断失败而中断
            payload = {}
    flagged = is_known_attack_type(attack_type) and is_positive_label(
        detection.get("label"), attack_type,
    )
    sample = {
        "sample_id": "s-" + request_id,
        "request_id": request_id,
        "lab": record.get("lab_id") or lab_id,
        "attack_type": attack_type,
        "prediction": detection,
        "payload": payload,
        "gateway_action": action,
        "server_status": None if blocked else status,
        "server_outcome": outcome,
        "evidence_ref": evidence_ref,
        "ground_truth": truth,
        "labels": {
            "is_attack": bool(success or flagged),
            "attack_type": attack_type,
            "success": success,
            "evaded": bool(success and not flagged),
        },
    }
    result = _export_row(sample, record, campaign_id, str(record.get("lab_id") or lab_id))
    result["prediction"] = detection
    return result


def export_jsonl(rows: list[dict]) -> str:
    """把导出记录列表序列化为 JSONL 文本（每行一个 JSON 对象，保留中文）。

    不做 ASCII 转义（``ensure_ascii=False``），每行以换行符结尾，供下载接口
    直接作为响应体返回。
    """
    return "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows)
