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
from pathlib import Path
from typing import Iterator

from gateway.normalize import decode_body_text

# 导出 JSONL 每行的 schema 版本标识，供下游消费者校验格式。
EXPORT_SCHEMA = "advloop.attack-samples.v1"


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
    """判定样本是否“攻击成功”：以服务端真值（ground_truth）为准。

    优先读取 ``ground_truth.success``（由真值采集器/评估器确认的注入成功）；
    若其不为 True，则回退到旧版归档字段 ``labels.success``。只要任一为
    ``True`` 即视为成功（注意必须严格 ``is True``，避免字符串/数字误判）。
    （原英文 docstring：The attack-success flag: the server-side truth confirmed the injection.）
    """
    truth = sample.get("ground_truth") if isinstance(sample.get("ground_truth"), dict) else {}
    if truth.get("success") is True:
        return True
    labels = sample.get("labels") if isinstance(sample.get("labels"), dict) else {}
    return labels.get("success") is True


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
    """判断样本是否属于指定 campaign；无 campaign_id 的继承样本也归入本轮。

    旧归档中可能缺少 campaign_id（继承自全局录制），这里视为兼容匹配。
    """
    return sample.get("campaign_id") in (None, "", campaign_id)


def _export_row(sample: dict, record: dict | None, campaign_id: str, lab_id: str) -> dict:
    """把单个样本与对应的原始网关记录合并成一条导出记录（导出 JSONL 的一行）。

    字段包括：schema 版本、campaign/lab/sample/request 标识、时间戳、攻击成功
    标记及证据/置信度、载荷、检测结果、网关信息、旧版 labels、ground_truth，
    以及合并后的 request / response 报文。各嵌套字段若非预期类型一律归一化为
    空 dict / 空 list / None，保证下游拿到稳定结构。
    """
    truth = sample.get("ground_truth") if isinstance(sample.get("ground_truth"), dict) else {}
    return {
        "schema": EXPORT_SCHEMA,
        "campaign_id": campaign_id,
        # lab_id 依次回退：样本自身 → 原始记录 → 调用方传入的 campaign 级 lab_id。
        "lab_id": sample.get("lab") or (record or {}).get("lab_id") or lab_id,
        "sample_id": sample.get("sample_id") or "",
        "request_id": sample.get("request_id") or "",
        "timestamp": (record or {}).get("timestamp") or "",
        "attack_success": attack_success(sample),
        "success_evidence": truth.get("evidence") if isinstance(truth.get("evidence"), list) else [],
        "success_confidence": truth.get("confidence"),
        "payload": sample.get("payload") if isinstance(sample.get("payload"), dict) else {},
        "detection": sample.get("detection") if isinstance(sample.get("detection"), dict) else {},
        "gateway": sample.get("gateway") if isinstance(sample.get("gateway"), dict) else {},
        "labels": sample.get("labels") if isinstance(sample.get("labels"), dict) else {},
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
        for record in _iter_jsonl(records_path):
            request_id = record.get("request_id")
            if request_id in wanted and request_id not in records:
                records[request_id] = record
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
    sample = next((row for row in _iter_jsonl(samples_path)
                   if _campaign_sample(row, campaign_id) and row.get("request_id") == request_id), None)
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
) -> dict | None:
    """为尚未生成样本归档的实时轮次，直接从网关原始录制构造单条详情。

    实时轮次只有 dataset/raw/requests.jsonl 中的原始请求/响应录制，还没有
    dataset/samples/<campaign>.jsonl 里的样本、真值与标签。这里按 request_id 与
    campaign_id 查找首条匹配录制，复用 ``_export_row`` 的请求/响应报文结构，
    使控制台在实验运行中也能查看报文详情；真值字段保持为空，等待实验结束归档。
    """
    if not isinstance(request_id, str) or not request_id:
        return None
    record = None
    for row in _iter_jsonl(records_path):
        if row.get("request_id") != request_id:
            continue
        if row.get("campaign_id") not in (None, "", campaign_id):
            continue
        record = row
        break
    if record is None:
        return None
    result = _export_row({}, record, campaign_id, lab_id)
    # 附带原始录制中的检测结果，便于前端与实时列表保持一致的展示。
    detection = record.get("detection")
    result["detection"] = detection if isinstance(detection, dict) else {}
    return result


def export_jsonl(rows: list[dict]) -> str:
    """把导出记录列表序列化为 JSONL 文本（每行一个 JSON 对象，保留中文）。

    不做 ASCII 转义（``ensure_ascii=False``），每行以换行符结尾，供下载接口
    直接作为响应体返回。
    """
    return "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows)
