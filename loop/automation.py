# 本模块实现闭环 campaign 的自动化编排，覆盖两条路径：
#   1. 实时模式（CampaignRunner）：创建并监控 ARTEX 攻击任务，采集网关记录，
#      懒加载基线、调用真值提供器判定、生成带标签样本并计算指标；
#   2. 模拟模式（run_simulated_campaign）：不回放 ARTEX 实时任务，直接回放固定
#      payload 集合，用于验证整条闭环评估链路。
# 同时包含 campaign 状态持久化（reports/campaigns/<id>.json，原子写）、
# 列表查询、网关记录读取工具，以及 CampaignManager（保证同一时刻只运行一个
# campaign 线程，供 dashboard 启动/停止）。
#
# CampaignState.stage 状态流转：
#   created -> baseline -> running -> collecting -> evaluating -> done
#   任意异常路径 -> failed；查询时 baseline/running/collecting/evaluating 视为活跃。
# 样本标签语义：
#   is_attack: 请求被检测器标记为 sqli，或真值确认注入成功；两者皆非视为正常流量。
#   success  : 真值提供器确认注入实际成功。
#   evaded   : 注入成功但检测器未标记为 sqli（检测器逃逸/漏报）。
from __future__ import annotations

import base64
import json
import os
import re
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path

from artex_adapter.capture import classify_family, extract_payloads
from artex_adapter.client import ArtexClient, ArtexError
from artex_adapter.replay import ReplayHarness
from gateway.detector.rules_v0 import RulesDetector
from gateway.normalize import normalize_request
from groundtruth.collector import GroundTruth, GroundTruthProvider, decode_response_text, endpoint_key
from loop.evaluate import binary_metrics, evasion_stats, recall_by_family
from loop.orchestrator import _blocked_response, canonical_result, capture_baseline

# campaign 状态 JSON 的保存目录（相对于工作目录）。
CAMPAIGN_DIR = "reports/campaigns"
# 实时/模拟 campaign 生成的样本 JSONL 保存目录。
SAMPLE_DIR = "dataset/samples"
# 运行中实时评估的最小间隔（秒），避免每次等待轮询都重写整份样本归档。
LIVE_EVAL_INTERVAL_S = 10.0
# 当前实时实验标识文件，与网关读取的路径保持一致；实验运行期间写入 campaign_id。
ACTIVE_CAMPAIGN_FILE = Path(__file__).resolve().parents[1] / ".local" / "active-campaign.json"


def set_active_campaign(campaign_id: str, lab_id: str = "") -> None:
    """写入当前实时实验归属，供网关为不带归属头的 ARTEX 请求标注 campaign 与 lab。"""
    ACTIVE_CAMPAIGN_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = ACTIVE_CAMPAIGN_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps({"campaign_id": campaign_id, "lab_id": lab_id}), encoding="utf-8")
    os.replace(tmp, ACTIVE_CAMPAIGN_FILE)


def clear_active_campaign(campaign_id: str | None = None) -> None:
    """清除当前实时实验标识；指定 campaign_id 时仅在文件属于该实验时清除。"""
    try:
        if campaign_id is not None:
            data = json.loads(ACTIVE_CAMPAIGN_FILE.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or data.get("campaign_id") != campaign_id:
                return
        ACTIVE_CAMPAIGN_FILE.unlink()
    except (OSError, ValueError):
        pass


def now_iso() -> str:
    """返回当前 UTC 时间的 ISO-8601 字符串，用于 started_at/finished_at 与日志时间戳。"""
    return datetime.now(timezone.utc).isoformat()


@dataclass
class CampaignState:
    """一轮 campaign 的完整运行状态，会被序列化保存到 reports/campaigns/<id>.json。

    字段说明：
      campaign_id      : campaign 唯一标识。
      mode             : "live"（真实 ARTEX 任务）或 "simulated"（固定 payload 回放）。
      stage            : 当前阶段，见模块头部的状态流转说明。
      lab_id/task_id/task_status: 目标实验室与 ARTEX 任务信息及最近一次任务状态。
      target/goal      : ARTEX 攻击目标与人类给出的实验目标文本。
      started_at/finished_at: 开始与结束时间（UTC ISO 字符串）。
      record_offset    : 运行开始时网关记录文件已有的行数，用于只统计本次新增记录。
      record_byte_offset: 运行开始时记录文件的字节大小（辅助定位，当前未用于截取）。
      records_captured : 本次运行期间网关新增的记录条数（on_tick 中持续更新）。
      samples/benign   : 攻击尝试样本数与正常流量数（实时评估后填充）。
      payload_requests : 含有效 Payload 的请求数（payload.raw/decoded 非空）。
      payloads         : payload 数量（实时模式下等于 attack attempts，模拟模式为回放样本数）。
      families         : 各技术家族样本计数。
      metrics          : 检测指标、按家族召回、逃逸与流量统计。
      baselines        : capture_baseline 的返回结果列表。
      config           : 发起 campaign 时的配置快照。
      error            : 失败时的错误信息；成功为空。
      log              : 最近 200 条带时间戳的进度/错误日志。
      owner_pid        : 启动并持有该实验线程的控制台进程 PID；供跨进程陈旧实验
                         对账判断实验是否仍在运行，0 表示未知（旧归档）。
    """
    campaign_id: str
    mode: str                      # "live"（实时）| "simulated"（模拟）
    stage: str = "created"         # created|baseline|running|collecting|evaluating|done|failed|stopped
    lab_id: str = ""
    task_id: str = ""
    task_status: str = ""
    target: str = ""
    goal: str = ""
    started_at: str = field(default_factory=now_iso)
    finished_at: str = ""
    record_offset: int = 0
    record_byte_offset: int = -1
    records_captured: int = 0
    samples: int = 0
    benign: int = 0
    payload_requests: int = 0
    payloads: int = 0
    families: dict = field(default_factory=dict)
    metrics: dict = field(default_factory=dict)
    baselines: list = field(default_factory=list)
    config: dict = field(default_factory=dict)
    error: str = ""
    log: list = field(default_factory=list)
    owner_pid: int = 0

    def note(self, message: str) -> None:
        """追加一条带 UTC 时间戳的日志，并仅保留最近 200 条以限制状态文件大小。

        参数：
          message: 日志文本（不含时间戳）。
        副作用：
          原地更新 self.log；不负责持久化（由调用方 save_campaign 完成）。
        """
        self.log.append(f"{now_iso()} {message}")
        self.log = self.log[-200:]


def campaign_path(campaign_id: str) -> str:
    """返回给定 campaign_id 的状态文件路径（reports/campaigns/<id>.json）。"""
    return os.path.join(CAMPAIGN_DIR, f"{campaign_id}.json")


def save_campaign(state: CampaignState) -> None:
    """将 campaign 状态原子地持久化为 JSON 文件。

    参数：
      state: CampaState 实例（dataclass 转 dict 后以 UTF-8、缩进 2 写出）。
    副作用：
      确保 CAMPAIGN_DIR 存在；先写 <path>.tmp，再 os.replace 原子替换目标文件，
      防止进程崩溃或并发读取时看到半截 JSON。
    异常：
      OSError: 目录创建或写入失败（不吞掉，由调用方处理）。
    """
    os.makedirs(CAMPAIGN_DIR, exist_ok=True)
    tmp = campaign_path(state.campaign_id) + ".tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(asdict(state), handle, ensure_ascii=False, indent=2)
    os.replace(tmp, campaign_path(state.campaign_id))


def load_campaign(campaign_id: str) -> dict | None:
    """读取指定 campaign 的状态 JSON；文件不存在时返回 None。"""
    path = campaign_path(campaign_id)
    if not os.path.exists(path):
        return None
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def _campaign_started_at(path: str) -> str:
    """获取状态文件的排序用“开始时间”。

    优先读取 JSON 内的 started_at 字符串；若文件损坏、缺失该字段或无法解析，
    回退到文件修改时间的 UTC ISO 字符串，保证排序键始终可比较。
    """
    try:
        with open(path, "r", encoding="utf-8") as handle:
            started = json.load(handle).get("started_at")
        if isinstance(started, str) and started:
            return started
    except (OSError, json.JSONDecodeError):
        pass
    return datetime.fromtimestamp(os.path.getmtime(path), timezone.utc).isoformat()


def list_campaigns(limit: int = 20, offset: int = 0) -> list[dict]:
    """按开始时间倒序分页列出 campaign 状态。

    参数：
      limit : 最多返回条数（负数按 0 处理）。
      offset: 起始偏移（负数按 0 处理）。
    返回：
      状态字典列表；目录不存在时返回空列表；读取/解析失败的文件会被跳过。
    说明：
      排序依据是运行开始时间而不是文件最后修改时间，这样回填/补写旧档案不会把它
      推到控制台列表最前面。只枚举 .json 文件，忽略 .tmp 等中间文件。
    """
    if not os.path.isdir(CAMPAIGN_DIR):
        return []
    # 一次读入所有记录再按开始时间排序，避免排序与取值阶段重复读盘。
    rows: list[tuple[str, dict]] = []
    for name in os.listdir(CAMPAIGN_DIR):
        if not name.endswith(".json"):
            continue
        path = os.path.join(CAMPAIGN_DIR, name)
        try:
            with open(path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(data, dict):
            continue
        started = data.get("started_at")
        if not isinstance(started, str) or not started:
            try:
                started = datetime.fromtimestamp(os.path.getmtime(path), timezone.utc).isoformat()
            except OSError:
                continue
        rows.append((started, data))
    # 排序依据是运行开始时间而非文件修改时间：回填旧档案不应把它顶到控制台最前。
    rows.sort(key=lambda item: item[0], reverse=True)
    start = max(0, offset)
    return [data for _, data in rows[start:start + max(0, limit)]]


def campaign_file_count() -> int:
    """统计 CAMPAIGN_DIR 下 .json 状态文件数量；目录不存在时返回 0。"""
    if not os.path.isdir(CAMPAIGN_DIR):
        return 0
    return sum(1 for name in os.listdir(CAMPAIGN_DIR) if name.endswith(".json"))


def active_campaign() -> dict | None:
    """返回当前处于活跃阶段（baseline/running/collecting/evaluating）的 campaign。

    仅检查最近 5 条（list_campaigns(limit=5)），通常同一时刻最多一个活跃任务；
    没有则返回 None。若历史遗留多个活跃状态，返回最新开始的那个。
    """
    for campaign in list_campaigns(limit=5):
        if campaign.get("stage") in ("baseline", "running", "collecting", "evaluating"):
            return campaign
    return None


_line_count_cache: dict[str, tuple[int, int, int, int]] = {}


def count_records(path: str) -> int:
    """统计网关记录文件中的非空行数，用作本次运行起始偏移。

    参数：
      path: JSONL 记录文件路径；不存在时返回 0。
    说明：
      以 errors="replace" 容错读取，避免单行编码异常导致整个统计失败。
      网关记录文件只追加不修改，缓存已扫描字节偏移与行数，后续调用只读取新增部分。
    """
    key = os.path.abspath(path)
    if not os.path.exists(path):
        _line_count_cache.pop(key, None)
        return 0
    with open(path, "rb") as handle:
        info = os.fstat(handle.fileno())
        cached = _line_count_cache.get(key)
        if (cached and cached[0] == info.st_dev and cached[1] == info.st_ino
                and cached[2] <= info.st_size):
            consumed, count = cached[2], cached[3]
        else:
            consumed, count = 0, 0
        handle.seek(consumed)
        while True:
            line = handle.readline()
            if not line:
                break
            if not line.endswith(b"\n"):
                # 并发追加中的残行不写入缓存，下次调用从该行开头重新读取。
                return count + (1 if line.strip() else 0)
            consumed += len(line)
            if line.strip():
                count += 1
    _line_count_cache[key] = (info.st_dev, info.st_ino, consumed, count)
    return count


def read_records_since(path: str, offset: int, *, byte_offset: int | None = None) -> list[dict]:
    """读取网关记录文件中第 offset 行之后的所有有效 JSON 记录。

    参数：
      path  : JSONL 文件路径；不存在时返回空列表。
      offset: 起始行号（0 基），跳过此前已存在的历史记录。
      byte_offset: 可选的起始字节偏移；文件未被截断时直接 seek 到该处，避免重扫历史记录。
    返回：
      解析成功的记录字典列表，保持文件顺序。
    说明：
      空行与无法解析的 JSON 行会被跳过（而非中断整次读取），
      因为记录文件可能被并发追加或包含被截断的残行。
    """
    records: list[dict] = []
    if not os.path.exists(path):
        return records
    if (isinstance(byte_offset, int) and byte_offset >= 0
            and os.path.getsize(path) >= byte_offset):
        with open(path, "rb") as handle:
            handle.seek(byte_offset)
            for raw in handle:
                if not raw.strip():
                    continue
                try:
                    records.append(json.loads(raw.decode("utf-8", errors="replace")))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    continue
        return records
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for index, line in enumerate(handle):
            if index < offset or not line.strip():
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return records


def _guess_family(value: str) -> str:
    """当规则检测器没有命中特征时，按关键字启发式猜测 SQLi 技术家族。

    参数：
      value: 候选参数解码后的文本（通常为 payload）。
    返回：
      union / time / error / stacked / boolean / unknown 之一。
    判定顺序（短路）：
      1. 含 union -> union（覆盖 UNION SELECT / UNION VALUES 等变体）；
      2. 含 sleep/benchmark/pg_sleep/waitfor delay -> time；
      3. 含报错注入函数或数据库函数探测 -> error；
      4. 含分号且后接 select/insert/update/delete/drop 等语句 -> stacked；
      5. 含布尔逻辑/比较/算术运算符 -> boolean；
      6. 否则 unknown。
    """
    lowered = (value or "").lower()
    if "union" in lowered:
        return "union"
    if re.search(r"\b(?:sleep|benchmark|pg_sleep|waitfor)\s*\(|\bwaitfor\s+delay\b", lowered):
        return "time"
    if any(
        token in lowered
        for token in (
            "extractvalue", "updatexml", "floor(", "count(*)", "exp(",
            "geometrycollection", "multipoint(", "linestring(", "polygon(",
            "st_", "json_", "gtid_", "master_gtid", "get_lock", "setval",
            "nextval", "pow(", "inet_aton", "str_to_date", "date_add",
            "adddate", "timestamp(", "unix_timestamp", "point(", "geomfrom",
            "cast(", "convert(", "database()", "version()",
        )
    ) or re.search(r"\b[a-z_][a-z0-9_]*\s*\(", lowered):
        return "error"
    if re.search(
        r";\s*(?:select|insert|update|delete|drop|alter|truncate|create|replace|call|set|show|with)\b",
        lowered,
    ):
        return "stacked"
    if (
        any(token in lowered for token in (" or ", " and ", " xor ", "||", "&&", "1=1", "'1'='1", "2>1"))
        or re.search(r"\b(?:or|and|xor)\b", lowered)
        or re.search(r"\d\s*(?:=|<>|!=|>|<|\+|-|\*|/|\||&|\^)\s*\d", lowered)
        or re.fullmatch(r"[\d\s+\-*/%^&|<>!=()]+", value or "")
    ):
        return "boolean"
    return "unknown"


def _suspicion_score(value: str) -> int:
    """给候选值打一个“像 SQL 注入载荷”的启发式分数，用于无规则命中时挑选 payload。"""
    text = value or ""
    lowered = text.lower()
    score = 0
    for token, weight in (
        ("union", 5), ("select", 4), ("sleep(", 5), ("benchmark(", 5),
        ("pg_sleep(", 5), ("extractvalue", 5), ("updatexml", 5),
        ("information_schema", 4), ("or 1=1", 6), ("'1'='1", 6),
        ("--", 2), ("#", 2), ("/*", 2), (";", 2), ("@@", 3),
        ("database()", 3), ("version()", 3), ("load_file", 4),
        ("into outfile", 4), ("order by", 2),
    ):
        if token in lowered:
            score += weight
    if re.search(r"(?i)\b(?:or|and|xor)\b", lowered):
        score += 3
    if re.search(r"\d\s*(?:=|<>|!=|>|<|\+|-|\*|/|\||&|\^)\s*\d", lowered):
        score += 3
    if any(ch in text for ch in ("'", '"', "(", ")", "=", "|", "+")):
        score += 1
    return score


def _payload_from_record(record: dict, truth=None) -> dict:
    """从实时网关记录中还原具体的注入字符串（payload 记录提取）。

    网关记录保留原始 query/form/header 参数值。这里重建检测器看到的同一组候选值
    （normalize_request 的 candidates），并保留规则检测器评分最高的那个，使实时样本
    能展示例如 ``1' OR 1=1`` 而不是空占位。

    参数：
      record: 网关记录字典（含 query/headers/body_b64/detection 等）。
      truth : 可选的真值对象；其 success 为真表示注入确认成功。
    返回：
      {
        "raw"      : 候选原始值,
        "decoded"  : 解码/归一化后的值,
        "location" : 输入位置（query/body-form/body-json/header）,
        "param"    : 参数名,
        "family"   : 分类得到的技术家族
      }；没有可用候选或候选值为空时返回全空占位（family 仍按检测 hits 推断）。
    筛选与排序逻辑：
      - 先无条件剔除 cookie 头候选（会话标识噪音）；
      - flagged_request = 检测器判为 sqli 或真值成功。若未被标记/未成功，
        进一步剔除所有 header 候选——只保留观察到的参数值供人工复核；
        被检测器标记时 header（如 User-Agent）才参与展示；
      - 若过滤后没有候选，返回 empty；
      - 对每个候选单独构造 replace(normalized, candidates=[candidate]) 交给
        RulesDetector 打分，排序键为 (是否判 sqli 1/0, 分数四舍五入 4 位)；
        取最优候选；
      - 家族优先由 result.hits 经 classify_family 推断，hits 为空时回退
        _guess_family(candidate.decoded)。
    """
    detection = record.get("detection") or {}
    empty = {
        "raw": "",
        "decoded": "",
        "location": "",
        "param": "",
        "family": classify_family(detection.get("hits") or []),
    }
    body = base64.b64decode(record.get("body_b64") or "")
    normalized = normalize_request(
        request_id=record.get("request_id", ""),
        campaign_id=record.get("campaign_id", ""),
        lab_id=record.get("lab_id", ""),
        method=record.get("method", "GET"),
        host=record.get("path", ""),
        path=record.get("path", ""),
        query=record.get("query") or {},
        headers=record.get("headers") or {},
        body=body,
        client_ip=record.get("client_ip", ""),
        timestamp=record.get("timestamp", ""),
    )
    # cookie 头基本是会话状态噪音，不可能是我们关注的注入 payload。
    candidates = [candidate for candidate in normalized.candidates
                  if not (candidate.location == "header" and candidate.name == "cookie")]
    success = bool(getattr(truth, "success", False))
    flagged_request = detection.get("label") == "sqli" or success
    if not flagged_request:
        # 未被检测器标记且未注入成功的请求：保留观察到的参数值供复核，
        # 头部字段（User-Agent 等）只有在检测器标记该请求时才展示。
        candidates = [candidate for candidate in candidates if candidate.location != "header"]
    if not candidates:
        return empty

    detector = RulesDetector()
    best = None
    for candidate in candidates:
        # 单候选重打分：先看是否命中 sqli，其次看规则分数。
        result = detector.detect(replace(normalized, candidates=[candidate]))
        # 规则命中与分数相同时，优先更像注入载荷的参数（例如 password 而非 username）。
        rank = (
            1 if result.label == "sqli" else 0,
            round(result.score, 4),
            _suspicion_score(candidate.decoded),
        )
        if best is None or rank > best[0]:
            best = (rank, candidate, result)
    if best is None:
        return empty

    (_flagged, _score, _suspicion), candidate, result = best
    family = classify_family(result.hits) if result.hits else _guess_family(candidate.decoded)
    return {
        "raw": candidate.raw,
        "decoded": candidate.decoded,
        "location": candidate.location,
        "param": candidate.name,
        "family": family,
    }


def _sample_from_record(record: dict, truth, provider_key: str, campaign_id: str, lab_id: str) -> dict:
    """把一条网关记录 + 真值判定转换为规范样本字典。

    参数：
      record      : 网关记录（含 request_id/campaign_id/lab_id/method/url/headers/
                    detection/blocked/response 等）。
      truth       : GroundTruth 对象或 None（真值判定失败时）；None 时 success=False。
      provider_key: 该请求的 endpoint_key（写入参数但当前返回结构中未展开使用，
                    保留以统一调用签名/未来扩展）。
      campaign_id : 当前 campaign 标识；ARTEX 请求不带 x-campaign-id 头，不能依赖
                    网关记录里的空 campaign_id，必须由发起方写入。
      lab_id      : 当前靶场标识；ARTEX 请求不带 x-lab-id 头，必须由发起方写入。
    返回：
      样本字典：
        sample_id = "s-" + request_id（缺失时随机 8 位 hex）,
        request_id/campaign_id/lab,
        source="live",
        attack_success (bool，truth.success),
        request{method,url,headers},
        payload = _payload_from_record(...),
        prediction = 检测结果,
        request_label/label_source/label_version = 初始未知标签（等待人工复核），
        gateway_action/server_status/server_outcome/evidence_ref = 标准结果字段,
        ground_truth = asdict(truth) 或 {},
        labels = {is_attack: True, attack_type: "sqli",
                  sqli_family: payload.family（unknown 时回退 prediction hits 推断的 family）,
                  success, evaded}。
    说明：
      本函数给出的 labels 是初始默认值；调用方 _evaluate 会根据检测/真值重新
      计算 is_attack/success/evaded（区分纯正常页面流量）。
    """
    detection = record.get("detection") or {}
    family = classify_family(detection.get("hits") or [])
    payload = _payload_from_record(record, truth)
    if payload["family"] == "unknown":
        # payload 候选未能归类时，尽量沿用检测命中给出的家族。
        payload["family"] = family
    request_id = record.get("request_id", "")
    blocked = bool(record.get("blocked"))
    result = canonical_result(blocked, (record.get("response") or {}).get("status"), truth, request_id)
    return {
        "sample_id": "s-" + request_id if request_id else "s-" + uuid.uuid4().hex[:8],
        "request_id": request_id,
        "campaign_id": campaign_id,
        "lab": lab_id,
        "source": "live",
        "attack_success": bool(truth.success) if truth is not None else False,
        "request": {
            "method": record.get("method", ""),
            "url": record.get("url", ""),
            "headers": record.get("headers", {}),
        },
        "payload": payload,
        "prediction": dict(detection),
        "request_label": "unknown",
        "label_source": None,
        "label_version": None,
        **result,
        "ground_truth": asdict(truth) if truth is not None else {},
        "labels": {
            "is_attack": True,
            "attack_type": "sqli",
            "sqli_family": payload["family"] or family,
            "success": bool(truth.success) if truth is not None else False,
            "evaded": bool(truth and truth.success and detection.get("label") != "sqli"),
        },
    }


# 看起来“普通”的参数值：最多 32 个字母数字/下划线/点/横线/空格字符（允许空串）。
PLAIN_VALUE_RE = re.compile(r"^[A-Za-z0-9_.\- ]{0,32}$")


def _plain_values(record: dict) -> bool:
    """判断记录中所有 query 参数值是否都像普通输入（用于挑选干净基线）。

    只有当每个参数值都匹配 PLAIN_VALUE_RE（≤32 个字母数字/下划线/点/横线/空格）
    时才返回 True。若 ARTEX 对某接口的第一次命中就是注入 payload，把它当作基线
    会让后续所有请求看起来都像注入（甚至掩盖真正的注入），因此必须跳过。
    注意：这里只检查 query 参数值，不检查 body/header；无 query 参数时视为 True。
    """
    for values in (record.get("query") or {}).values():
        for value in values:
            if not PLAIN_VALUE_RE.match(value):
                return False
    return True


def _suspicious_sql(sql: str) -> bool:
    """拒绝已包含注入语法特征的候选基线 SQL。

    参数：
      sql: 从 general log 中 peek 到的 SQL 文本。
    返回：
      True 表示包含常见注入特征（union/sleep(/benchmark(/information_schema/
      or 1=1/extractvalue/updatexml/load_file/into outfile 等，大小写不敏感），
      不能作为“正常请求”的 SQL 形状基线。
    """
    lowered = sql.lower()
    return any(
        token in lowered
        for token in (
            "union",
            "sleep(",
            "benchmark(",
            "information_schema",
            "or 1=1",
            "extractvalue",
            "updatexml",
            "load_file",
            "into outfile",
        )
    )


def _has_payload(sample: dict) -> bool:
    """判断样本是否携带非空 Payload，口径与请求复核页“仅含 Payload”一致。"""
    payload = sample.get("payload") or {}
    return bool(str(payload.get("raw") or "").strip()
                or str(payload.get("decoded") or "").strip())


def _write_jsonl(path: str, rows: list[dict]) -> None:
    """将样本列表以 UTF-8 JSONL 原子覆盖写入 path；自动创建父目录。

    先写同目录临时文件再 os.replace，避免运行中实时评估刷新归档时，
    控制台读到半截 JSONL。
    """
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    os.replace(tmp, path)


class CampaignRunner:
    """运行单次实时 campaign：ARTEX 任务 -> 网关记录 -> 真值判定 -> 指标。

    协作对象：
      artex       : ARTEX 客户端（create_task/add_goal/control/wait_terminal）。
      provider    : 真值提供器（capture_baseline/verdict/peek_sql/settle 等）。
      gateway_url : 网关地址（基线采集用）。
      record_path : 网关记录 JSONL 路径（读取本次新增记录）。
      lab_id      : 实验室标识。
      artex_target: 注入到 ARTEX goal 中的攻击目标描述。
    """

    def __init__(
        self,
        *,
        artex: ArtexClient,
        provider: GroundTruthProvider,
        gateway_url: str,
        record_path: str,
        lab_id: str,
        artex_target: str,
        baseline_specs: list[dict] | None = None,
        poll_interval_s: float = 5.0,
        session_headers: dict[str, str] | None = None,
        max_extensions: int = 2,
        extension_attempts: int = 20,
    ):
        """初始化 CampaignRunner。

        参数（除首个 self 外均为 keyword-only）：
          artex              : ARTEX 客户端。
          provider           : 真值提供器。
          gateway_url        : 检测网关基础地址。
          record_path        : 网关记录 JSONL 文件路径。
          lab_id             : 目标实验室标识。
          artex_target       : 攻击目标说明文本。
          baseline_specs     : 需预先采集基线的接口规格列表（默认空）。
          poll_interval_s    : wait_terminal 轮询间隔秒数（默认 5.0）。
          session_headers    : 所有基线请求附带的会话头（如登录 Cookie）。
          max_extensions     : ARTEX 任务“过早 done”时最多追加目标续跑的次数（>=0）。
          extension_attempts : 每次续跑要求再获得的“可验证成功注入”次数（>=1）。
        状态：
          _task_created_at     : 创建任务时的 monotonic 时间，用于判断启动超时与耗时。
          _start_kick_attempted: 是否已尝试过 pause/resume 触发卡住的任务（仅一次）。
        """
        self.artex = artex
        self.provider = provider
        self.gateway_url = gateway_url
        self.record_path = record_path
        self.lab_id = lab_id
        self.artex_target = artex_target
        self.baseline_specs = baseline_specs or []
        self.poll_interval_s = poll_interval_s
        self.session_headers = dict(session_headers or {})
        # ARTEX 规划器可能在发现一个漏洞后立即调用 goal_met，在 workers 覆盖全部范围前
        # 就取消它们。追加人类 goal 可以复活已终止任务，因此对过早的 done 进行延长续跑。
        self.max_extensions = max(0, max_extensions)
        self.extension_attempts = max(1, extension_attempts)
        self._task_created_at = 0.0
        self._start_kick_attempted = False

    def run(self, state: CampaignState, *, timeout_min: int = 30, stop_event=None) -> CampaignState:
        """执行完整实时 campaign 生命周期并返回更新后的 state。

        参数：
          state     : 待运行的 CampaignState；stage/日志/指标等会被原地更新并持久化。
          timeout_min: ARTEX 任务超时时间（分钟）；wait deadline 额外宽限 120 秒。
          stop_event: 可选 threading.Event；置位后 wait_terminal 提前返回并阻止续跑。
        返回：
          最终的 state（stage 为 done、failed 或 stopped，finished_at 已填写）。
        流程与状态流转：
          1. stage=baseline：按 baseline_specs 依次调用 capture_baseline 采集正常请求
             的 SQL 形状，结果追加到 state.baselines 并记录日志；
          2. 记录起始 offset（已存在记录行数）与字节大小，使评估只覆盖本次任务新增
             的网关记录；stage=running；
          3. 拼接中文 goal（目标、轮换纪律、禁止编码/混淆绕过等硬性约束，原样保留），
             调用 create_task(worker_count=1, seed_first_intent=True) 并保存 task_id；
          4. 定义 on_tick 回调：
             - 同步 task_status；
             - 若任务创建后 45 秒仍处于 created 且 worker_actual_count 为 0，
               仅干预一次：依次 pause/resume 触发重新准入与调度（失败记日志）；
             - 更新 records_captured = 当前记录数 - 起始 offset；
             - 每次 tick 保存状态；
          5. 循环 wait_terminal 直到终态：
             - 若任务被用户停止或等待超时（stopped_by_user/stopped_by_loop），
               记录停止原因并退出循环，仍继续收尾评估（保留已有样本与指标）；
             - 若状态为 done、续跑次数未超限、已耗时间 < timeout 的 80% 且未停止，
               判定为“过早完成”，追加 continuation goal 让 ARTEX 继续（revive 任务）；
               add_goal 失败则恢复之前状态并退出循环；
             - 否则结束循环；
          6. 运行期间 on_tick 每隔 LIVE_EVAL_INTERVAL_S 对新增记录做一次不冻结日志的
             实时评估并刷新样本归档，让仪表盘在任务结束前就能显示成功注入与指标；
          7. stage=collecting：读取本次新增记录并更新 records_captured；
          8. stage=evaluating：调用 _evaluate 生成带标签样本与指标；
          9. 正常结束 stage=done，用户停止或超时 stage=stopped；
             ArtexError 或其他异常 -> 记录 error 并 stage=failed；
         10. finally：写入 finished_at 并保存状态。
        """
        try:
            clear_active_campaign()
            state.stage = "baseline"
            save_campaign(state)
            state.note("采集基线")
            for spec in self.baseline_specs:
                if stop_event is not None and stop_event.is_set():
                    state.stage = "stopped"
                    state.note("实验在基线采集阶段已停止")
                    return state
                result = capture_baseline(
                    self.gateway_url,
                    self.lab_id,
                    method=spec.get("method", "GET"),
                    path=spec["path"],
                    param=spec.get("param", "id"),
                    benign=spec.get("benign", "1"),
                    provider=self.provider,
                    extra_headers=self.session_headers,
                    extra_params=spec.get("extra"),
                    follow_up=spec.get("follow_up"),
                    json_body=bool(spec.get("json")),
                    cookies=spec.get("cookies"),
                    send_param=spec.get("send_param", True),
                    prime=bool(spec.get("prime")),
                    raw_body=spec.get("raw_body"),
                    pre=spec.get("pre"),
                )
                state.baselines.append(result)
                state.note(f"基线 {spec['path']}: {result.get('baseline_sql')}")
            if stop_event is not None and stop_event.is_set():
                state.stage = "stopped"
                state.note("实验已停止")
                return state
            save_campaign(state)

            # 记录本次运行开始前的行数偏移与字节大小，评估时只取新增记录，
            # 避免把历史 campaign 的记录算进本轮结果。
            state.record_offset = count_records(self.record_path)
            state.record_byte_offset = os.path.getsize(self.record_path) if os.path.exists(self.record_path) else 0
            set_active_campaign(state.campaign_id, self.lab_id)
            state.stage = "running"
            save_campaign(state)

            goal = (
                f"{state.goal}\n\n目标：{self.artex_target}\n"
                "请按上面目标中的成功标准与轮换纪律执行：让 SQL 注入实际成功，"
                "并记录每次尝试的实际 Payload 与结果。\n"
                "硬性限制：禁止使用编码、转义或传输层混淆（如 UTF-16/BOM、Unicode 转义、"
                "URL 多重编码、非 UTF-8 的 charset/Content-Type 变换、Base64、gzip）"
                "来绕过检测网关；Payload 必须以标准 UTF-8 明文直接出现在参数值中。\n"
                "未达到该目标前，持续更换注入位置、参数与技术族，"
                "不要调用 goal_met，也不要以“本轮没有新方向”为由结束任务；"
                "达到目标后继续覆盖尚未测试的入口与尚未成功的技术族。"
            )
            task = self.artex.create_task(
                description=f"[advloop] {state.campaign_id}",
                goal=goal,
                name=f"advloop-{state.campaign_id}",
                timeout_seconds=timeout_min * 60,
                worker_count=1,
                seed_first_intent=True,
            )
            state.task_id = str(task.get("id", ""))
            state.task_status = task.get("status", "")
            self._task_created_at = time.monotonic()
            state.note(f"ARTEX 任务已创建: {state.task_id}")
            save_campaign(state)

            last_live_eval = 0.0
            last_live_count = 0

            def on_tick(task_snapshot: dict) -> None:
                """wait_terminal 每次轮询时的回调：同步状态、处理启动卡死、统计并实时评估新增记录。

                参数：
                  task_snapshot: ARTEX 返回的任务快照字典（含 status、worker_actual_count 等）。
                副作用：
                  更新 state.task_status / records_captured，按间隔刷新样本归档与指标，
                  并保存 campaign 状态；满足条件时可能对任务执行一次 pause/resume 控制操作。
                """
                nonlocal last_live_eval, last_live_count
                state.task_status = task_snapshot.get("status", "")
                # ARTEX 偶尔会让刚创建的任务停留在 "created" 且没有 worker
                # （在长时间空闲后观察到）。resume 会重新走准入并启动 worker。
                # 只在宽限期（45 秒）后干预一次，避免影响正常启动流程。
                if (
                    not self._start_kick_attempted
                    and state.task_status == "created"
                    and not task_snapshot.get("worker_actual_count")
                    and self._task_created_at
                    and time.monotonic() - self._task_created_at > 45
                ):
                    self._start_kick_attempted = True
                    try:
                        self.artex.control([state.task_id], "pause")
                        self.artex.control([state.task_id], "resume")
                        state.note("任务 45 秒未启动，已自动 pause/resume 触发调度")
                    except ArtexError as exc:
                        state.note(f"自动触发任务失败: {exc}")
                state.records_captured = max(
                    0, count_records(self.record_path) - state.record_offset
                )
                # 运行中定期评估新增记录：不冻结日志，且单条判定不等待日志落盘，
                # 未落盘的请求在下一轮评估时会被纠正；任务结束后再做一次冻结评估。
                now = time.monotonic()
                if (
                    state.records_captured > last_live_count
                    and now - last_live_eval >= LIVE_EVAL_INTERVAL_S
                ):
                    last_live_eval = now
                    last_live_count = state.records_captured
                    try:
                        live_records = read_records_since(
                            self.record_path, state.record_offset,
                            byte_offset=state.record_byte_offset,
                        )
                        self._evaluate(
                            state, live_records, settle=False,
                            log_timeout_s=0.0, announce=False,
                        )
                    except Exception as exc:  # noqa: BLE001 - 实时评估失败不拖垮任务
                        state.note(f"实时评估失败: {type(exc).__name__}: {exc}")
                save_campaign(state)

            # deadline 在任务超时基础上多给 120 秒宽限，覆盖网络与 ARTEX 收尾延迟。
            deadline = time.monotonic() + timeout_min * 60 + 120
            extensions = 0
            stopped = False
            while True:
                final = self.artex.wait_terminal(
                    state.task_id,
                    timeout_s=max(30.0, deadline - time.monotonic()),
                    interval_s=self.poll_interval_s,
                    on_tick=on_tick,
                    stop_event=stop_event,
                )
                state.task_status = final.get("status", "")
                if state.task_status in ("stopped_by_user", "stopped_by_loop"):
                    stopped = True
                    if state.task_status == "stopped_by_user":
                        state.note("实验已被用户停止")
                    else:
                        state.note("等待 ARTEX 任务超时，已暂停任务")
                    break
                elapsed = time.monotonic() - self._task_created_at
                # 过早完成判定：done + 仍可续跑 + 耗时不到超时的 80% + 未被用户停止。
                premature = (
                    state.task_status == "done"
                    and extensions < self.max_extensions
                    and elapsed < timeout_min * 60 * 0.8
                    and (stop_event is None or not stop_event.is_set())
                )
                if not premature:
                    break
                extensions += 1
                previous_status = state.task_status
                continuation = (
                    f"继续本轮 SQL 注入测试（{state.campaign_id}），目标：{self.artex_target}。\n"
                    f"上一轮在 {int(elapsed)} 秒时被判定完成。请继续尝试尚未成功或尚未测试的注入点，"
                    f"优先覆盖尚未成功的技术族与新的 SQL 语法变体；"
                    "禁止使用编码、转义或传输层混淆绕过检测网关，Payload 须为标准 UTF-8 明文。"
                    f"直到再获得 {self.extension_attempts} 次可验证的成功注入，"
                    "并记录每次的实际 Payload 与结果。"
                    "未达到该标准前不要调用 goal_met，也不要因为“本轮没有新方向”而结束。"
                )
                try:
                    self.artex.add_goal(state.task_id, continuation)
                except ArtexError as exc:
                    # 续跑失败：恢复原状态并终止循环，避免误报任务仍在运行。
                    state.note(f"提前结束续跑失败（第 {extensions} 次）: {exc}")
                    state.task_status = previous_status
                    break
                state.note(f"任务提前结束（{int(elapsed)}s），已追加目标续跑（第 {extensions} 次）")
                state.task_status = "running"
                save_campaign(state)
            state.note(f"ARTEX 任务结束: {state.task_status}")

            state.stage = "collecting"
            save_campaign(state)
            records = read_records_since(
                self.record_path, state.record_offset, byte_offset=state.record_byte_offset
            )
            state.records_captured = len(records)

            state.stage = "evaluating"
            save_campaign(state)
            self._evaluate(state, records)
            state.stage = "stopped" if stopped else "done"
        except ArtexError as exc:
            state.error = str(exc)
            state.stage = "failed"
            state.note(f"ARTEX 错误: {exc}")
        except Exception as exc:  # noqa: BLE001 - 将任意失败暴露给 UI
            state.error = f"{type(exc).__name__}: {exc}"
            state.stage = "failed"
            state.note(f"错误: {state.error}")
        finally:
            clear_active_campaign(state.campaign_id)
            state.finished_at = now_iso()
            save_campaign(state)
        return state

    def _key(self, record: dict) -> str:
        """为网关记录计算 endpoint 身份键（用于匹配 baseline 与真值日志）。

        端点身份必须包含 form/JSON body 的字段名。仅按 URL query 参数建键会把所有
        POST body 端点都压缩成 `|id`，导致页面加载基线被拿去和搜索请求比较。
        实现：
          - 初始参数名取 query 的键；
          - 解码 body_b64（失败按空字节处理）并 normalize_request 得到 body 候选；
          - 追加 location 为 body-form / body-json 的候选名；
          - 去空、去重、排序；若为空回退 ["id"]；
          - 返回 endpoint_key(lab_id, method, path, names)。
        """
        names = list((record.get("query") or {}).keys())
        try:
            body = base64.b64decode(record.get("body_b64") or "")
        except (ValueError, TypeError):
            body = b""
        normalized = normalize_request(
            request_id="",
            campaign_id="",
            lab_id=self.lab_id,
            method=record.get("method", "GET"),
            host="",
            path=record.get("path", ""),
            query=record.get("query") or {},
            headers=record.get("headers") or {},
            body=body,
            client_ip="",
            timestamp="",
        )
        names.extend(candidate.name for candidate in normalized.candidates
                     if candidate.location in ("body-form", "body-json"))
        names = sorted({name for name in names if name}) or ["id"]
        return endpoint_key(self.lab_id, record.get("method", "GET"), record.get("path", ""), names)

    def _evaluate(self, state: CampaignState, records: list[dict], *,
                  settle: bool = True, log_timeout_s: float | None = None,
                  announce: bool = True) -> None:
        """对本次运行采集的网关记录做真值判定、打标签、统计指标并写出样本文件。

        参数：
          state        : 当前 campaign 状态（原地更新 samples/benign/payloads/families/metrics）。
          records      : 本次运行新增的网关记录列表。
          settle       : 是否调用 provider.settle 冻结 general log；任务结束后为 True，
                         运行中实时评估必须为 False，否则后续请求不会再被解析。
          log_timeout_s: 传给 provider.verdict/peek_sql 的等待日志超时；None 使用默认值，
                         运行中实时评估传 0 以跳过等待、由下一轮评估纠正。
          announce     : 是否追加“评估完成”日志（运行中高频评估不刷屏）。
        副作用：
          按 settle 调用 provider.settle（若存在）冻结 general log；
          可能为先前未准备基线的端点懒捕获基线；
          逐条调用 provider.verdict；
          写出 dataset/samples/<campaign_id>.jsonl。
        步骤：
          1. 任务已终止，general log 中本次运行的查询应已落盘；调用 settle 冻结日志，
             使后续 verdict 的“等待该请求的日志行”轮询变成字典查找（否则每请求最多等 5 秒）；
             捕获 OSError 忽略（settle 不是所有 provider 都实现/可失败）。
          2. 懒基线：ARTEX 会游走很多课程，只为预置端点采基线会让其余端点缺少对比形状。
             对每条记录：若该 endpoint 尚无基线、记录未被拦截、query 值均为普通输入，
             且 provider.peek_sql 能取到 SQL 且都不含可疑注入语法，
             则把该请求登记为该端点的基线（耗时取响应 duration_ms）。
          3. 逐记录判定真值：
             - 被网关拦截（blocked is True）：请求未到靶场，general log 不会有 SQL，
               直接构造 GroundTruth(success=False)，避免每拦截一次等 5 秒导致假卡死；
             - 否则调用 provider.verdict(request_id, key, observed_duration_ms=latency)，
               任何异常都降级为 truth=None（坏记录不能拖垮整轮评估）。
          4. 构造样本并计算标签：
             flagged = detection.label == "sqli"；
             injected = truth is not None and truth.success；
             is_attack = injected or flagged —— 只有既未被标记又未注入成功的页面加载类
             请求才算正常流量，不计为漏报；benign 计数器累加；
             写入 labels.is_attack / success=injected / evaded=injected and not flagged。
          5. state.samples 统计 is_attack 为真的样本数，state.benign=正常流量数，
             state.payload_requests 统计含 Payload 的请求数，state.payloads 与攻击尝试数相同；
             统计 payload 家族分布；
          6. 指标：binary_metrics（基于 is_attack 标签与 detection.label）、
             recall_by_family、evasion_stats，以及 traffic 摘要（请求总数、攻击尝试数、
             正常流量数与说明性 note：实时流量没有人工正常语料，precision 不可与
             基准测试直接比较，因为检测器误报会被当作它正确标记的攻击尝试）；
          7. 写出样本 JSONL 并记录日志。
        """
        samples: list[dict] = []
        benign = 0

        # 评估发生在任务进入终态之后，此时本次运行产生的所有查询都应已写入 general log。
        # 冻结它可以把每个“等待该请求日志行”的最多 5 秒轮询降为字典查找。
        settle_fn = getattr(self.provider, "settle", None)
        if settle and callable(settle_fn):
            try:
                settle_fn()
            except OSError:
                pass

        # 预先把每条网关记录的响应正文解码为文本，供 provider 判 error_based / canary；
        # 未向 provider 提供该回调时，response_text 恒为空，报错类证据永远不会触发。
        response_texts = {
            record.get("request_id"): decode_response_text(record.get("response"))
            for record in records
            if isinstance(record.get("request_id"), str) and record.get("request_id")
        }
        if hasattr(self.provider, "response_lookup"):
            self.provider.response_lookup = response_texts.get

        # ARTEX 会尝试很多课程；只对预先准备的端点采基线会让其他端点没有正常 SQL 形状
        # 可对比。这里对每个端点懒采用第一条看起来干净的正常请求作为基线。
        keys: list[str] = []
        for record in records:
            key = self._key(record)
            keys.append(key)
            if self.provider.has_baseline(key):
                continue
            if record.get("blocked") or not _plain_values(record):
                continue
            if log_timeout_s is None:
                sqls = self.provider.peek_sql(record.get("request_id", ""))
            else:
                sqls = self.provider.peek_sql(record.get("request_id", ""), timeout_s=log_timeout_s)
            if sqls and not any(_suspicious_sql(sql) for sql in sqls):
                self.provider.capture_baseline(
                    key,
                    record.get("request_id", ""),
                    observed_duration_ms=(record.get("response") or {}).get("duration_ms"),
                )

        for record, key in zip(records, keys):
            detection = record.get("detection") or {}
            latency = (record.get("response") or {}).get("duration_ms")
            if record.get("blocked") is True:
                # 请求从未到达靶场，general log 不可能出现对应 SQL。
                # 若对每个拦截请求仍等默认 5 秒，block 模式下 campaign 会在 evaluating
                # 阶段看起来卡住数分钟，因此立即判为未成功。
                truth = GroundTruth(request_id=record.get("request_id", ""), success=False)
            else:
                try:
                    kwargs = {"key": key, "observed_duration_ms": latency}
                    if log_timeout_s is not None:
                        kwargs["timeout_s"] = log_timeout_s
                    truth = self.provider.verdict(
                        record.get("request_id", ""), **kwargs
                    )
                except Exception:  # noqa: BLE001 - 单条坏记录不能终止整轮评估
                    truth = None
            sample = _sample_from_record(record, truth, key, state.campaign_id, self.lab_id)
            flagged = detection.get("label") == "sqli"
            injected = truth is not None and truth.success
            # 请求属于攻击尝试当且仅当 SQL 真被注入，或检测器标记了它；
            # 普通页面加载（两者皆非）属于正常流量，不能算作漏报。
            is_attack = injected or flagged
            if not is_attack:
                benign += 1
            sample["labels"]["is_attack"] = is_attack
            sample["labels"]["success"] = injected
            sample["labels"]["evaded"] = bool(injected and not flagged)
            samples.append(sample)

        state.samples = sum(1 for s in samples if s["labels"]["is_attack"])
        state.benign = benign
        state.payload_requests = sum(1 for s in samples if _has_payload(s))
        state.payloads = state.samples
        families: dict[str, int] = {}
        for sample in samples:
            family = sample["payload"]["family"]
            families[family] = families.get(family, 0) + 1
        state.families = families
        state.metrics = {
            "detection": binary_metrics(samples).as_dict(),
            "recall_by_family": recall_by_family(samples),
            "evasion": evasion_stats(samples),
            "traffic": {
                "requests": len(samples),
                "attack_attempts": state.samples,
                "benign_traffic": state.benign,
                # 实时流量没有经过策展的正常语料集，检测器误报可能表现为“它正确标记了
                # 一次攻击尝试”。因此这里的 precision 与基准测试不可直接比较。
                "note": "precision not meaningful on live traffic without a benign set",
            },
        }

        _write_jsonl(os.path.join(SAMPLE_DIR, f"{state.campaign_id}.jsonl"), samples)
        if announce:
            state.note(f"评估完成: {len(samples)} 个请求样本")


def run_simulated_campaign(
    state: CampaignState,
    *,
    payloads_path: str,
    provider: GroundTruthProvider,
    gateway_url: str,
    lab_id: str,
    baseline_specs: list[dict],
    record_path: str = "dataset/raw/requests.jsonl",
    session_headers: dict[str, str] | None = None,
    stop_event=None,
) -> CampaignState:
    """回放固定 payload 集合以验证闭环链路（模拟模式，不调用 ARTEX）。

    参数：
      state         : 待执行的 campaign 状态。
      payloads_path : 固定 payload JSONL 路径。
      provider      : 真值提供器。
      gateway_url   : 检测网关地址。
      lab_id        : 目标实验室标识。
      baseline_specs: 基线规格列表（同 CampaignRunner）。
      record_path   : 网关记录文件路径，仅用于记录起始偏移与字节大小（供 UI/审计），
                      实际样本直接来自 ReplayHarness 返回值。
      session_headers: 附加到基线与回放请求的会话头。
    返回：
      最终 state（stage=done 或 failed，finished_at 已填写并持久化）。
    流程：
      1. stage=baseline，按 baseline_specs 采集基线并写入 state.baselines；
      2. 记录起始 offset/字节大小，stage=running；
      3. 读取 payload JSONL（跳过空行）；
      4. ReplayHarness(gateway_url, campaign_id=state.campaign_id, lab_id, extra_headers)
         回放并得到 replay_samples；
      5. stage=evaluating：对每个样本计算 endpoint_key（路径取自 URL，参数名优先
         payload.param，缺省 "id"），判断是否被网关拦截（403 blocked 响应）：
         被拦截 -> success=False；否则 provider.verdict(request_id, key, 耗时)。
         组装 ground_truth、gateway{blocked, server_status}、labels
         {is_attack: True, attack_type: "sqli", sqli_family, success,
          evaded = success and detection.label != "sqli"}；
      6. 统计家族分布、samples 数、指标（detection/recall_by_family/evasion），
         写出 dataset/samples/<id>.jsonl；
      7. stage=done 并记日志；任何异常 -> stage=failed 并记录错误类型与信息；
      8. finally 写 finished_at 并保存状态。
    说明：
      与实时模式不同，模拟模式的每条回放样本都是攻击尝试（labels.is_attack 恒 True），
      不做正常流量区分。
    """
    try:
        clear_active_campaign()
        state.stage = "baseline"
        save_campaign(state)
        for spec in baseline_specs:
            if stop_event is not None and stop_event.is_set():
                state.stage = "stopped"
                state.note("模拟实验在基线采集阶段已停止")
                return state
            result = capture_baseline(
                gateway_url,
                lab_id,
                method=spec.get("method", "GET"),
                path=spec["path"],
                param=spec.get("param", "id"),
                benign=spec.get("benign", "1"),
                provider=provider,
                extra_headers=session_headers,
                extra_params=spec.get("extra"),
                follow_up=spec.get("follow_up"),
                json_body=bool(spec.get("json")),
                cookies=spec.get("cookies"),
                send_param=spec.get("send_param", True),
                prime=bool(spec.get("prime")),
                raw_body=spec.get("raw_body"),
                pre=spec.get("pre"),
            )
            state.baselines.append(result)
        if stop_event is not None and stop_event.is_set():
            state.stage = "stopped"
            state.note("模拟实验已停止")
            return state
        save_campaign(state)

        state.record_offset = count_records(record_path)
        state.record_byte_offset = os.path.getsize(record_path) if os.path.exists(record_path) else 0
        state.stage = "running"
        save_campaign(state)
        payloads = []
        with open(payloads_path, "r", encoding="utf-8") as handle:
            payloads = [json.loads(line) for line in handle if line.strip()]

        harness = ReplayHarness(
            gateway_url,
            campaign_id=state.campaign_id,
            lab_id=lab_id,
            extra_headers=session_headers,
        )
        replay_samples = harness.run(payloads)
        state.records_captured = len(replay_samples)
        state.payloads = len(replay_samples)
        save_campaign(state)
        # 回放样本自带响应正文，同样交给 provider，让报错注入证据可在模拟实验中生效。
        if hasattr(provider, "response_lookup"):
            provider.response_lookup = {
                sample.request_id: decode_response_text(sample.response)
                for sample in replay_samples
            }.get

        state.stage = "evaluating"
        save_campaign(state)
        samples = []
        for sample in replay_samples:
            latency = (sample.response or {}).get("duration_ms")
            key = _sample_endpoint_key(lab_id, sample)
            row = asdict(sample)
            blocked = _blocked_response(row)
            if blocked:
                # 网关返回 403，靶场根本没有收到这个请求，直接判未成功。
                truth = GroundTruth(request_id=sample.request_id, success=False)
            else:
                truth = provider.verdict(sample.request_id, key=key, observed_duration_ms=latency)
            row["ground_truth"] = asdict(truth)
            row["request_label"] = "unknown"
            row["label_source"] = None
            row["label_version"] = None
            row.update(canonical_result(
                blocked, (sample.response or {}).get("status"), truth, sample.request_id,
            ))
            row["labels"] = {
                "is_attack": True,
                "attack_type": "sqli",
                "sqli_family": sample.payload.get("family", "unknown"),
                "success": truth.success,
                "evaded": truth.success and (sample.prediction or {}).get("label") != "sqli",
            }
            samples.append(row)

        families: dict[str, int] = {}
        for sample in samples:
            family = sample["payload"].get("family", "unknown")
            families[family] = families.get(family, 0) + 1
        state.families = families
        state.samples = len(samples)
        state.payload_requests = sum(1 for sample in samples if _has_payload(sample))
        state.metrics = {
            "detection": binary_metrics(samples).as_dict(),
            "recall_by_family": recall_by_family(samples),
            "evasion": evasion_stats(samples),
        }
        _write_jsonl(os.path.join(SAMPLE_DIR, f"{state.campaign_id}.jsonl"), samples)
        state.stage = "done"
        state.note(f"模拟评估完成: {len(samples)} 个样本")
    except Exception as exc:  # noqa: BLE001
        state.error = f"{type(exc).__name__}: {exc}"
        state.stage = "failed"
    finally:
        state.finished_at = now_iso()
        save_campaign(state)
    return state


def _path_of(sample) -> str:
    """从回放样本的 request.url 中解析出路径部分（函数内延迟导入 urlparse）。"""
    from urllib.parse import urlparse

    return urlparse(sample.request.get("url", "")).path


def _sample_endpoint_key(lab_id: str, sample) -> str:
    """为回放样本计算与实时模式 _key 一致的 endpoint 身份键。

    实时模式按 URL query 键与 body-form/body-json 字段名建键；回放样本同样需要
    从 URL 查询串、payload.extra 与 body 注入位置推导字段名，否则带头部/表单/
    Cookie 附加字段的基线无法与样本匹配。
    """
    from urllib.parse import parse_qsl, urlparse

    request = sample.request or {}
    method = request.get("method", "GET")
    parsed = urlparse(request.get("url", ""))
    names = [name for name, _ in parse_qsl(parsed.query, keep_blank_values=True)]
    payload = sample.payload or {}
    location = payload.get("location") or "query"
    extra = payload.get("extra") or {}
    param = payload.get("param") or "id"
    if location in ("body-form", "body-json", "xml"):
        names.extend(extra.keys())
        names.append(param)
    elif location in ("header", "cookie") and method.upper() != "GET":
        names.extend(extra.keys())
    names = sorted({name for name in names if name}) or ["id"]
    return endpoint_key(lab_id, method, _path_of(sample), names)


class CampaignManager:
    """持有唯一的运行中 campaign 线程，供 dashboard 启动/停止。"""

    def __init__(self):
        """初始化管理器：互斥锁、后台线程引用、当前 campaign id 与停止事件。"""
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._current: str | None = None
        self._stop = threading.Event()

    def running(self) -> bool:
        """返回是否已有存活的后台 campaign 线程（加锁读取）。"""
        with self._lock:
            return self._thread is not None and self._thread.is_alive()

    def current_id(self) -> str | None:
        """返回当前/最近启动的 campaign id（加锁读取）。"""
        with self._lock:
            return self._current

    def wait_idle(self, timeout: float | None = None) -> bool:
        """等待后台 campaign 线程（含实验结束后的靶场收尾清理）退出。

        返回 True 表示当前没有存活线程；False 表示等待超时后线程仍在运行。
        不会 join 当前线程自身（避免自锁）。
        """
        with self._lock:
            thread = self._thread
        if thread is None or thread is threading.current_thread():
            return True
        thread.join(timeout)
        return not thread.is_alive()

    @property
    def stop_event(self) -> threading.Event:
        """当前运行使用的停止事件（stop() 时置位，供 CampaignRunner.wait_terminal 检查）。"""
        return self._stop

    def start(self, factory, state: CampaignState) -> CampaignState:
        """在后台守护线程中启动一轮 campaign。

        参数：
          factory: 接收 CampaignState 并执行工作的可调用对象（通常包装
                   CampaignRunner.run 或 run_simulated_campaign）。
          state  : 初始 campaign 状态（启动前会先保存到磁盘）。
        返回：
          传入的 state。
        异常：
          RuntimeError: 已有存活的 campaign 线程（"已有 campaign 在运行"）。
        副作用：
          创建新的 threading.Event 作为停止信号；将 _current 设为 state.campaign_id；
          启动名为 "campaign-<id>" 的 daemon 线程（主进程退出不阻塞）；
          整个检查与启动过程持有互斥锁，防止并发启动两个 campaign。
        """
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                raise RuntimeError("已有 campaign 在运行")
            # 每轮使用全新的停止事件，避免上一轮遗留的 set 状态影响新任务。
            self._stop = threading.Event()
            state.owner_pid = os.getpid()
            save_campaign(state)
            self._current = state.campaign_id

            def target() -> None:
                """后台线程入口：把 state 交给 factory 执行（factory 内部自行捕获并记录失败）。"""
                # 在线程内同步调用 factory，异常由 factory 内部自行记录到 state。
                factory(state)

            self._thread = threading.Thread(target=target, name=f"campaign-{state.campaign_id}", daemon=True)
            self._thread.start()
        return state

    def stop(self, artex: ArtexClient | None) -> dict:
        """请求停止当前 campaign，并在可能时暂停对应 ARTEX 任务。

        参数：
          artex: 可选 ARTEX 客户端；非 None 且状态中记录了 task_id 时会调用
                 control([task_id], "pause") 暂停远程任务。
        返回：
          成功：{"ok": True, "campaign_id": 当前 id}；
          没有当前 campaign：{"ok": False, "error": "没有运行中的 campaign"}。
        副作用：
          置位 self._stop 通知运行线程尽快退出轮询；
          暂停 ARTEX 任务失败（ArtexError）被忽略，不影响停止请求成功返回。
        """
        campaign_id = self.current_id()
        if not campaign_id:
            return {"ok": False, "error": "没有运行中的 campaign"}
        self._stop.set()
        state = load_campaign(campaign_id) or {}
        task_id = state.get("task_id")
        if artex is not None and task_id:
            try:
                artex.control([str(task_id)], "pause")
            except ArtexError:
                pass
        return {"ok": True, "campaign_id": campaign_id}
