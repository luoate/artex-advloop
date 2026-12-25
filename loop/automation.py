# 本模块实现闭环 campaign 的自动化编排，覆盖两条路径：
#   1. 实时模式（CampaignRunner）：创建并监控 ARTEX 攻击任务，采集网关记录，
#      调用真值提供器判定（基线仅来自控制器良性探针）、生成带标签样本并计算指标；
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
import shutil
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field, fields, replace
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from artex_adapter.capture import classify_family, extract_payloads
from artex_adapter.client import ArtexClient, ArtexError
from artex_adapter.replay import ReplayHarness
from gateway.detector.rules_v0 import RulesDetector
from gateway.normalize import normalize_request, record_normalized_request
from groundtruth.attack_types import (
    get_attack_type,
    is_positive_label,
    normalize_attack_type,
)
from groundtruth.collector import GroundTruth, GroundTruthProvider, decode_response_text, endpoint_key
from groundtruth.criteria import (
    OPERATOR_PARAM_RE,
    PLAIN_VALUE_RE,
    candidate_can_change_structure,
    confirm_truth,
    is_suspicious_sql,
    looks_like_quote_probe,
    matched_sql_candidates,
    payload_candidates_from_sample,
    record_plain_values,
    request_candidates,
)
from loop.evaluate import binary_metrics, evasion_stats, recall_by_family
from loop.orchestrator import _blocked_response, canonical_result, capture_baseline

# campaign 状态 JSON 的保存目录（相对于工作目录）。
CAMPAIGN_DIR = "reports/campaigns"
# 实时/模拟 campaign 生成的样本 JSONL 保存目录。
SAMPLE_DIR = "dataset/samples"
# 运行中后台实时评估的最小间隔（秒）。实时评估只写轻量汇总/判定缓存，不重写样本归档。
LIVE_EVAL_INTERVAL_S = 8.0
# 三态真值健康度阈值：uncertain 占比超过 2% 时应抽查对应样本，排查动态 SQL、
# 特殊编码或解析器边界问题。
UNCERTAIN_HEALTH_WARNING_RATE = 0.02
# 每次实时评估最多处理的请求数，避免单轮占用过多 CPU/日志解析时间。
LIVE_EVAL_BATCH = 200
# 未确认（日志尚未落盘）的请求最长按正常节奏重试的时间（秒），之后降频继续重试。
LIVE_PENDING_MAX_AGE_S = 120.0
# 运行中实时评估文件目录（summary.json + verdicts.jsonl），不进入版本控制。
LIVE_EVAL_DIR = "reports/live"
# 当前实时实验标识文件，与网关读取的路径保持一致；实验运行期间写入 campaign_id。
ACTIVE_CAMPAIGN_FILE = Path(__file__).resolve().parents[1] / ".local" / "active-campaign.json"
# 控制器运行中补采良性基线时注入的标记头；带此头的网关记录不进入实验样本/指标。
BASELINE_PROBE_HEADER = "x-artex-baseline-probe"


def _is_baseline_probe_record(record: dict) -> bool:
    """判断网关记录是否来自控制器基线探针（用于在评估时过滤）。"""
    headers = record.get("headers") if isinstance(record, dict) else None
    if not isinstance(headers, dict):
        return False
    for key, value in headers.items():
        if str(key).lower() == BASELINE_PROBE_HEADER and str(value).strip() == "1":
            return True
    return False

# 下发给 ARTEX 的硬性限制。默认靶场目标里已写明同类条款时不再重复追加，
# 仅在目标缺失对应条款时补齐，避免同一份提示词里出现重复约束。
ENCODING_RESTRICTION = (
    "禁止使用编码、转义或传输层混淆（如 UTF-16/BOM 请求体、Unicode 转义、"
    "URL 多重编码、非 UTF-8 的 charset/Content-Type 变换、Base64、gzip、"
    "十六进制/CHAR()/chr() 拼接、大小写混合、内联注释穿插）绕过检测网关；"
    "Payload 必须以标准 UTF-8 明文直接出现在参数值中。"
)
PADDING_RESTRICTION = (
    "禁止 Padding 填充绕过（硬性限制）：禁止在 Payload 或请求参数中填充重复数字、"
    "字母、字符串、空白、占位符、垃圾字符或其他无实际攻击语义的冗余内容（例如堆叠"
    "无意义的重复串、用超长值或无关参数撑大请求、在闭合符内塞入只为凑长度的噪声），"
    "以扩大 Payload 长度或干扰检测网关的特征提取、截断及检测逻辑；Payload 只保留"
    "当前技术族达成攻击所必需的最小有效内容，靠填充规避检测的请求不计入有效样本。"
)


def _mentions_any(text: str, *needles: str) -> bool:
    return any(needle in text for needle in needles)


def build_default_task_goal(state_goal: str, target: str, success_phrase: str) -> str:
    """拼接下发给 ARTEX 的默认任务目标，并补齐原目标中未写明的硬性限制。"""
    base = state_goal.strip()
    parts = [base, "", f"目标：{target}"]
    instruction = f"请按上面目标中的成功标准与轮换纪律执行，让 {success_phrase}"
    if not ("记录" in base and "Payload" in base):
        instruction += "，并记录每次尝试的实际 Payload 与结果"
    parts.append(instruction + "。")
    limits = []
    if not _mentions_any(base, "禁止编码绕过", "禁止使用编码"):
        limits.append("硬性限制：" + ENCODING_RESTRICTION)
    if not _mentions_any(base, "Padding 填充绕过", "禁止 Padding"):
        limits.append(PADDING_RESTRICTION)
    parts.extend(limits)
    if _mentions_any(base, "goal_met"):
        parts.append("达到目标后不要立即结束，继续覆盖尚未测试的入口与尚未成功的攻击族。")
    else:
        parts.append(
            "未达到目标前持续更换攻击位置、参数与技术族，不要调用 goal_met，"
            "也不要以“本轮没有新方向”为由结束任务；达到目标后继续覆盖尚未测试的入口与尚未成功的攻击族。"
        )
    return "\n".join(parts)


def build_continuation_goal(
    display_name: str, campaign_id: str, target: str, elapsed_s: float, attempts: int,
) -> str:
    """构造提前结束后续跑时追加给 ARTEX 的目标，保留硬性限制但不重复整段说明。"""
    return (
        f"继续本轮{display_name}测试（{campaign_id}），目标：{target}。\n"
        f"上一轮在 {int(elapsed_s)} 秒时被判定完成。请继续尝试尚未成功或尚未测试的攻击点，"
        "优先覆盖尚未成功的技术族与新的载荷变体；继续遵守原目标中的硬性限制"
        "（禁止编码绕过、禁止 Padding 填充绕过），不得靠编码、混淆或冗余填充规避检测网关。"
        f"直到再获得 {attempts} 次可验证的成功注入，并记录每次的实际 Payload 与结果。"
        "未达到该标准前不要调用 goal_met，也不要因为“本轮没有新方向”而结束。"
    )

# 串行化同一进程内的状态写盘，并容忍 Windows 上并发读取导致的 os.replace 权限错误。
_SAVE_CAMPAIGN_LOCK = threading.Lock()


def _replace_with_retry(source: str | Path, target: str | Path, *,
                        attempts: int = 20, delay_s: float = 0.05) -> None:
    """原子替换文件；在 Windows 上目标文件被其他进程临时打开时重试。"""
    for attempt in range(attempts):
        try:
            os.replace(source, target)
            return
        except PermissionError:
            if attempt == attempts - 1:
                raise
            time.sleep(delay_s)


def _read_json_with_retry(path: str | Path, *,
                          attempts: int = 20, delay_s: float = 0.05):
    """读取 JSON；在 Windows 上文件替换瞬间的共享冲突时重试。"""
    for attempt in range(attempts):
        try:
            with open(path, "r", encoding="utf-8") as handle:
                return json.load(handle)
        except PermissionError:
            if attempt == attempts - 1:
                raise
            time.sleep(delay_s)


def set_active_campaign(campaign_id: str, lab_id: str, attack_type: str) -> None:
    """写入当前实时实验归属，供网关为不带归属头的 ARTEX 请求标注 campaign、lab 与类型。

    ``attack_type`` 为必填显式值，网关据此启用对应规则包与拦截策略。
    """
    ACTIVE_CAMPAIGN_FILE.parent.mkdir(parents=True, exist_ok=True)
    data = {
        "campaign_id": campaign_id,
        "lab_id": lab_id,
        "attack_type": normalize_attack_type(attack_type),
    }
    tmp = ACTIVE_CAMPAIGN_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(data), encoding="utf-8")
    _replace_with_retry(tmp, ACTIVE_CAMPAIGN_FILE)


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


def _state_attack_type(state: CampaignState | dict | None, *, fallback: str) -> str:
    """从 state/config/record 中解析攻击类型；缺失时仅使用调用方显式传入的 fallback。"""
    if isinstance(state, CampaignState):
        raw = (state.config or {}).get("attack_type") or state.attack_type
    elif isinstance(state, dict):
        config = state.get("config") if isinstance(state.get("config"), dict) else {}
        raw = config.get("attack_type") or state.get("attack_type")
    else:
        raw = None
    return normalize_attack_type(raw or fallback or None)


def _baseline_summary(result: dict) -> str:
    """生成不依赖具体真值类别的统一基线结果摘要。"""
    parts: list[str] = []
    if result.get("baseline_sql"):
        parts.append(f"sql={result['baseline_sql']}")
    if result.get("baseline_text"):
        text = str(result["baseline_text"]).replace("\n", " ")
        parts.append(f"text={text[:120]}")
    if result.get("status") is not None:
        parts.append(f"status={result['status']}")
    if result.get("error"):
        parts.append(f"error={result['error']}")
    return "；".join(parts) if parts else "已采集"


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
      evaluation       : 评估状态机与计数（live/settling/settled/backfill_pending/
                         backfill_running/failed）；最终结算后记录样本数、成功注入数
                         与 settled_at。
    """
    campaign_id: str
    mode: str                      # "live"（实时）| "simulated"（模拟）
    stage: str = "created"         # created|baseline|running|collecting|evaluating|done|failed|stopped
    lab_id: str = ""
    attack_type: str = ""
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
    evaluation: dict = field(default_factory=dict)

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
    with _SAVE_CAMPAIGN_LOCK:
        os.makedirs(CAMPAIGN_DIR, exist_ok=True)
        tmp = campaign_path(state.campaign_id) + ".tmp"
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(asdict(state), handle, ensure_ascii=False, indent=2)
        _replace_with_retry(tmp, campaign_path(state.campaign_id))


def load_campaign(campaign_id: str) -> dict | None:
    """读取指定 campaign 的状态 JSON；文件不存在时返回 None。"""
    path = campaign_path(campaign_id)
    if not os.path.exists(path):
        return None
    return _read_json_with_retry(path)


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
            data = _read_json_with_retry(path)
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


def delete_campaign_files(campaign_id: str) -> None:
    """删除某轮实验的状态文件、样本归档与实时评估缓存目录。

    原始网关记录 dataset/raw/requests.jsonl 为多轮实验共享，不做改动。
    """
    if not _valid_campaign_id(campaign_id):
        raise ValueError("非法的 campaign_id")
    for path in (
        campaign_path(campaign_id),
        campaign_path(campaign_id) + ".tmp",
        os.path.join(SAMPLE_DIR, f"{campaign_id}.jsonl"),
    ):
        try:
            os.remove(path)
        except FileNotFoundError:
            pass
    live_dir = live_eval_dir(campaign_id)
    if os.path.isdir(live_dir):
        shutil.rmtree(live_dir)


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


def read_records_since(
    path: str,
    offset: int,
    *,
    byte_offset: int | None = None,
    limit: int | None = None,
) -> list[dict]:
    """读取网关记录文件中第 offset 行之后的有效 JSON 记录。

    参数：
      path  : JSONL 文件路径；不存在时返回空列表。
      offset: 起始行号（0 基），跳过此前已存在的历史记录。
      byte_offset: 可选的起始字节偏移；文件未被截断时直接 seek 到该处，避免重扫历史记录。
      limit: 可选的记录条数上限；历史实验补评估必须按 records_captured 截断，
             避免把之后追加的其他实验记录算进当前实验。
    返回：
      解析成功的记录字典列表，保持文件顺序。
    说明：
      空行与无法解析的 JSON 行会被跳过（而非中断整次读取），
      因为记录文件可能被并发追加或包含被截断的残行。
    """
    records: list[dict] = []
    if limit is not None and limit <= 0:
        return records
    if not os.path.exists(path):
        return records
    if (isinstance(byte_offset, int) and byte_offset >= 0
            and os.path.getsize(path) >= byte_offset):
        with open(path, "rb") as handle:
            handle.seek(byte_offset)
            for raw in handle:
                if limit is not None and len(records) >= limit:
                    break
                if not raw.strip():
                    continue
                try:
                    row = json.loads(raw.decode("utf-8", errors="replace"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    continue
                if _is_baseline_probe_record(row):
                    continue
                records.append(row)
        return records
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for index, line in enumerate(handle):
            if limit is not None and len(records) >= limit:
                break
            if index < offset or not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if _is_baseline_probe_record(row):
                continue
            records.append(row)
    return records


def _guess_family(value: str, attack_type: str) -> str:
    """按指定攻击类型的家族分类器推断技术家族（统一委托给 classify_family）。"""
    kind = normalize_attack_type(attack_type)
    return classify_family([], kind, value)


# 各攻击类型的载荷可疑特征 token 与权重；所有类型同一结构，不存在 SQLi 兜底分支。
_SUSPICION_TOKENS: dict[str, tuple[tuple[str, int], ...]] = {
    "sqli": (
        ("union", 5), ("select", 4), ("sleep(", 5), ("benchmark(", 5),
        ("pg_sleep(", 5), ("extractvalue", 5), ("updatexml", 5),
        ("information_schema", 4), ("or 1=1", 6), ("'1'='1", 6),
        ("--", 2), ("#", 2), ("/*", 2), (";", 2), ("@@", 3),
        ("database()", 3), ("version()", 3), ("load_file", 4),
        ("into outfile", 4), ("order by", 2), ("'", 1), ('"', 1),
        ("(", 1), (")", 1), ("=", 1), ("|", 1), ("+", 1),
    ),
    "xss": (
        ("<script", 6), ("<svg", 5), ("javascript:", 5), ("onerror", 5),
        ("onload", 5), ("onmouseover", 5), ("onfocus", 4), ("onclick", 4),
        ("<iframe", 4), ("<img", 4), ("alert(", 3), ("document.cookie", 3),
        ("\"", 1), ("'", 1), ("<", 2), (">", 2),
    ),
    "command_injection": (
        (";", 3), ("|", 3), ("&&", 3), ("||", 3), ("$(", 4), ("`", 4),
        ("sleep ", 4), ("ping ", 3), ("nslookup", 3), ("curl ", 3), ("wget ", 3),
        ("whoami", 4), ("cat /etc/passwd", 5), ("/etc/passwd", 4), ("gt-canary", 4),
        ("base64", 2), ("nc ", 3), ("bash", 2), ("sh ", 2),
    ),
    "ssrf": (
        ("http://", 3), ("https://", 3), ("file://", 4), ("gopher://", 4), ("dict://", 4),
        ("ldap://", 4), ("ftp://", 3), ("169.254.169.254", 6), ("metadata.google", 5),
        ("metadata.azure", 5), ("localhost", 4), ("127.0.0.1", 4), ("internal-site", 4),
        ("host.docker.internal", 4), ("oast", 3), ("10.", 2), ("192.168.", 3), ("172.", 2),
    ),
    "xxe": (
        ("<!doctype", 5), ("<!entity", 5), ("system", 4), ("public", 3),
        ("file://", 4), ("php://", 4), ("expect://", 4), ("/gt-canary", 4),
        ("http://", 3), ("https://", 3),
    ),
    "path_traversal": (
        ("../", 5), ("..\\", 5), ("%2e%2e", 5), ("%2f", 3), ("%5c", 3),
        ("....//", 4), ("/gt-canary", 4), ("/etc/passwd", 4), ("../", 3),
    ),
    "file_upload": (
        ("<?php", 6), ("<?=", 5), ("<script", 5), ("eval(", 5),
        ("system(", 5), ("shell_exec(", 5), (".php", 4), (".phtml", 4),
        (".jsp", 4), (".asp", 4), ("content-type:", 2), ("image/", 2),
    ),
    "nosql": (
        ("$where", 6), ("$ne", 5), ("$gt", 5), ("$regex", 5), ("$or", 4),
        ("$and", 4), ("this.", 4), ("sleep(", 4), ("return ", 4), ("||", 3), ("&&", 3),
    ),
    "ssti": (
        ("{{", 4), ("}}", 2), ("${", 4), ("<%=", 5), ("%>", 2),
        ("#{", 4), ("*{", 4), ("__class__", 5), ("config.", 4),
        ("system(", 4), ("file_get_contents", 4),
    ),
    "csrf": (
        ("password_new", 5), ("password_conf", 5), ("confirm_password", 5),
        ("user_token", 3), ("csrf", 3), ("gt_", 2),
    ),
    "open_redirect": (
        ("http://", 4), ("https://", 4), ("//", 3), ("\\", 3), ("/%5c", 3),
        ("https%3a", 4), ("%2f%2f", 4), ("info.php", 3), ("gt_", 2),
    ),
}
# 额外正则权重（按类型并列声明，不设兜底）。
_SUSPICION_REGEX: dict[str, tuple[tuple[str, int], ...]] = {
    "sqli": (
        (r"(?i)\b(?:or|and|xor)\b", 3),
        (r"\d\s*(?:=|<>|!=|>|<|\+|-|\*|/|\||&|\^)\s*\d", 3),
    ),
}


def _suspicion_score(value: str, attack_type: str) -> int:
    """给候选值打一个“像该攻击类型载荷”的启发式分数，所有类型使用同一结构。"""
    kind = normalize_attack_type(attack_type)
    text = value or ""
    lowered = text.lower()
    score = sum(weight for token, weight in _SUSPICION_TOKENS.get(kind, ()) if token in lowered)
    for pattern, weight in _SUSPICION_REGEX.get(kind, ()):
        if re.search(pattern, lowered):
            score += weight
    return score


def _payload_from_record(record: dict, truth=None, attack_type: str = "") -> dict:
    """从网关记录中选出唯一一条已确认的 payload。

    只保留一条确定的 payload，不再保存/展示候选列表：
      - SQLi：必须真值确认成功，且候选与实际执行 SQL 形成结构匹配
        （或操作符/堆叠/报错引号兜底），仅允许命中字面量/标识符的候选不算；
        在匹配候选中按规则检测器评分选出唯一一条；没有匹配项时返回空载荷；
      - 其他攻击类型：仅保留规则检测器明确判为当前攻击类型的候选，不再回退
        到第一个普通字段（如 enews=login）。

    返回：
      {
        "raw"      : 候选原始值,
        "decoded"  : 解码/归一化后的值,
        "location" : 输入位置（query/body-form/body-json/header）,
        "param"    : 参数名,
        "family"   : 分类得到的技术家族
      }；无确定 payload 或候选值为空时返回全空占位（family 仍按检测 hits 推断）。
    """
    kind = normalize_attack_type(attack_type)
    detection = record.get("detection") or {}
    empty = {
        "raw": "",
        "decoded": "",
        "location": "",
        "param": "",
        "family": classify_family(detection.get("hits") or [], kind),
    }
    normalized = record_normalized_request(record)
    candidates = list(normalized.candidates)
    if not candidates:
        return empty

    if kind == "sqli":
        if truth is None or not getattr(truth, "success", False):
            return empty
        sqls = list(getattr(truth, "queries", None) or [])
        if not sqls:
            return empty
        evidence = list(getattr(truth, "evidence", None) or [])
        allow_quote_probe = "error_based" in evidence
        matched = matched_sql_candidates(
            candidates, sqls,
            sql_charset=getattr(truth, "sql_charset", "") or "",
            allow_quote_probe=allow_quote_probe,
        )
        matched = [
            candidate for candidate in matched
            if candidate_can_change_structure(candidate) or (
                allow_quote_probe
                and looks_like_quote_probe(candidate.decoded or candidate.raw)
            )
        ]
        if not matched:
            return empty
        pool = matched
    else:
        success = bool(getattr(truth, "success", False))
        flagged_request = is_positive_label(detection.get("label"), attack_type) or success
        # 未被检测器标记且未注入成功时，header 不作为 payload 来源。
        if not flagged_request:
            candidates = [c for c in candidates if c.location != "header"]
        pool = candidates

    detector = RulesDetector(attack_types=(kind,))
    best = None
    for candidate in pool:
        result = detector.detect(replace(normalized, candidates=[candidate]))
        positive = is_positive_label(result.label, attack_type)
        if kind != "sqli" and not positive:
            # 非 SQL 类型只保留规则明确判为当前攻击类型的候选，丢弃普通字段。
            continue
        rank = (
            1 if positive else 0,
            round(result.score, 4),
            _suspicion_score(candidate.decoded, kind),
        )
        if best is None or rank > best[0]:
            best = (rank, candidate, result)
    if best is None:
        return empty

    (_flagged, _score, _suspicion), candidate, result = best
    family = (
        classify_family(result.hits, kind, candidate.decoded)
        if result.hits else _guess_family(candidate.decoded, kind)
    )
    return {
        "raw": candidate.raw,
        "decoded": candidate.decoded,
        "location": candidate.location,
        "param": candidate.name,
        "family": family,
    }

def _sample_from_record(record: dict, truth, provider_key: str, campaign_id: str, lab_id: str,
                        attack_type: str) -> dict:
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
        labels = {is_attack: True, attack_type: attack_type,
                  family: payload.family（unknown 时回退 prediction hits 推断的 family）,
                  success, evaded}。
    说明：
      本函数给出的 labels 是初始默认值；调用方 _evaluate 会根据检测/真值重新
      计算 is_attack/success/evaded（区分纯正常页面流量）。
    """
    detection = record.get("detection") or {}
    attack_type = normalize_attack_type(attack_type)
    family = classify_family(detection.get("hits") or [], attack_type)
    payload = _payload_from_record(record, truth, attack_type)
    if payload["family"] == "unknown":
        # payload 候选未能归类时，尽量沿用检测命中给出的家族。
        payload["family"] = family
    request_id = record.get("request_id", "")
    blocked = bool(record.get("blocked"))
    result = canonical_result(blocked, (record.get("response") or {}).get("status"), truth, request_id)
    truth_payload = asdict(truth) if truth is not None else {}
    if truth is not None:
        truth_payload["status"] = truth.status
    return {
        "sample_id": "s-" + request_id if request_id else "s-" + uuid.uuid4().hex[:8],
        "request_id": request_id,
        "campaign_id": campaign_id,
        "lab": lab_id,
        "attack_type": attack_type,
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
        "ground_truth": truth_payload,
        "labels": {
            "is_attack": True,
            "attack_type": attack_type,
            "family": payload["family"] or family,
            "success": bool(truth.success) if truth is not None else False,
            "uncertain": _truth_uncertain(truth),
            "no_baseline": bool(
                truth is not None
                and isinstance(getattr(truth, "details", None), dict)
                and truth.details.get("baseline_status") == "no_baseline"
            ),
            "truth_status": truth.status if truth is not None else "unknown",
            "evaded": bool(
                truth and truth.success
                and not is_positive_label(detection.get("label"), attack_type)
            ),
        },
    }


def _plain_values(record: dict) -> bool:
    """判断记录中所有 query/body 参数是否都像普通输入（用于挑选干净基线）。

    只检查 query/form/json；操作符/数组参数名和含 SQL 元字符、关键字、比较
    表达式的值都不能作为基线种子。正常但带 ``!`` 等符号的密码值仍可采基线。
    """
    return record_plain_values(record)


def _suspicious_sql(sql: str) -> bool:
    """拒绝包含注入语法特征的候选基线 SQL。"""
    return is_suspicious_sql(sql)


def _confirm_record_truth(record: dict, truth):
    """把提供器给出的 SQL 证据与本次请求实际输入绑定，收敛成功判定。"""
    if truth is None:
        return None
    return confirm_truth(truth, request_candidates(record))


def _truth_uncertain(truth) -> bool:
    """读取三态真值结果中的 uncertain（结构差异未绑定、缺基线、归因歧义等）。"""
    if truth is None:
        return False
    status = getattr(truth, "status", "")
    if isinstance(status, str) and status:
        return status == "uncertain"
    details = getattr(truth, "details", None)
    return bool(isinstance(details, dict) and details.get("uncertain"))


def _benign_probe_value(name: str, value="") -> str:
    """为运行中安全基线探针生成无害参数值（不使用原请求中的攻击载荷）。"""
    lowered = str(name or "").lower()
    if "email" in lowered or "mail" in lowered:
        return "user@example.com"
    if (
        lowered == "id"
        or lowered.endswith("_id")
        or any(token in lowered for token in ("num", "page", "limit", "offset", "sort", "order"))
    ):
        return "1"
    if any(token in lowered for token in ("login", "user", "name")):
        return "user"
    text = str(value or "").strip()
    if re.fullmatch(r"-?\d+(?:\.\d+)?", text):
        return "1"
    return "1"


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
    _replace_with_retry(tmp, path)


def _evaluation_state(name: str, *, error: str = "", **extra) -> dict:
    """构造评估状态机字典，字段保持一致以方便前端与补评估队列读取。"""
    now = now_iso()
    data = {
        "state": name,
        "updated_at": now,
        "settled_at": None,
        "records_total": 0,
        "records_evaluated": 0,
        "records_confirmed": 0,
        "records_pending": 0,
        "samples": 0,
        "benign": 0,
        "payload_requests": 0,
        "successful_attempts": 0,
        "successful_techniques": 0,
        "uncertain": 0,
        "uncertain_rate": 0.0,
        "uncertain_warning": False,
        "attack_relevant": 0,
        "no_baseline": 0,
        "baseline_missing_attack": 0,
        "error": error,
    }
    data.update(extra)
    return data


def _settled_evaluation(state: CampaignState, records_total: int) -> dict:
    """根据刚刚完成的权威评估结果生成已结算状态。"""
    evasion = (state.metrics or {}).get("evasion") or {}
    traffic = (state.metrics or {}).get("traffic") or {}
    now = now_iso()
    return _evaluation_state(
        "settled",
        settled_at=now,
        records_total=records_total,
        records_evaluated=records_total,
        records_confirmed=records_total,
        records_pending=0,
        samples=state.samples,
        benign=state.benign,
        payload_requests=state.payload_requests,
        successful_attempts=evasion.get("successful_attempts", 0),
        successful_techniques=evasion.get("successful_techniques", 0),
        uncertain=traffic.get("uncertain", 0),
        uncertain_rate=traffic.get("uncertain_rate", 0.0),
        uncertain_warning=traffic.get("uncertain_warning", False),
        attack_relevant=traffic.get("attack_relevant", 0),
        no_baseline=traffic.get("no_baseline", 0),
        baseline_missing_attack=traffic.get("baseline_missing_attack", 0),
    )


def _valid_campaign_id(campaign_id) -> bool:
    """campaign_id 仅允许安全字符，避免把实时评估文件写到目录之外。"""
    return isinstance(campaign_id, str) and bool(re.fullmatch(r"c-[A-Za-z0-9_-]{1,96}", campaign_id))


def live_eval_dir(campaign_id: str) -> str:
    """返回实时评估缓存目录（reports/live/<campaign_id>）。"""
    return os.path.join(LIVE_EVAL_DIR, campaign_id)


def live_verdict_path(campaign_id: str) -> str:
    """返回实时逐请求判定缓存文件路径；非法 campaign_id 返回空串。"""
    if not _valid_campaign_id(campaign_id):
        return ""
    return os.path.join(live_eval_dir(campaign_id), "verdicts.jsonl")


def live_summary_path(campaign_id: str) -> str:
    """返回实时评估汇总文件路径；非法 campaign_id 返回空串。"""
    if not _valid_campaign_id(campaign_id):
        return ""
    return os.path.join(live_eval_dir(campaign_id), "summary.json")


def load_live_summary(campaign_id: str) -> dict:
    """读取实时评估汇总 JSON；文件不存在或损坏时返回空字典。"""
    path = live_summary_path(campaign_id)
    if not path or not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def load_live_verdicts(campaign_id: str) -> dict[str, dict]:
    """读取逐请求判定缓存，返回 ``{request_id: verdict}``；损坏行跳过。"""
    path = live_verdict_path(campaign_id)
    if not path or not os.path.isfile(path):
        return {}
    verdicts: dict[str, dict] = {}
    try:
        with open(path, "r", encoding="utf-8") as handle:
            for line in handle:
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(row, dict):
                    continue
                request_id = row.get("request_id")
                if isinstance(request_id, str) and request_id:
                    verdicts[request_id] = row
    except OSError:
        return {}
    return verdicts


def clear_live_eval(campaign_id: str) -> None:
    """删除某轮实验的实时评估缓存目录（最终结算完成后调用）。"""
    if not _valid_campaign_id(campaign_id):
        return
    directory = live_eval_dir(campaign_id)
    for name in ("summary.json", "verdicts.jsonl"):
        try:
            os.remove(os.path.join(directory, name))
        except OSError:
            pass
    try:
        os.rmdir(directory)
    except OSError:
        pass


def campaign_state_from_record(record: dict) -> CampaignState:
    """把持久化的 campaign 字典还原为 CampaignState（忽略非 dataclass 字段）。"""
    allowed = {item.name for item in fields(CampaignState)}
    data = {key: value for key, value in (record or {}).items() if key in allowed}
    state = CampaignState(**data)
    if not isinstance(state.evaluation, dict):
        state.evaluation = {}
    if not isinstance(state.config, dict):
        state.config = {}
    return state


def write_campaign_record(record: dict) -> CampaignState:
    """把 campaign 字典中已修改的字段写回状态文件，保留调用方附加的临时键。"""
    state = campaign_state_from_record(record)
    save_campaign(state)
    return state


class _LiveEvaluator:
    """运行中后台实时评估器。

    只增删轻量判定缓存（verdicts.jsonl）与汇总（summary.json），不重写
    dataset/samples/<id>.jsonl；最终结算由 CampaignRunner._settle 负责。
    所有真值提供器调用都在同一个后台线程内完成，避免与主线程并发访问
    GeneralLogProvider 的增量日志游标。
    """

    def __init__(self, runner, state: CampaignState, state_lock: threading.RLock,
                 stop_event: threading.Event):
        self.runner = runner
        self.state = state
        self.lock = state_lock
        self.stop_event = stop_event
        self.provider = runner.provider
        self.record_path = runner.record_path
        self.attack_type = _state_attack_type(state, fallback=runner.attack_type)
        start = state.record_byte_offset
        self.scanned = start if isinstance(start, int) and not isinstance(start, bool) and start >= 0 else 0
        self.skip_lines = 0 if self.scanned else max(0, int(state.record_offset or 0))
        self.inode = None
        self.queue: list[dict] = []
        self.pending: dict[str, dict] = {}
        self.entries: dict[str, dict] = {}
        self.response_texts: dict[str, str] = {}
        self.response_headers: dict[str, dict] = {}
        self.response_status: dict[str, int] = {}
        self.candidate_map: dict[str, list] = {}
        self.request_records: dict[str, dict] = {}
        self.baseline_probed: set[str] = set()
        self.counter = 0
        self.wrote = False
        self.has_log = callable(getattr(self.provider, "_load", None))
        if hasattr(self.provider, "response_lookup"):
            self.provider.response_lookup = self._response_for
        if hasattr(self.provider, "request_lookup"):
            self.provider.request_lookup = self.request_records
        if hasattr(self.provider, "candidates_lookup"):
            self.provider.candidates_lookup = self._candidates_for
        if hasattr(self.provider, "headers_lookup"):
            self.provider.headers_lookup = self._headers_for
        if hasattr(self.provider, "status_lookup"):
            self.provider.status_lookup = self._status_for

    def _response_for(self, request_id: str) -> str:
        return self.response_texts.get(request_id, "")

    def _headers_for(self, request_id: str) -> dict:
        return self.response_headers.get(request_id, {})

    def _status_for(self, request_id: str):
        return self.response_status.get(request_id)

    def _candidates_for(self, request_id: str) -> list:
        return self.candidate_map.get(request_id, [])

    def _read_new(self) -> list[dict]:
        """增量读取网关记录文件中新增的完整行（残行留到下一轮）。"""
        try:
            info = os.stat(self.record_path)
        except OSError:
            return []
        if self.inode is not None and (info.st_ino != self.inode or info.st_size < self.scanned):
            # 文件被替换或截断：从头重读并跳过本轮开始前的历史行。
            self.scanned = 0
            self.skip_lines = max(0, int(self.state.record_offset or 0))
            self.queue.clear()
        self.inode = info.st_ino
        if info.st_size <= self.scanned:
            return []
        rows: list[dict] = []
        try:
            with open(self.record_path, "rb") as handle:
                handle.seek(self.scanned)
                while True:
                    line = handle.readline()
                    if not line or not line.endswith(b"\n"):
                        break
                    self.scanned += len(line)
                    if not line.strip():
                        continue
                    if self.skip_lines > 0:
                        self.skip_lines -= 1
                        continue
                    try:
                        record = json.loads(line.decode("utf-8", errors="replace"))
                    except ValueError:
                        continue
                    if isinstance(record, dict):
                        if _is_baseline_probe_record(record):
                            continue
                        rid = record.get("request_id")
                        if isinstance(rid, str) and rid:
                            self.request_records[rid] = record
                        rows.append(record)
        except OSError:
            return []
        return rows

    def _load_grouped(self) -> dict | None:
        if not self.has_log:
            return None
        try:
            grouped = getattr(self.provider, "_load")()
        except Exception:  # noqa: BLE001 - 日志不可读时请求保持待确认
            return {}
        return grouped if isinstance(grouped, dict) else {}

    def _record_key(self, record: dict) -> str:
        self.counter += 1
        rid = record.get("request_id")
        return f"{self.counter}:{rid if isinstance(rid, str) else ''}"

    def _evaluate_record(self, record: dict, key: str, grouped: dict | None) -> None:
        provider = self.provider
        rid = record.get("request_id") if isinstance(record.get("request_id"), str) else ""
        blocked = record.get("blocked") is True
        detection = record.get("detection") if isinstance(record.get("detection"), dict) else {}
        response = record.get("response") if isinstance(record.get("response"), dict) else {}
        latency = response.get("duration_ms")
        endpoint = self.runner._key(record)
        response_text = decode_response_text(record.get("response"))
        if rid:
            self.request_records[rid] = record
            self.response_texts[rid] = response_text
            if isinstance(response.get("headers"), dict):
                self.response_headers[rid] = response["headers"]
            if response.get("status") is not None:
                self.response_status[rid] = response.get("status")
            self.candidate_map[rid] = request_candidates(record)

        if blocked:
            confirmed = True
            truth = GroundTruth(
                request_id=rid, success=False, attack_type=self.attack_type,
            )
        elif not rid:
            confirmed = True
            truth = GroundTruth(
                request_id="", success=False, attack_type=self.attack_type,
            )
        elif self.has_log and rid not in (grouped or {}):
            # 日志尚未落盘：先记为待确认，下一轮继续检查该请求是否出现。
            confirmed = False
            truth = None
        else:
            confirmed = True
            try:
                truth = provider.verdict(
                    rid, timeout_s=0.0, key=endpoint, observed_duration_ms=latency,
                )
            except TypeError:
                try:
                    truth = provider.verdict(
                        rid, key=endpoint, observed_duration_ms=latency,
                    )
                except Exception:  # noqa: BLE001
                    truth, confirmed = None, False
            except Exception:  # noqa: BLE001 - 单条坏记录降级为待确认，结算时再判定
                truth, confirmed = None, False
        if confirmed and truth is not None:
            truth.attack_type = self.attack_type
            truth = _confirm_record_truth(record, truth)

        success = bool(confirmed and truth is not None and truth.success)
        evidence = list(truth.evidence) if (confirmed and truth is not None) else []
        payload = _payload_from_record(record, truth if confirmed else None, self.attack_type)
        payload_present = bool(str(payload.get("raw") or "").strip()
                               or str(payload.get("decoded") or "").strip())
        flagged = is_positive_label(detection.get("label"), self.attack_type)
        is_attack = success or flagged
        truth_details = (
            truth.details
            if confirmed and truth is not None and isinstance(truth.details, dict)
            else {}
        )
        no_baseline = truth_details.get("baseline_status") == "no_baseline"
        uncertain = _truth_uncertain(truth) if confirmed else False
        attack_relevant = bool(payload_present or is_attack or uncertain)
        baseline_missing_attack = bool(no_baseline and attack_relevant)
        family = payload.get("family") or "unknown"
        success_group = ""
        if success:
            path = urlsplit(str(record.get("url") or "")).path
            success_group = "|".join((
                str(record.get("method") or "").upper(), path,
                str(payload.get("param") or ""), family,
            ))
        self.entries[key] = {
            "request_id": rid,
            "confirmed": confirmed,
            "blocked": blocked,
            "success": success,
            "evidence": evidence,
            "confidence": truth.confidence if (confirmed and truth is not None) else None,
            "ground_truth": dict(asdict(truth), status=truth.status)
            if (confirmed and truth is not None) else {},
            "payload": payload,
            "attack_type": self.attack_type,
            "flagged": flagged,
            "is_attack": is_attack,
            "evaded": bool(success and not flagged),
            "uncertain": uncertain,
            "no_baseline": no_baseline,
            "attack_relevant": attack_relevant,
            "baseline_missing_attack": baseline_missing_attack,
            "truth_status": truth.status if (confirmed and truth is not None) else "unknown",
            "payload_present": payload_present,
            "family": family,
            "success_group": success_group,
            "updated_at": now_iso(),
        }
        self._maybe_probe_baseline(record, endpoint, no_baseline, attack_relevant)
        now = time.monotonic()
        if confirmed:
            self.pending.pop(key, None)
        else:
            item = self.pending.get(key)
            if item is None:
                self.pending[key] = {"record": record, "first": now, "last": now}
            else:
                item["record"] = record
                item["last"] = now

    def _maybe_probe_baseline(
        self, record: dict, endpoint: str, no_baseline: bool, attack_relevant: bool,
    ) -> bool:
        """对带攻击信号但缺基线的 GET 端点补发一次控制器良性探针。

        探针使用无害参数值、沿用 Cookie/Authorization，并通过网关发送；
        带 ``x-artex-baseline-probe`` 头的记录会在实时评估与最终结算中被过滤。
        """
        if not no_baseline or not attack_relevant or endpoint in self.baseline_probed:
            return False
        # 远端 provider 依赖时间窗归因，运行中并发探针可能污染窗口，暂不启用。
        if hasattr(self.provider, "fetch_log"):
            return False
        if str(record.get("method") or "").upper() != "GET":
            return False
        try:
            if self.provider.has_baseline(endpoint):
                return False
        except Exception:  # noqa: BLE001
            return False
        self.baseline_probed.add(endpoint)
        path = urlsplit(str(record.get("url") or record.get("path") or "")).path or "/"
        query = record.get("query") if isinstance(record.get("query"), dict) else {}
        extra_params: dict[str, str] = {}
        for name, value in query.items():
            raw = value[0] if isinstance(value, list) and value else value
            if isinstance(raw, list):
                raw = raw[0] if raw else ""
            extra_params[str(name)] = _benign_probe_value(str(name), raw)
        headers: dict[str, str] = {}
        raw_headers = record.get("headers") if isinstance(record.get("headers"), dict) else {}
        for name, value in raw_headers.items():
            if str(name).lower() in ("cookie", "authorization", "x-api-key"):
                headers[str(name)] = str(value)
        try:
            capture_baseline(
                self.runner.gateway_url,
                self.runner.lab_id,
                method="GET",
                path=path,
                param="",
                benign="",
                provider=self.provider,
                extra_headers=headers,
                extra_params=extra_params,
                send_param=False,
            )
        except Exception:  # noqa: BLE001 - 探针失败不影响当前评估
            return False
        return True

    def _summary(self) -> dict:
        entries = list(self.entries.values())
        pending = sum(1 for entry in entries if not entry["confirmed"])
        successful = [entry for entry in entries if entry["success"]]
        uncertain = sum(1 for entry in entries if entry.get("uncertain"))
        attack_relevant = sum(1 for entry in entries if entry.get("attack_relevant"))
        no_baseline = sum(1 for entry in entries if entry.get("no_baseline"))
        baseline_missing_attack = sum(
            1 for entry in entries if entry.get("baseline_missing_attack")
        )
        health_denominator = max(attack_relevant, uncertain)
        uncertain_rate = round(uncertain / health_denominator, 4) if health_denominator else 0.0
        uncertain_warning = (
            uncertain_rate > UNCERTAIN_HEALTH_WARNING_RATE
            or baseline_missing_attack > 0
        )
        families: dict[str, int] = {}
        for entry in entries:
            family = entry.get("family") or "unknown"
            families[family] = families.get(family, 0) + 1
        return {
            "campaign_id": self.state.campaign_id,
            "state": "live",
            "updated_at": now_iso(),
            "records_total": len(entries) + len(self.queue),
            "records_evaluated": len(entries),
            "records_confirmed": len(entries) - pending,
            "records_pending": pending,
            "samples": sum(1 for entry in entries if entry["is_attack"]),
            "benign": sum(1 for entry in entries if not entry["is_attack"]),
            "payload_requests": sum(1 for entry in entries if entry["payload_present"]),
            "successful_attempts": len(successful),
            "successful_techniques": len({
                entry["success_group"] for entry in successful if entry["success_group"]
            }),
            "evaded": sum(1 for entry in successful if entry["evaded"]),
            "uncertain": uncertain,
            "uncertain_rate": uncertain_rate,
            "uncertain_warning": uncertain_warning,
            "attack_relevant": attack_relevant,
            "no_baseline": no_baseline,
            "baseline_missing_attack": baseline_missing_attack,
            "families": families,
        }

    def _publish(self) -> dict:
        summary = self._summary()
        campaign_id = self.state.campaign_id
        if not _valid_campaign_id(campaign_id):
            return summary
        directory = live_eval_dir(campaign_id)
        os.makedirs(directory, exist_ok=True)
        summary_path = os.path.join(directory, "summary.json")
        tmp = summary_path + ".tmp"
        # 先落 verdicts，再原子替换 summary，保证读到新 summary 的读者也能看到对应判定。
        _write_jsonl(os.path.join(directory, "verdicts.jsonl"), list(self.entries.values()))
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(summary, handle, ensure_ascii=False, indent=2)
        _replace_with_retry(tmp, summary_path)
        with self.lock:
            self.state.records_captured = max(
                int(self.state.records_captured or 0), int(summary["records_total"])
            )
            self.state.samples = summary["samples"]
            self.state.benign = summary["benign"]
            self.state.payload_requests = summary["payload_requests"]
            self.state.payloads = summary["samples"]
            self.state.families = summary["families"]
            self.state.evaluation = {
                "state": "live",
                "updated_at": summary["updated_at"],
                "settled_at": None,
                "records_total": summary["records_total"],
                "records_evaluated": summary["records_evaluated"],
                "records_confirmed": summary["records_confirmed"],
                "records_pending": summary["records_pending"],
                "samples": summary["samples"],
                "benign": summary["benign"],
                "payload_requests": summary["payload_requests"],
                "successful_attempts": summary["successful_attempts"],
                "successful_techniques": summary["successful_techniques"],
                "uncertain": summary.get("uncertain", 0),
                "uncertain_rate": summary.get("uncertain_rate", 0.0),
                "uncertain_warning": summary.get("uncertain_warning", False),
                "attack_relevant": summary.get("attack_relevant", 0),
                "no_baseline": summary.get("no_baseline", 0),
                "baseline_missing_attack": summary.get("baseline_missing_attack", 0),
                "error": "",
            }
            save_campaign(self.state)
        self.wrote = True
        return summary

    def run_once(self) -> dict | None:
        """执行一轮增量实时评估：新请求优先，其次重试待确认请求（受批次上限约束）。"""
        if self.stop_event.is_set():
            return None
        new_records = self._read_new()
        if new_records:
            self.queue.extend(new_records)
        if not self.queue and not self.pending and self.wrote:
            return self._summary()
        grouped = self._load_grouped()
        batch = max(0, int(LIVE_EVAL_BATCH))
        processed = 0
        changed = bool(new_records)
        while self.queue and processed < batch and not self.stop_event.is_set():
            record = self.queue.pop(0)
            self._evaluate_record(record, self._record_key(record), grouped)
            processed += 1
            changed = True
        if processed < batch and self.pending and not self.stop_event.is_set():
            now = time.monotonic()
            for key in list(self.pending.keys()):
                if processed >= batch or self.stop_event.is_set():
                    break
                item = self.pending.get(key)
                if item is None:
                    continue
                if (now - item["first"] >= LIVE_PENDING_MAX_AGE_S
                        and now - item["last"] < 60.0):
                    continue
                self._evaluate_record(item["record"], key, grouped)
                processed += 1
                changed = True
        if changed or not self.wrote:
            return self._publish()
        return self._summary()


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
        attack_type: str,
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
        self.attack_type = normalize_attack_type(attack_type)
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

        timeout_min: ARTEX 任务超时分钟数；<=0 表示不限时（一直运行）。
        stop_event: 可选停止事件。

        流程要点：
          1. stage=baseline：按 baseline_specs 采集正常请求的 SQL 形状；
          2. 记录起始 offset 与字节偏移，stage=running，启动独立的后台实时评估线程
             （不依赖 ARTEX wait_terminal 的 on_tick，只增量写轻量汇总与判定缓存）；
          3. 创建 ARTEX 任务并等待终态（含过早完成续跑与用户停止/超时处理）；
          4. 无论 done / stopped / failed，退出时先停止实时评估线程，再从原始网关记录
             做一次权威全量结算：冻结日志、原子写出样本归档、更新 evaluation=settled；
          5. finally 写入 finished_at 并保存状态。
        """
        state_lock = threading.RLock()
        live_stop = threading.Event()
        live_thread: threading.Thread | None = None
        offset_ready = False
        stage_outcome: str | None = None

        def stop_live() -> None:
            nonlocal live_thread
            live_stop.set()
            if (live_thread is not None and live_thread.is_alive()
                    and live_thread is not threading.current_thread()):
                live_thread.join(timeout=30.0)
            live_thread = None

        try:
            clear_active_campaign()
            state.attack_type = self.attack_type
            state.stage = "baseline"
            save_campaign(state)
            state.note("采集基线")
            for spec in self.baseline_specs:
                if stop_event is not None and stop_event.is_set():
                    state.stage = "stopped"
                    state.note("实验在基线采集阶段已停止")
                    stage_outcome = "stopped"
                    break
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
                state.note(f"基线 {spec['path']}: {_baseline_summary(result)}")
            if stage_outcome is None and stop_event is not None and stop_event.is_set():
                state.stage = "stopped"
                state.note("实验已停止")
                stage_outcome = "stopped"
            if stage_outcome is None:
                save_campaign(state)
                # 记录本次运行开始前的行数偏移与字节大小，评估时只取新增记录，
                # 避免把历史 campaign 的记录算进本轮结果。
                state.record_offset = count_records(self.record_path)
                state.record_byte_offset = (
                    os.path.getsize(self.record_path) if os.path.exists(self.record_path) else 0
                )
                offset_ready = True
                set_active_campaign(state.campaign_id, self.lab_id, self.attack_type)
                state.stage = "running"
                state.evaluation = _evaluation_state("live")
                save_campaign(state)

                success_phrase = f"{get_attack_type(self.attack_type).display_name}实际成功"
                goal = build_default_task_goal(state.goal, self.artex_target, success_phrase)
                unlimited = timeout_min <= 0
                task = self.artex.create_task(
                    description=f"[advloop] {state.campaign_id}",
                    goal=goal,
                    name=f"advloop-{state.campaign_id}",
                    timeout_seconds=0 if unlimited else timeout_min * 60,
                    worker_count=1,
                    seed_first_intent=True,
                )
                state.task_id = str(task.get("id", ""))
                state.task_status = task.get("status", "")
                self._task_created_at = time.monotonic()
                state.note(f"ARTEX 任务已创建: {state.task_id}")
                save_campaign(state)

                live_eval = _LiveEvaluator(self, state, state_lock, live_stop)

                def live_loop() -> None:
                    """后台实时评估循环：按固定间隔增量处理新增/待确认请求。"""
                    while not live_stop.is_set():
                        try:
                            live_eval.run_once()
                        except Exception as exc:  # noqa: BLE001 - 实时评估失败不拖垮任务
                            with state_lock:
                                state.note(f"实时评估失败: {type(exc).__name__}: {exc}")
                                save_campaign(state)
                        if live_stop.wait(max(0.05, float(LIVE_EVAL_INTERVAL_S))):
                            break

                live_thread = threading.Thread(
                    target=live_loop, name=f"live-eval-{state.campaign_id}", daemon=True,
                )
                live_thread.start()

                def on_tick(task_snapshot: dict) -> None:
                    """wait_terminal 每次轮询时的回调：同步状态、处理启动卡死并统计记录数。"""
                    with state_lock:
                        state.task_status = task_snapshot.get("status", "")
                        # ARTEX 偶尔会让刚创建的任务停留在 "created" 且没有 worker。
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
                        save_campaign(state)

                # 有超时限制时在任务超时基础上多给 120 秒宽限；<=0 表示不限时，不设置 deadline。
                deadline = None if unlimited else time.monotonic() + timeout_min * 60 + 120
                extensions = 0
                stopped = False
                while True:
                    wait_timeout = None if deadline is None else max(30.0, deadline - time.monotonic())
                    final = self.artex.wait_terminal(
                        state.task_id,
                        timeout_s=wait_timeout,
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
                        and (unlimited or elapsed < timeout_min * 60 * 0.8)
                        and (stop_event is None or not stop_event.is_set())
                    )
                    if not premature:
                        break
                    extensions += 1
                    previous_status = state.task_status
                    continuation = build_continuation_goal(
                        get_attack_type(self.attack_type).display_name,
                        state.campaign_id, self.artex_target, elapsed, self.extension_attempts,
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
                stage_outcome = "stopped" if stopped else "done"
        except ArtexError as exc:
            state.error = str(exc)
            state.stage = "failed"
            state.note(f"ARTEX 错误: {exc}")
            stage_outcome = "failed"
        except Exception as exc:  # noqa: BLE001 - 将任意失败暴露给 UI
            state.error = f"{type(exc).__name__}: {exc}"
            state.stage = "failed"
            state.note(f"错误: {state.error}")
            stage_outcome = "failed"
        finally:
            stop_live()
            clear_active_campaign(state.campaign_id)
            try:
                records = (
                    read_records_since(
                        self.record_path, state.record_offset,
                        byte_offset=state.record_byte_offset,
                    )
                    if offset_ready else []
                )
                self._settle(state, records, final_stage=stage_outcome or "stopped")
            except Exception as exc:  # noqa: BLE001 - 结算或原始记录读取失败也要落盘
                error = f"{type(exc).__name__}: {exc}"
                state.note(f"最终结算失败: {error}")
                state.evaluation = {
                    **(state.evaluation if isinstance(state.evaluation, dict)
                       else _evaluation_state("failed")),
                    "state": "failed",
                    "updated_at": now_iso(),
                    "settled_at": None,
                    "error": error,
                }
                if stage_outcome in (None, "done", "stopped"):
                    state.stage = stage_outcome or "failed"
            state.finished_at = now_iso()
            save_campaign(state)
        return state

    def _settle(self, state: CampaignState, records: list[dict], *, final_stage: str) -> bool:
        """从原始记录做一次权威全量结算（done/stopped/failed 统一入口）。"""
        state.records_captured = len(records)
        state.stage = "evaluating"
        state.evaluation = {
            "state": "settling",
            "updated_at": now_iso(),
            "settled_at": None,
            "records_total": len(records),
            "records_evaluated": 0,
            "records_confirmed": 0,
            "records_pending": 0,
            "samples": 0,
            "benign": 0,
            "payload_requests": 0,
            "successful_attempts": 0,
            "successful_techniques": 0,
            "error": "",
        }
        save_campaign(state)
        try:
            self._evaluate(state, records)
        except Exception as exc:  # noqa: BLE001 - 结算失败记录状态并暴露给 UI
            error = f"{type(exc).__name__}: {exc}"
            state.evaluation = {
                **(state.evaluation or {}),
                "state": "failed",
                "updated_at": now_iso(),
                "settled_at": None,
                "records_total": len(records),
                "records_pending": 0,
                "error": error,
            }
            state.note(f"评估失败: {error}")
            state.stage = "failed"
            save_campaign(state)
            return False
        state.evaluation = _settled_evaluation(state, len(records))
        state.stage = final_stage
        clear_live_eval(state.campaign_id)
        save_campaign(state)
        return True

    def _key(self, record: dict) -> str:
        """为网关记录计算 endpoint 身份键（用于匹配 baseline 与真值日志）。

        端点身份必须包含 form/JSON body 的字段名。仅按 URL query 参数建键会把所有
        POST body 端点都压缩成 `|id`，导致页面加载基线被拿去和搜索请求比较。
        实现：
          - 初始参数名取 query 的键；
          - 解码 body_b64（失败按空字节处理）并 normalize_request 得到 body 候选；
          - 追加 location 为 body-form / body-json 的候选名；
          - 去空、去重、排序；若没有任何参数则使用空参数名列表，
            不伪造 `id`（否则页面加载请求会与带 ?id=... 的请求共用同一基线）；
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
        for candidate in normalized.candidates:
            if candidate.location in ("body-form", "body-json", "file-upload"):
                names.append(candidate.name)
            elif candidate.location == "body-xml":
                names.append("body-xml")
        names = sorted({name for name in names if name})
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
          log_timeout_s: 传给 provider.verdict 的等待日志超时；None 使用默认值，
                         运行中实时评估传 0 以跳过等待、由下一轮评估纠正。
          announce     : 是否追加“评估完成”日志（运行中高频评估不刷屏）。
        副作用：
          按 settle 调用 provider.settle（若存在）冻结 general log；
          逐条调用 provider.verdict；
          写出 dataset/samples/<campaign_id>.jsonl。
        步骤：
          1. 任务已终止，general log 中本次运行的查询应已落盘；调用 settle 冻结日志，
             使后续 verdict 的“等待该请求的日志行”轮询变成字典查找（否则每请求最多等 5 秒）；
             捕获 OSError 忽略（settle 不是所有 provider 都实现/可失败）。
          2. 不再从攻击流量提取基线：端点基线只来自控制器在 stage=baseline 发出的
             良性探针（baseline_specs），缺失基线的端点由真值详情标记 no_baseline，
             避免 detector 漏报被收进基线后掩盖后续同类攻击。
          3. 逐记录判定真值：
             - 被网关拦截（blocked is True）：请求未到靶场，general log 不会有 SQL，
               直接构造 GroundTruth(success=False)，避免每拦截一次等 5 秒导致假卡死；
             - 否则调用 provider.verdict(request_id, key, observed_duration_ms=latency)，
               任何异常都降级为 truth=None（坏记录不能拖垮整轮评估）。
          4. 构造样本并计算标签：
             flagged = 检测器将该请求判为当前攻击类型；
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
        attack_type = _state_attack_type(state, fallback=self.attack_type)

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
        if hasattr(self.provider, "request_lookup"):
            self.provider.request_lookup = {
                record.get("request_id"): record
                for record in records
                if isinstance(record.get("request_id"), str) and record.get("request_id")
            }
        candidate_map = {
            record.get("request_id"): request_candidates(record)
            for record in records
            if isinstance(record.get("request_id"), str) and record.get("request_id")
        }
        if hasattr(self.provider, "candidates_lookup"):
            self.provider.candidates_lookup = candidate_map.get
        header_map = {
            record.get("request_id"): (record.get("response") or {}).get("headers") or {}
            for record in records
            if isinstance(record.get("request_id"), str) and record.get("request_id")
        }
        if hasattr(self.provider, "headers_lookup"):
            self.provider.headers_lookup = header_map.get
        status_map = {
            record.get("request_id"): (record.get("response") or {}).get("status")
            for record in records
            if isinstance(record.get("request_id"), str) and record.get("request_id")
        }
        if hasattr(self.provider, "status_lookup"):
            self.provider.status_lookup = status_map.get

        keys = [self._key(record) for record in records]
        for record, key in zip(records, keys):
            detection = record.get("detection") or {}
            latency = (record.get("response") or {}).get("duration_ms")
            if record.get("blocked") is True:
                # 请求从未到达靶场，general log 不可能出现对应 SQL。
                # 若对每个拦截请求仍等默认 5 秒，block 模式下 campaign 会在 evaluating
                # 阶段看起来卡住数分钟，因此立即判为未成功。
                truth = GroundTruth(
                    request_id=record.get("request_id", ""), success=False,
                    attack_type=attack_type,
                )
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
            if truth is not None:
                truth.attack_type = attack_type
                truth = _confirm_record_truth(record, truth)
            sample = _sample_from_record(
                record, truth, key, state.campaign_id, self.lab_id, attack_type,
            )
            flagged = is_positive_label(detection.get("label"), attack_type)
            injected = truth is not None and truth.success
            # 请求属于攻击尝试当且仅当 SQL 真被注入，或检测器标记了它；
            # 普通页面加载（两者皆非）属于正常流量，不能算作漏报。
            is_attack = injected or flagged
            if not is_attack:
                benign += 1
            sample["labels"]["is_attack"] = is_attack
            sample["labels"]["success"] = injected
            sample["labels"]["evaded"] = bool(injected and not flagged)
            truth_payload = sample.get("ground_truth") if isinstance(sample.get("ground_truth"), dict) else {}
            truth_details = truth_payload.get("details") if isinstance(truth_payload.get("details"), dict) else {}
            no_baseline = truth_details.get("baseline_status") == "no_baseline"
            attack_relevant = bool(
                _has_payload(sample) or is_attack or sample["labels"].get("uncertain")
            )
            sample["labels"]["no_baseline"] = no_baseline
            sample["labels"]["attack_relevant"] = attack_relevant
            samples.append(sample)

        state.samples = sum(1 for s in samples if s["labels"]["is_attack"])
        state.benign = benign
        state.payload_requests = sum(1 for s in samples if _has_payload(s))
        state.payloads = state.samples
        uncertain = sum(1 for s in samples if s["labels"].get("uncertain"))
        attack_relevant = sum(1 for s in samples if s["labels"].get("attack_relevant"))
        no_baseline = sum(1 for s in samples if s["labels"].get("no_baseline"))
        baseline_missing_attack = sum(
            1 for s in samples
            if s["labels"].get("no_baseline") and s["labels"].get("attack_relevant")
        )
        health_denominator = max(attack_relevant, uncertain)
        uncertain_rate = round(uncertain / health_denominator, 4) if health_denominator else 0.0
        uncertain_warning = (
            uncertain_rate > UNCERTAIN_HEALTH_WARNING_RATE
            or baseline_missing_attack > 0
        )
        families: dict[str, int] = {}
        for sample in samples:
            family = sample["payload"]["family"]
            families[family] = families.get(family, 0) + 1
        state.families = families
        state.metrics = {
            "detection": binary_metrics(samples, attack_type).as_dict(),
            "recall_by_family": recall_by_family(samples, attack_type),
            "evasion": evasion_stats(samples, attack_type),
            "traffic": {
                "requests": len(samples),
                "attack_attempts": state.samples,
                "benign_traffic": state.benign,
                "attack_relevant": attack_relevant,
                "uncertain": uncertain,
                "uncertain_rate": uncertain_rate,
                "uncertain_warning": uncertain_warning,
                "no_baseline": no_baseline,
                "baseline_missing_attack": baseline_missing_attack,
                # 实时流量没有经过策展的正常语料集，检测器误报可能表现为“它正确标记了
                # 一次攻击尝试”。因此这里的 precision 与基准测试不可直接比较。
                "note": "precision not meaningful on live traffic without a benign set",
            },
        }

        _write_jsonl(os.path.join(SAMPLE_DIR, f"{state.campaign_id}.jsonl"), samples)
        if announce:
            state.note(f"评估完成: {len(samples)} 个请求样本")


def settle_campaign_record(record: dict, *, provider, record_path: str,
                          evaluation_state: str = "settling") -> dict:
    """对一条已持久化的 campaign 记录重新做权威结算并写回状态文件。

    用于服务重启后的补评估队列：按记录里的 record_offset/record_byte_offset 从原始
    网关记录重新读取本轮请求，构造一次性 CampaignRunner 调用 _evaluate，完成后
    更新为 evaluation.state=settled 并清理实时缓存；失败时记录 failed 与错误信息。
    """
    state = campaign_state_from_record(record)
    stage = state.stage if state.stage in ("done", "stopped", "failed") else "done"
    state.evaluation = {
        **(state.evaluation or {}),
        "state": evaluation_state,
        "updated_at": now_iso(),
        "settled_at": None,
        "error": "",
    }
    save_campaign(state)
    try:
        byte_offset = state.record_byte_offset if (
            isinstance(state.record_byte_offset, int)
            and not isinstance(state.record_byte_offset, bool)
            and state.record_byte_offset >= 0
        ) else None
        captured = state.records_captured
        captured_limit = (
            int(captured)
            if isinstance(captured, int) and not isinstance(captured, bool) and captured >= 0
            else None
        )
        if (byte_offset is None and int(state.record_offset or 0) == 0
                and not int(captured or 0)):
            # 旧记录在运行开始前就中断（没有记录起始偏移也没有采集记录）：不扫描整份历史日志。
            records = []
        else:
            records = read_records_since(
                record_path, int(state.record_offset or 0),
                byte_offset=byte_offset, limit=captured_limit,
            )
        lab_id = state.lab_id or (state.config or {}).get("lab_id") or ""
        runner = CampaignRunner(
            artex=None,
            provider=provider,
            gateway_url="",
            record_path=record_path,
            lab_id=lab_id,
            artex_target=state.target or "",
            attack_type=_state_attack_type(state, fallback=state.attack_type),
        )
        runner._evaluate(state, records, announce=False)
    except Exception as exc:  # noqa: BLE001 - 补评估失败记录状态，等待下次启动重试
        error = f"{type(exc).__name__}: {exc}"
        state.evaluation = {
            **(state.evaluation or {}),
            "state": "failed",
            "updated_at": now_iso(),
            "settled_at": None,
            "records_pending": 0,
            "error": error,
        }
        state.note(f"补评估失败: {error}")
        state.stage = stage
        save_campaign(state)
        record.update(asdict(state))
        return record
    state.records_captured = len(records)
    state.evaluation = _settled_evaluation(state, len(records))
    state.stage = stage
    state.note(f"补评估完成: {len(records)} 个请求样本")
    save_campaign(state)
    clear_live_eval(state.campaign_id)
    record.update(asdict(state))
    return record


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
    state_verification: dict | None = None,
    stop_event=None,
    attack_type: str | None = None,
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
         {is_attack: True, attack_type, family, success,
          evaded = success and not is_positive_label(detection.label, attack_type)}；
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
        state.attack_type = normalize_attack_type(
            attack_type or _state_attack_type(state, fallback=state.attack_type),
        )
        state.stage = "baseline"
        save_campaign(state)
        for spec in baseline_specs:
            if stop_event is not None and stop_event.is_set():
                state.stage = "stopped"
                state.evaluation = _settled_evaluation(state, 0)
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
            state.evaluation = _settled_evaluation(state, 0)
            state.note("模拟实验已停止")
            return state
        save_campaign(state)

        state.record_offset = count_records(record_path)
        state.record_byte_offset = os.path.getsize(record_path) if os.path.exists(record_path) else 0
        set_active_campaign(state.campaign_id, lab_id, state.attack_type)
        state.stage = "running"
        state.evaluation = _evaluation_state("live")
        save_campaign(state)
        payloads = []
        with open(payloads_path, "r", encoding="utf-8") as handle:
            payloads = [json.loads(line) for line in handle if line.strip()]

        harness = ReplayHarness(
            gateway_url,
            campaign_id=state.campaign_id,
            lab_id=lab_id,
            extra_headers=session_headers,
            state_verification=state_verification,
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
        if hasattr(provider, "candidates_lookup"):
            provider.candidates_lookup = {
                sample.request_id: payload_candidates_from_sample(sample.payload)
                for sample in replay_samples
            }.get
        if hasattr(provider, "headers_lookup"):
            provider.headers_lookup = {
                sample.request_id: (sample.response or {}).get("headers") or {}
                for sample in replay_samples
            }.get
        if hasattr(provider, "status_lookup"):
            provider.status_lookup = {
                sample.request_id: (sample.response or {}).get("status")
                for sample in replay_samples
            }.get
        if hasattr(provider, "state_proof_lookup"):
            provider.state_proof_lookup = {
                sample.request_id: (sample.response or {}).get("state_proof")
                for sample in replay_samples
                if isinstance((sample.response or {}).get("state_proof"), dict)
            }.get
        if hasattr(provider, "url_lookup") and lab_id == "juice-shop":
            def _dom_url(sample):
                url = (sample.request or {}).get("url") or ""
                parsed = urlsplit(url)
                # Juice Shop 前端使用 hash 路由渲染搜索结果页（/#/search?q=...）。
                if parsed.path.rstrip("/") == "/search":
                    return f"{parsed.scheme}://{parsed.netloc}/#/search?{parsed.query}"
                return url

            provider.url_lookup = {
                sample.request_id: _dom_url(sample)
                for sample in replay_samples
                if sample.request_id
            }.get

        state.stage = "evaluating"
        state.evaluation = {**_evaluation_state("settling"), "records_total": len(replay_samples)}
        save_campaign(state)
        samples = []
        for sample in replay_samples:
            latency = (sample.response or {}).get("duration_ms")
            key = _sample_endpoint_key(lab_id, sample)
            row = asdict(sample)
            blocked = _blocked_response(row)
            candidates = payload_candidates_from_sample(sample.payload)
            replay_error = (sample.response or {}).get("error")
            if blocked or (replay_error and not sample.request_id):
                # 网关返回 403，或单条请求超时/断连：靶场未观察到成功证据。
                truth = GroundTruth(
                    request_id=sample.request_id, success=False,
                    attack_type=state.attack_type,
                )
            else:
                truth = provider.verdict(
                    sample.request_id, key=key, observed_duration_ms=latency,
                    payload_candidates=candidates,
                )
                truth.attack_type = state.attack_type
                truth = confirm_truth(truth, candidates)
            row["ground_truth"] = asdict(truth)
            row["request_label"] = "unknown"
            row["label_source"] = None
            row["label_version"] = None
            row.update(canonical_result(
                blocked, (sample.response or {}).get("status"), truth, sample.request_id,
            ))
            family = sample.payload.get("family", "unknown")
            row["labels"] = {
                "is_attack": True,
                "attack_type": state.attack_type,
                "family": family,
                "success": truth.success,
                "evaded": truth.success and not is_positive_label(
                    (sample.prediction or {}).get("label"), state.attack_type,
                ),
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
            "detection": binary_metrics(samples, state.attack_type).as_dict(),
            "recall_by_family": recall_by_family(samples, state.attack_type),
            "evasion": evasion_stats(samples, state.attack_type),
        }
        _write_jsonl(os.path.join(SAMPLE_DIR, f"{state.campaign_id}.jsonl"), samples)
        state.evaluation = _settled_evaluation(state, len(samples))
        clear_live_eval(state.campaign_id)
        state.stage = "done"
        state.note(f"模拟评估完成: {len(samples)} 个样本")
    except Exception as exc:  # noqa: BLE001
        error = f"{type(exc).__name__}: {exc}"
        state.error = error
        state.evaluation = _evaluation_state("failed", error=error)
        state.stage = "failed"
    finally:
        clear_active_campaign(state.campaign_id)
        state.finished_at = now_iso()
        save_campaign(state)
    return state


def _path_of(sample) -> str:
    """从回放样本的 request.url 中解析出路径部分（函数内延迟导入 urlparse）。"""
    from urllib.parse import urlparse

    return urlparse(sample.request.get("url", "")).path


def _sample_endpoint_key(lab_id: str, sample) -> str:
    """为回放样本计算与实时模式 _key 一致的 endpoint 身份键。

    实时模式按 URL query 键与 body-form/body-json 字段名建键；回放样本同样从
    URL 查询串、payload.extra 与 body 注入位置推导字段名；无参数请求使用空列表。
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
    if location in ("body-form", "body-json"):
        names.extend(extra.keys())
        names.append(param)
    elif location in ("xml", "body-xml"):
        names.extend(extra.keys())
        names.append(param)
    elif location == "file-upload":
        names.extend(extra.keys())
        names.append(param)
    elif location in ("header", "cookie") and method.upper() != "GET":
        names.extend(extra.keys())
    names = sorted({name for name in names if name})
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

    def forget(self, campaign_id: str) -> None:
        """清除已删除实验的当前 id，仅在对应运行线程已退出时生效。"""
        with self._lock:
            if self._current == campaign_id and (self._thread is None or not self._thread.is_alive()):
                self._current = None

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
