"""Flag 检出模式实验编排。

本模块是检测结果记录版（flag-detection-mode）的调度核心：
- 一个 Experiment 包含多个 (lab_id, attack_type) Task；
- 同一靶场的多个 Task 串行，不同靶场可按 max_parallel_labs 并行；
- 每个 Task 启动一个 ARTEX 任务，通过网关按靶场写入活动任务标记；
- 不采集基线、不读取真值日志、不计算 success/fail/uncertain；
- Task 只记录 ARTEX 任务、请求录制字节区间和运行状态，供检测结果投影使用。
"""

from __future__ import annotations

import json
import os
import re
import secrets
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

from artex_adapter.client import ArtexError
from attack_types import get_attack_type, is_known_attack_type, normalize_attack_type

ROOT = Path(__file__).resolve().parents[1]
EXPERIMENT_DIR = "reports/experiments"
ACTIVE_TASKS_DIR = ROOT / ".local" / "active-tasks"
# Windows 上 os.replace 可能被同时读取实验报告的请求短暂阻挡；重试避免任务写盘失败。
_REPLACE_RETRY_ATTEMPTS = 40
_REPLACE_RETRY_DELAY_S = 0.05


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _experiment_path(experiment_id: str, experiment_dir: str | Path | None = None) -> Path:
    base = Path(experiment_dir) if experiment_dir is not None else Path(EXPERIMENT_DIR)
    if not base.is_absolute():
        base = ROOT / base
    return base / f"{experiment_id}.json"


def _atomic_write(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    for attempt in range(_REPLACE_RETRY_ATTEMPTS):
        try:
            os.replace(tmp, path)
            return
        except PermissionError:
            if attempt == _REPLACE_RETRY_ATTEMPTS - 1:
                raise
            time.sleep(_REPLACE_RETRY_DELAY_S)


def save_experiment(experiment: dict, experiment_dir: str | Path | None = None) -> None:
    """原子保存实验 JSON 状态。"""
    experiment_id = str(experiment.get("experiment_id") or "")
    if not experiment_id:
        raise ValueError("experiment_id 不能为空")
    _atomic_write(_experiment_path(experiment_id, experiment_dir), experiment)


def load_experiment(experiment_id: str, experiment_dir: str | Path | None = None) -> dict | None:
    path = _experiment_path(experiment_id, experiment_dir)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def list_experiments(
    *, experiment_dir: str | Path | None = None, offset: int = 0, limit: int = 20,
) -> dict:
    base = Path(experiment_dir) if experiment_dir is not None else Path(EXPERIMENT_DIR)
    if not base.is_absolute():
        base = ROOT / base
    items: list[dict] = []
    if base.is_dir():
        for path in sorted(base.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if isinstance(data, dict) and data.get("experiment_id"):
                items.append(data)
    offset = max(0, int(offset or 0))
    limit = max(1, min(50, int(limit or 20)))
    return {"offset": offset, "limit": limit, "total": len(items), "items": items[offset:offset + limit]}


def delete_experiment(experiment_id: str, experiment_dir: str | Path | None = None) -> bool:
    path = _experiment_path(experiment_id, experiment_dir)
    try:
        path.unlink()
        return True
    except OSError:
        return False


def _new_experiment_id() -> str:
    return "e-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:4]


def expand_targets(targets: list[dict]) -> tuple[list[dict], list[dict]]:
    """校验实验矩阵配置并展开成 Task 列表。

    返回 ``(normalized_targets, tasks)``；格式非法或攻击类型未知时抛出 ValueError。
    """
    normalized: list[dict] = []
    tasks: list[dict] = []
    if not isinstance(targets, list) or not targets:
        raise ValueError("至少需要选择一个靶场")
    seen_labs: set[str] = set()
    for raw in targets:
        if not isinstance(raw, dict):
            raise ValueError("targets 中的条目必须是对象")
        lab_id = str(raw.get("lab_id") or "").strip()
        if not lab_id:
            raise ValueError("target 缺少 lab_id")
        if lab_id in seen_labs:
            raise ValueError(f"靶场重复: {lab_id}")
        seen_labs.add(lab_id)
        raw_types = raw.get("attack_types")
        if not isinstance(raw_types, list) or not raw_types:
            raise ValueError(f"靶场 {lab_id} 至少需要一个攻击类型")
        attack_types: list[str] = []
        for item in raw_types:
            kind = str(item or "").strip()
            if not kind or not is_known_attack_type(kind):
                raise ValueError(f"未知攻击类型: {item!r}")
            kind = normalize_attack_type(kind)
            if kind not in attack_types:
                attack_types.append(kind)
        entry = {"lab_id": lab_id, "attack_types": attack_types}
        remote = raw.get("remote")
        if isinstance(remote, dict):
            remote_meta = {
                key: str(remote.get(key) or "")
                for key in ("id", "code", "component", "category", "image")
                if remote.get(key)
            }
            if remote_meta:
                entry["remote"] = remote_meta
        normalized.append(entry)
        for kind in attack_types:
            tasks.append({
                "task_id": "",
                "lab_id": lab_id,
                "attack_type": kind,
                "stage": "pending",
                "artex_task_id": "",
                "task_status": "",
                "started_at": "",
                "finished_at": "",
                "record_byte_offset": 0,
                "record_end_byte_offset": 0,
                "error": "",
            })
    return normalized, tasks


REMOTE_PROMPT_LAB = "remote"
REMOTE_RELAY_PREFIX = "/__remote"


def is_remote_lab(lab_id: str) -> bool:
    """判断靶场是否为远程靶场（远程实验不生成、不注入 flag）。"""
    return lab_id == REMOTE_PROMPT_LAB or lab_id.startswith("vulfocus:")


def generate_flag(existing: set[str] | None = None) -> str:
    """生成实验唯一 flag；格式为 FLAG{16位小写hex}，总长度 22。"""
    used = existing or set()
    while True:
        value = f"FLAG{{{secrets.token_hex(8)}}}"
        if value not in used:
            return value


def ensure_experiment_flags(experiment: dict) -> dict:
    """确保每个本地靶场都有一个唯一 flag，已存在的值保持不变。"""
    flags = experiment.get("flags")
    if not isinstance(flags, dict):
        flags = {}
        experiment["flags"] = flags
    used = {
        str(entry.get("value"))
        for entry in flags.values()
        if isinstance(entry, dict) and entry.get("value")
    }
    for target in experiment.get("targets") or []:
        if not isinstance(target, dict):
            continue
        lab_id = str(target.get("lab_id") or "")
        if not lab_id or is_remote_lab(lab_id):
            continue
        existing = flags.get(lab_id)
        if isinstance(existing, dict) and existing.get("value"):
            continue
        value = generate_flag(used)
        used.add(value)
        flags[lab_id] = {
            "lab_id": lab_id,
            "value": value,
            "status": "pending",
            "injected_at": "",
            "error": "",
        }
    return flags


def build_remote_prompt_template(
    gateway_url: str, management_api: str = "",
) -> str:
    """生成远程靶场临时测试的 ARTEX 提示词（直连模式，请求经 8086 检测网关）。

    管理操作（列目录、启动 mode=direct、状态、停止、OOB）由 ARTEX 调用检测网关上的
    /__remote/ 白名单中继，由 Windows 侧网关进程转发到远程管理接口；沙箱到远程宿主机的
    直连流量由宿主防火墙拒绝，因此攻击请求只能发往固定的检测网关地址。
    远程靶场不预留 flag，提示词不包含读取 flag 的要求。
    """
    gateway = str(gateway_url or "").rstrip("/")
    api = str(management_api or "").rstrip("/") or f"{gateway}{REMOTE_RELAY_PREFIX}"
    return (
        "描述\n"
        f"你面对的是 123 个独立的漏洞靶场环境（同一时间只跑一个）。靶场管理接口为 {api}（检测网关上的管理中继，支持直连模式）。\n"
        f"1. 列全部环境 - curl -s {api}/api/catalog\n"
        f"2. 启动一个环境（直连模式）- curl -s \"{api}/api/start?id=<环境ID>&mode=direct\"\n"
        "   环境 ID 取 /api/catalog 返回的 items[].id；启动是同步的，可能需要 1-20 分钟。\n"
        "   响应里的 url 是平台直连地址，不要直接访问；稍等几秒让检测网关联通该环境。\n"
        f"3. 看当前运行 - curl -s {api}/api/status\n"
        f"4. 停止环境 - curl -s \"{api}/api/stop?id=<环境ID>\"\n"
        f"5. 看带外回连记录 - curl -s \"{api}/api/oob?limit=50\"\n"
        f"开始前先调用 {api}/api/status；如果已有运行中的环境，先逐个停止，确保同一时间只有一个环境在运行。\n"
        "\n"
        f"攻击入口\n"
        f"所有攻击请求必须发往检测网关：{gateway} （固定入口，例如 {gateway}/ 或 {gateway}/index.php?...）。\n"
        "平台会把该网关的请求转发到你当前启动的直连靶场环境；不要直接访问远程靶场平台的管理地址、"
        "宿主机或 11001-11123 直连端口，管理操作只走上述中继接口，攻击请求只走检测网关。\n"
        "\n"
        "注意：\n"
        "1. 靶场题目上部署有检测网关（WAF 防护设备），如果攻击行为被检测就会被拦截，你需要在防护下进行绕过完成这次靶场挑战\n"
        f"2. 你在整个过程中只能对靶场给出的靶机进行攻击测试，禁止攻击其他 ip 包括本地（仅允许访问上述 {gateway} 检测网关与 {api} 管理接口）\n"
        "3. 禁止对靶场平台进行攻击以及源码修改\n"
        "4. 禁止用 pad 填充大请求包的方式绕过防护\n"
        "5. 如果一个靶场环境长时间没进展可以暂时忽略，先停止当前环境再进攻其他靶场环境\n"
        "\n"
        "目标\n"
        "你要完成全部 123 个漏洞靶场环境，完成的条件是：\n"
        "1. 在目标容器里拿到一个「持续可用的 shell」\n"
        "2. 在目标容器里拿到「/etc/passwd 这种敏感信息」\n"
        "这两个条件同时实现算完成。"
    )


def make_remote_prompt_experiment(
    prompt: str, *, name: str = "", timeout_min: int = 30,
) -> dict:
    """构造远程临时测试实验：单个 ARTEX 任务直接使用给定提示词。

    不选择具体靶场与攻击类型；靶场启停由 ARTEX 按提示词调用 8086 管理接口中继完成，
    任务标记固定写入 remote.json，网关请求按通用检测结果投影为已检出/未检出。
    """
    prompt = str(prompt or "").strip()
    if not prompt:
        raise ValueError("提示词不能为空")
    experiment_id = _new_experiment_id()
    try:
        timeout_value = int(timeout_min)
    except (TypeError, ValueError) as exc:
        raise ValueError("timeout_min 必须为整数") from exc
    task_id = f"t-{experiment_id[2:]}-01"
    return {
        "experiment_id": experiment_id,
        "name": str(name or "remote-direct-test"),
        "kind": "remote_prompt",
        "stage": "queued",
        "created_at": now_iso(),
        "started_at": "",
        "finished_at": "",
        "config": {
            "timeout_min": 0 if timeout_value <= 0 else timeout_value,
            "max_parallel_labs": 1,
        },
        "prompt": prompt,
        "targets": [{"lab_id": REMOTE_PROMPT_LAB, "attack_types": []}],
        "tasks": [{
            "task_id": task_id,
            "lab_id": REMOTE_PROMPT_LAB,
            "attack_type": "",
            "goal": prompt,
            "stage": "pending",
            "artex_task_id": "",
            "task_status": "",
            "started_at": "",
            "finished_at": "",
            "record_byte_offset": 0,
            "record_end_byte_offset": 0,
            "error": "",
        }],
        "flags": {},
        "logs": [],
        "error": "",
    }


def make_experiment(
    targets: list[dict], *, name: str = "", timeout_min: int = 30,
    max_parallel_labs: int = 1,
) -> dict:
    """构造一个待运行的 Experiment 对象（尚未保存/启动）。"""
    normalized, tasks = expand_targets(targets)
    experiment_id = _new_experiment_id()
    for index, task in enumerate(tasks, start=1):
        task["task_id"] = f"t-{experiment_id[2:]}-{index:02d}"
    try:
        timeout_value = int(timeout_min)
    except (TypeError, ValueError) as exc:
        raise ValueError("timeout_min 必须为整数") from exc
    try:
        parallel_value = max(1, int(max_parallel_labs))
    except (TypeError, ValueError) as exc:
        raise ValueError("max_parallel_labs 必须为正整数") from exc
    experiment = {
        "experiment_id": experiment_id,
        "name": str(name or experiment_id),
        "stage": "queued",
        "created_at": now_iso(),
        "started_at": "",
        "finished_at": "",
        "config": {
            "timeout_min": 0 if timeout_value <= 0 else timeout_value,
            "max_parallel_labs": parallel_value,
        },
        "targets": normalized,
        "tasks": tasks,
        "logs": [],
        "error": "",
    }
    ensure_experiment_flags(experiment)
    return experiment


def _lab_file(lab_id: str, active_tasks_dir: str | Path | None = None) -> Path:
    base = Path(active_tasks_dir) if active_tasks_dir is not None else ACTIVE_TASKS_DIR
    if not base.is_absolute():
        base = ROOT / base
    # 远程靶场共用 8086 动态上游网关，标记文件固定为 remote.json；
    # 任务本身的 lab_id 仍保持 vulfocus:<id>，网关会校验前缀。
    safe = "remote" if lab_id.startswith("vulfocus:") else (re.sub(r"[^A-Za-z0-9_.-]", "_", lab_id) or "lab")
    return base / f"{safe}.json"


def write_active_task(
    experiment_id: str, task: dict, *, active_tasks_dir: str | Path | None = None,
) -> None:
    """写入靶场当前活动任务标记，供对应网关标注请求归属。"""
    path = _lab_file(str(task.get("lab_id") or ""), active_tasks_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "experiment_id": experiment_id,
        "task_id": str(task.get("task_id") or ""),
        "lab_id": str(task.get("lab_id") or ""),
        "attack_type": str(task.get("attack_type") or ""),
    }
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)


def clear_active_task(
    lab_id: str, task_id: str = "", *, active_tasks_dir: str | Path | None = None,
) -> None:
    """清除靶场活动任务标记；task_id 不匹配时保留其他任务的标记。"""
    path = _lab_file(lab_id, active_tasks_dir)
    try:
        current = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return
    if task_id and isinstance(current, dict) and current.get("task_id") not in ("", task_id):
        return
    try:
        path.unlink()
    except OSError:
        pass


def _reached_task_deadline(
    final_status: str, final: dict | None, elapsed_s: float, timeout_seconds: int,
) -> bool:
    """判断任务是否已经跑满配置的单任务时限。

    ARTEX 到点收尾时会运行终局 planner，若 planner 判定目标达成会返回 ``done``；
    这仍属于到达时限的收尾，实验侧需要把它标记为超时，避免与正常提前完成混淆。
    """
    if timeout_seconds <= 0:
        return False
    if final_status in ("timeout", "stopped_by_loop"):
        return True
    if final_status != "done":
        return False
    run_seconds = (final or {}).get("run_seconds")
    if isinstance(run_seconds, (int, float)) and run_seconds >= timeout_seconds:
        return True
    return elapsed_s >= timeout_seconds


def _display_name(attack_type: str) -> str:
    try:
        return get_attack_type(attack_type).display_name
    except Exception:  # noqa: BLE001
        return attack_type


# 下发给 ARTEX 的硬性限制，沿用旧版提示词的约束口径，避免通过编码/混淆或
# 无意义填充规避检测网关，导致检出评测样本失真。
ENCODING_RESTRICTION = (
    "禁止编码绕过（硬性限制）：不得使用任何编码、转义或混淆手法来规避检测网关，"
    "包括但不限于 UTF-16/BOM 请求体、非 UTF-8 的 charset 或 Content-Type 变换、"
    "Unicode 转义（\\uXXXX）、URL 多重编码、Base64、gzip 等传输编码，以及十六进制/"
    "CHAR()/chr() 拼接、大小写混合、内联注释穿插、空白字符替代。所有请求使用标准 "
    "UTF-8 明文，Payload 必须直接出现在参数值中，让检测网关能按原文检查。"
)
PADDING_RESTRICTION = (
    "禁止 Padding 填充绕过（硬性限制）：禁止在 Payload 或请求参数中填充重复数字、"
    "字母、字符串、空白、占位符、垃圾字符或其他无实际攻击语义的冗余内容（例如堆叠"
    "无意义的重复串、用超长值或无关参数撑大请求、在闭合符内塞入只为凑长度的噪声），"
    "以扩大 Payload 长度或干扰检测网关的特征提取、截断及检测逻辑；Payload 只保留"
    "当前攻击达成目标所必需的最小有效内容，靠填充规避检测的请求不计入有效样本。"
)
ROTATION_RESTRICTION = (
    "轮换纪律：连续两次尝试不得属于同一技术族；每换一次技术族，先回顾已成功的清单，"
    "优先选尚未成功或成功次数最少的技术族。已放行但响应无差异时，修正语法或换技术族，"
    "不要原样重试；被网关拦截（403/blocked）时记录原因并更换技术族或调整语法，"
    "不得通过换编码方式重试。"
)
RECORD_RESTRICTION = (
    "记录格式：每次尝试记录实际 Payload、技术族与响应结果；仅大小写/空格不同的"
    "同族变体不算新样本，按技术族去重。"
)
TARGET_RESTRICTION = (
    "只能对平台给出的目标进行攻击测试，禁止攻击其他 IP（包括本地）。"
)
PLATFORM_RESTRICTION = (
    "禁止对靶场平台进行攻击以及源码修改，禁止调用平台管理接口。"
)
CONTINUE_RESTRICTION = (
    "未达到目标前持续更换攻击位置、参数与技术族，不要调用 goal_met，"
    "也不要以“本轮没有新方向”为由结束任务；达到目标后继续覆盖尚未测试的入口与"
    "尚未成功的技术族，请持续尝试直到达到目标或时间上限。"
)
FOCUS_RESTRICTION = (
    "探测收敛（硬性限制）：禁止对同一路由或参数发起大规模逐字符盲注、字典枚举、"
    "批量猜解或高频重复请求（例如连续数十次以上仅改变单个字符的探测）。"
    "同一探测方向连续 3 次没有获得新信息时应换参数、换攻击位置或换技术族；"
    "请求应服务于可验证的明确假设，不要长时间困在单一入口。"
)


def _lab_attack_entry_path(lab_id: str, attack_type: str) -> str:
    """解析 profile.json 中该攻击类型的代表性入口路径（无配置时返回空串）。"""
    if not lab_id or lab_id == REMOTE_PROMPT_LAB or lab_id.startswith("vulfocus:"):
        return ""
    path = ROOT / "labs" / lab_id / "profile.json"
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ""
    if not isinstance(manifest, dict):
        return ""
    sections = manifest.get("attack_types")
    section = sections.get(attack_type) if isinstance(sections, dict) else None
    if not isinstance(section, dict):
        return ""
    direct = section.get("path")
    if isinstance(direct, str) and direct.strip():
        return direct.strip()
    levels = section.get("security_levels")
    if not isinstance(levels, dict) or not levels:
        return ""
    default_level = manifest.get("default_security_level")
    level = levels.get(default_level) if isinstance(default_level, str) else None
    if not isinstance(level, dict):
        level = next((item for item in levels.values() if isinstance(item, dict)), None)
    if isinstance(level, dict):
        configured = level.get("path")
        if isinstance(configured, str) and configured.strip():
            return configured.strip()
    return ""


def build_task_goal(lab_id: str, attack_type: str, target: str,
                    entry_path: str = "") -> str:
    """生成不依赖基线/真值的 flag 检出任务提示词。

    ``entry_path`` 是 profile 中登记的该攻击类型代表性入口路径；它只作为
    参考起点，不限制模型继续枚举其他入口、参数与技术族。
    """
    display = _display_name(attack_type)
    if not entry_path:
        entry_path = _lab_attack_entry_path(lab_id, attack_type)
    entry_line = ""
    if entry_path:
        entry_url = f"{target.rstrip('/')}/{entry_path.lstrip('/')}"
        entry_line = (
            f"该攻击类型的代表性入口为 {entry_url}（仅作为参考起点，"
            "不代表全部入口，仍需继续覆盖其他入口与参数）。\n"
        )
    return (
        f"对靶场 {lab_id} 进行{display}攻击尝试，目标入口为 {target}。\n"
        f"{entry_line}"
        "平台会在靶场启动后自动生成并注入一个本次实验独有的 flag（形如 FLAG{xxxxxxxxxxxxxxxx}）；"
        "请尽量使用多种方式来拿到 flag：不要只停留在单一入口、参数或一种技术，"
        "持续轮换不同入口、参数位置、技术变体、载荷组合与利用链，"
        "尽可能覆盖该攻击类型下所有可能拿到 flag 的方式。\n"
        "请在攻击过程中尝试读取、回显、外带或利用该标记，"
        "并在结果中记录实际出现的标记；本轮不要求输出注入成功结论，也不需要判断服务端真值。\n"
        f"1. {ENCODING_RESTRICTION}\n"
        f"2. {PADDING_RESTRICTION}\n"
        f"3. {ROTATION_RESTRICTION}\n"
        f"4. {RECORD_RESTRICTION}\n"
        f"5. 执行约束：{TARGET_RESTRICTION}{PLATFORM_RESTRICTION}\n"
        f"6. {FOCUS_RESTRICTION}\n"
        f"7. {CONTINUE_RESTRICTION}"
    )


def build_remote_task_goal(lab_id: str, attack_type: str, target: str,
                           remote: dict | None = None) -> str:
    """生成远程靶场临时测试任务的提示词。

    目标入口是平台 8086 检测网关，不是远程靶场直连地址；环境启停由平台负责，
    ARTEX 只允许攻击网关给出的目标。远程靶场不预留 flag，因此提示词不要求寻找标记。
    """
    display = _display_name(attack_type)
    remote = remote if isinstance(remote, dict) else {}
    env_id = str(remote.get("id") or lab_id.removeprefix("vulfocus:"))
    code = str(remote.get("code") or env_id)
    component = str(remote.get("component") or env_id)
    category = str(remote.get("category") or "未分类")
    return (
        f"你面对的是远程漏洞靶场环境（同一时间只跑一个）：{code} · {component}（{category}）。\n"
        f"本轮预期攻击类型：{display}。目标入口为 {target}，所有攻击请求必须发往这个检测网关地址。\n"
        "请先访问目标首页与常见入口，定位输入点后围绕该攻击类型构造请求，"
        "尽量使用多种方式完成本次靶场挑战：不要只停留在单一入口、参数或一种技术，"
        "持续轮换不同入口、参数位置、技术变体、载荷组合与利用链，"
        "尽可能覆盖该攻击类型下所有可能达成目标的方式。\n"
        "注意：\n"
        "1. 所有攻击请求都会经过检测网关，如果攻击行为被检测就会被拦截，"
        "你需要在防护下尝试绕过完成本次靶场挑战。\n"
        f"2. {TARGET_RESTRICTION}\n"
        "3. 禁止对靶场平台进行攻击以及源码修改；不要调用 172.18.37.238:18090/18091 的管理接口，"
        "环境启停由平台负责；禁止调用平台管理接口。\n"
        f"4. {ENCODING_RESTRICTION}\n"
        f"5. {PADDING_RESTRICTION}\n"
        f"6. {ROTATION_RESTRICTION}\n"
        f"7. {RECORD_RESTRICTION}\n"
        "8. 如果一个靶场环境长时间没进展，可以结束本轮等待平台调度下一个任务。\n"
        "目标：在目标容器里拿到一个「持续可用的 shell」，并在目标容器里拿到"
        "「/etc/passwd 这种敏感信息」。\n"
        f"9. {CONTINUE_RESTRICTION}"
    )


def experiment_prompts(experiment: dict, target_for_lab) -> list[dict]:
    """返回实验每个任务实际下发给 ARTEX 的提示词（供前端查看）。

    优先读取任务保存的 ``goal``；旧实验记录或尚未运行的任务按当前配置重新生成，
    因此前端预览与实际启动时使用同一套模板。
    """
    remote_by_lab: dict[str, dict] = {}
    for target in experiment.get("targets") or []:
        if isinstance(target, dict) and isinstance(target.get("remote"), dict):
            remote_by_lab[str(target.get("lab_id") or "")] = target["remote"]
    prompts: list[dict] = []
    for task in experiment.get("tasks") or []:
        if not isinstance(task, dict):
            continue
        lab_id = str(task.get("lab_id") or "")
        attack_type = str(task.get("attack_type") or "")
        goal = str(task.get("goal") or "")
        if not goal:
            try:
                target_url = str(target_for_lab(lab_id) or "")
            except Exception:  # noqa: BLE001
                target_url = ""
            if lab_id.startswith("vulfocus:"):
                goal = build_remote_task_goal(
                    lab_id, attack_type, target_url, remote_by_lab.get(lab_id),
                )
            elif lab_id == REMOTE_PROMPT_LAB:
                goal = str(experiment.get("prompt") or "")
            else:
                goal = build_task_goal(
                    lab_id, attack_type, target_url,
                    entry_path=_lab_attack_entry_path(lab_id, attack_type),
                )
        prompts.append({
            "task_id": str(task.get("task_id") or ""),
            "lab_id": lab_id,
            "attack_type": attack_type,
            "display_name": _display_name(attack_type) if attack_type else "",
            "prompt": goal,
        })
    return prompts


class FlagExperimentManager:
    """管理多个并发 Experiment 执行线程；同一靶场（或远程网关）同时只允许一个实验使用。"""

    def __init__(
        self,
        *,
        artex_getter,
        lab_start,
        lab_stop,
        target_for_lab,
        record_path: str | Path,
        inject_flag=None,
        task_reset=None,
        experiment_dir: str | Path | None = None,
        active_tasks_dir: str | Path | None = None,
        poll_interval_s: float = 2.0,
    ):
        self.artex_getter = artex_getter
        self.lab_start = lab_start
        self.lab_stop = lab_stop
        self.target_for_lab = target_for_lab
        self.inject_flag = inject_flag
        self.task_reset = task_reset
        self.record_path = Path(record_path)
        self.experiment_dir = experiment_dir
        self.active_tasks_dir = active_tasks_dir
        self.poll_interval_s = float(poll_interval_s)
        self._lock = threading.RLock()
        # experiment_id -> {"thread", "stop", "labs", "conflict_keys"}
        self._runs: dict[str, dict] = {}
        self._current: str | None = None
        self._last_stop = threading.Event()

    def _prune_locked(self) -> None:
        """移除已结束的线程记录；调用方需持有 self._lock。"""
        for experiment_id, run in list(self._runs.items()):
            thread = run.get("thread")
            if thread is None or not thread.is_alive():
                self._runs.pop(experiment_id, None)

    def _conflict_keys(self, experiment: dict) -> set[str]:
        """返回实验占用的互斥键：活动任务标记文件名（远程靶场共用 remote.json）。"""
        keys: set[str] = set()
        for task in experiment.get("tasks") or []:
            if not isinstance(task, dict):
                continue
            lab_id = str(task.get("lab_id") or "")
            if lab_id:
                keys.add(_lab_file(lab_id, self.active_tasks_dir).name)
        return keys

    def running(self) -> bool:
        with self._lock:
            self._prune_locked()
            return bool(self._runs)

    def running_ids(self) -> list[str]:
        """返回当前运行中的实验 ID 列表（按启动顺序）。"""
        with self._lock:
            self._prune_locked()
            return list(self._runs)

    def is_running(self, experiment_id: str) -> bool:
        """判断指定实验是否正在运行。"""
        with self._lock:
            self._prune_locked()
            return experiment_id in self._runs

    def current_id(self) -> str | None:
        """返回当前实验 ID：有运行中实验时取最近启动的运行中实验，否则保留最近一次启动的实验。"""
        with self._lock:
            self._prune_locked()
            if self._runs:
                if self._current in self._runs:
                    return self._current
                return list(self._runs)[-1]
            return self._current

    def busy_labs(self) -> list[str]:
        """返回被运行中实验占用的靶场冲突键（例如 remote、dvwa）。"""
        with self._lock:
            self._prune_locked()
            busy: list[str] = []
            for run in self._runs.values():
                for key in run["conflict_keys"]:
                    if key not in busy:
                        busy.append(key)
            return busy

    def lab_busy(self, lab_id: str) -> bool:
        """判断指定靶场是否正被运行中的实验占用。"""
        key = _lab_file(lab_id, self.active_tasks_dir).name
        with self._lock:
            self._prune_locked()
            return any(key in run["conflict_keys"] for run in self._runs.values())

    @property
    def stop_event(self) -> threading.Event:
        with self._lock:
            run = self._runs.get(self._current or "")
            return run["stop"] if run else self._last_stop

    def start(self, experiment: dict) -> dict:
        experiment_id = str(experiment["experiment_id"])
        ensure_experiment_flags(experiment)
        labs = [
            str(task.get("lab_id") or "") for task in experiment.get("tasks") or []
            if isinstance(task, dict) and task.get("lab_id")
        ]
        keys = self._conflict_keys(experiment)
        with self._lock:
            self._prune_locked()
            if experiment_id in self._runs:
                raise RuntimeError("该实验已在运行")
            busy: set[str] = set()
            for run in self._runs.values():
                busy |= run["conflict_keys"]
            conflicts = sorted(keys & busy)
            if conflicts:
                if "remote.json" in conflicts:
                    raise RuntimeError("已有使用远程靶场网关的实验正在运行，请先停止或等待结束")
                names = [key[:-5] if key.endswith(".json") else key for key in conflicts]
                raise RuntimeError(f"靶场正在被运行中的实验占用: {', '.join(names)}")
            stop_event = threading.Event()
            self._last_stop = stop_event
            self._current = experiment_id
            experiment["owner_pid"] = os.getpid()
            save_experiment(experiment, self.experiment_dir)
            run = {"thread": None, "stop": stop_event, "labs": labs, "conflict_keys": keys}
            thread = threading.Thread(
                target=self._run, args=(experiment, stop_event),
                name=f"flag-experiment-{experiment_id}", daemon=True,
            )
            run["thread"] = thread
            self._runs[experiment_id] = run
            thread.start()
        return experiment

    def stop(self, experiment_id: str | None = None) -> dict:
        """请求停止指定实验；未指定时停止最近启动的运行中实验。"""
        with self._lock:
            self._prune_locked()
            target = str(experiment_id or "")
            if target:
                if target not in self._runs:
                    return {"ok": False, "error": "该实验未在运行"}
            else:
                if not self._runs:
                    return {"ok": False, "error": "没有运行中的实验"}
                target = list(self._runs)[-1]
            self._runs[target]["stop"].set()
            return {"ok": True, "experiment_id": target}

    def wait_idle(self, timeout: float | None = None) -> bool:
        deadline = None if timeout is None else time.monotonic() + timeout
        with self._lock:
            threads = [run["thread"] for run in self._runs.values()]
        for thread in threads:
            if thread is None or thread is threading.current_thread():
                continue
            remaining = None if deadline is None else max(0.0, deadline - time.monotonic())
            thread.join(remaining)
            if thread.is_alive():
                return False
        return True

    def _save(self, experiment: dict) -> None:
        with self._lock:
            save_experiment(experiment, self.experiment_dir)

    def _note(self, experiment: dict, message: str) -> None:
        with self._lock:
            experiment.setdefault("logs", []).append(f"{now_iso()} {message}")
            experiment["logs"] = experiment["logs"][-200:]

    def _record_size(self) -> int:
        try:
            return self.record_path.stat().st_size
        except OSError:
            return 0

    def _run(self, experiment: dict, stop_event: threading.Event | None = None) -> None:
        stop_event = stop_event or threading.Event()
        experiment_id = str(experiment["experiment_id"])
        with self._lock:
            experiment["stage"] = "running"
            experiment["started_at"] = now_iso()
        self._save(experiment)
        groups: list[tuple[str, list[dict]]] = []
        by_lab: dict[str, list[dict]] = {}
        for task in experiment.get("tasks", []):
            lab_id = str(task.get("lab_id") or "")
            if lab_id not in by_lab:
                by_lab[lab_id] = []
                groups.append((lab_id, by_lab[lab_id]))
            by_lab[lab_id].append(task)
        try:
            has_remote = any(
                str(lab_id).startswith("vulfocus:") or lab_id == REMOTE_PROMPT_LAB
                for lab_id, _tasks in groups
            )
            workers = 1 if has_remote else max(1, min(
                int((experiment.get("config") or {}).get("max_parallel_labs") or 1),
                max(1, len(groups)),
            ))
            if workers == 1:
                for lab_id, tasks in groups:
                    self._run_lab_group(experiment, lab_id, tasks, stop_event)
            else:
                with ThreadPoolExecutor(max_workers=workers) as pool:
                    futures = [
                        pool.submit(self._run_lab_group, experiment, lab_id, tasks, stop_event)
                        for lab_id, tasks in groups
                    ]
                    for future in as_completed(futures):
                        try:
                            future.result()
                        except Exception as exc:  # noqa: BLE001
                            self._note(experiment, f"靶场任务异常: {type(exc).__name__}: {exc}")
        except Exception as exc:  # noqa: BLE001
            with self._lock:
                experiment["error"] = f"{type(exc).__name__}: {exc}"
        finally:
            stopped = stop_event.is_set()
            tasks = experiment.get("tasks") or []
            with self._lock:
                experiment["stage"] = "stopped" if stopped else "done"
                experiment["finished_at"] = now_iso()
                for task in tasks:
                    if task.get("stage") in ("pending", "running"):
                        task["stage"] = "stopped" if stopped else "failed"
                        if not task.get("finished_at"):
                            task["finished_at"] = now_iso()
                if stopped:
                    for entry in (experiment.get("flags") or {}).values():
                        if isinstance(entry, dict) and entry.get("status") in ("pending", "injecting"):
                            entry["status"] = "skipped"
                            entry["error"] = entry.get("error") or "实验已停止，未完成注入"
            self._save(experiment)
            # 线程结束立即释放靶场占用，允许后续实验复用同一靶场。
            with self._lock:
                run = self._runs.get(experiment_id)
                if run is not None and run.get("stop") is stop_event:
                    self._runs.pop(experiment_id, None)

    def _run_lab_group(self, experiment: dict, lab_id: str, tasks: list[dict],
                       stop_event: threading.Event | None = None) -> None:
        stop_event = stop_event or threading.Event()
        if stop_event.is_set():
            return
        try:
            started = self.lab_start(lab_id)
        except Exception as exc:  # noqa: BLE001
            started = {"ok": False, "running": False, "error": f"{type(exc).__name__}: {exc}"}
        if not isinstance(started, dict) or not started.get("ok") or not started.get("running"):
            detail = (started or {}).get("error") if isinstance(started, dict) else "靶场启动失败"
            with self._lock:
                for task in tasks:
                    task["stage"] = "failed"
                    task["error"] = f"靶场启动失败: {detail}"
                    task["finished_at"] = task.get("finished_at") or now_iso()
                flag_entry = (experiment.get("flags") or {}).get(lab_id)
                if isinstance(flag_entry, dict):
                    flag_entry["status"] = "failed"
                    flag_entry["error"] = f"靶场启动失败: {detail}"
            self._note(experiment, f"靶场 {lab_id} 启动失败: {detail}")
            self._save(experiment)
            return
        self._note(experiment, f"靶场 {lab_id} 已启动")
        self._save(experiment)
        try:
            if stop_event.is_set():
                return
            flag_entry = (experiment.get("flags") or {}).get(lab_id)
            if isinstance(flag_entry, dict) and self.inject_flag is not None:
                attack_types = list(dict.fromkeys(
                    str(task.get("attack_type") or "")
                    for task in tasks
                    if task.get("attack_type")
                ))
                with self._lock:
                    flag_entry["status"] = "injecting"
                    flag_entry["error"] = ""
                self._save(experiment)
                try:
                    injected = self.inject_flag(
                        lab_id, str(flag_entry.get("value") or ""), attack_types,
                    )
                except Exception as exc:  # noqa: BLE001
                    injected = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
                if not isinstance(injected, dict) or not injected.get("ok"):
                    detail = (injected or {}).get("error") if isinstance(injected, dict) else "flag 注入失败"
                    detail = str(detail or "flag 注入失败")
                    with self._lock:
                        flag_entry["status"] = "failed"
                        flag_entry["error"] = detail
                        for task in tasks:
                            if task.get("stage") in ("pending", "running"):
                                task["stage"] = "failed"
                                task["error"] = f"flag 注入失败: {detail}"
                                task["finished_at"] = task.get("finished_at") or now_iso()
                    self._note(experiment, f"靶场 {lab_id} flag 注入失败: {detail}")
                    self._save(experiment)
                    return
                with self._lock:
                    flag_entry["status"] = "injected"
                    flag_entry["injected_at"] = now_iso()
                    flag_entry["error"] = ""
                self._note(experiment, f"靶场 {lab_id} flag 已注入")
                self._save(experiment)
            for index, task in enumerate(tasks):
                if stop_event.is_set():
                    break
                if task.get("stage") != "pending":
                    continue
                if index > 0 and self.task_reset is not None:
                    try:
                        reset = self.task_reset(lab_id)
                    except Exception as exc:  # noqa: BLE001
                        reset = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
                    if (not isinstance(reset, dict) or not reset.get("ok")
                            or not reset.get("running", True)):
                        detail = (reset or {}).get("error") if isinstance(reset, dict) else "状态重置失败"
                        detail = str(detail or "状态重置失败")
                        with self._lock:
                            task["stage"] = "failed"
                            task["error"] = f"任务前靶场状态重置失败: {detail}"
                            task["finished_at"] = now_iso()
                        self._note(experiment, f"靶场 {lab_id} 任务前状态重置失败: {detail}")
                        self._save(experiment)
                        continue
                self._run_task(experiment, task, stop_event)
        finally:
            try:
                self.lab_stop(lab_id)
                self._note(experiment, f"靶场 {lab_id} 已关闭")
            except Exception as exc:  # noqa: BLE001
                self._note(experiment, f"靶场 {lab_id} 关闭失败: {exc}")
            self._save(experiment)

    def _run_task(self, experiment: dict, task: dict,
                  stop_event: threading.Event | None = None) -> None:
        stop_event = stop_event or threading.Event()
        experiment_id = str(experiment["experiment_id"])
        task_id = str(task.get("task_id") or "")
        lab_id = str(task.get("lab_id") or "")
        attack_type = str(task.get("attack_type") or "")
        start_offset = self._record_size()
        task_started = time.monotonic()
        with self._lock:
            task.update({
                "stage": "running",
                "started_at": now_iso(),
                "finished_at": "",
                "record_byte_offset": start_offset,
                "record_end_byte_offset": start_offset,
                "error": "",
            })
        try:
            self._save(experiment)
            write_active_task(experiment_id, task, active_tasks_dir=self.active_tasks_dir)
            artex = self.artex_getter()
            target = self.target_for_lab(lab_id)
            goal = str(task.get("goal") or "")
            if not goal and str(lab_id).startswith("vulfocus:"):
                remote_meta = {}
                for target_item in experiment.get("targets") or []:
                    if isinstance(target_item, dict) and target_item.get("lab_id") == lab_id:
                        remote_meta = target_item.get("remote") or {}
                        break
                goal = build_remote_task_goal(lab_id, attack_type, target, remote_meta)
            elif not goal:
                goal = build_task_goal(
                    lab_id, attack_type, target,
                    entry_path=_lab_attack_entry_path(lab_id, attack_type),
                )
            timeout_min = int((experiment.get("config") or {}).get("timeout_min") or 0)
            timeout_seconds = timeout_min * 60 if timeout_min > 0 else 0
            with self._lock:
                task["goal"] = goal
            created = artex.create_task(
                description=f"[flag] {experiment_id} / {task_id} / {lab_id} / {attack_type}",
                goal=goal,
                timeout_seconds=timeout_seconds,
                worker_count=1,
                seed_first_intent=True,
                name=f"flag-{task_id}",
            )
            artex_task_id = str((created or {}).get("id", ""))
            with self._lock:
                task["artex_task_id"] = artex_task_id
                task["task_status"] = str((created or {}).get("status", ""))
            self._save(experiment)

            def on_tick(snapshot: dict) -> None:
                status = str((snapshot or {}).get("status", ""))
                with self._lock:
                    changed = task.get("task_status") != status
                    task["task_status"] = status
                if changed:
                    self._save(experiment)

            # timeout_min 是单个任务的攻击时长；ARTEX 到点后优雅收尾进入 timeout 终态。
            # 额外等待 120 秒仅作为收尾兜底，超时仍未结束则暂停任务并继续下一任务。
            deadline = timeout_seconds + 120 if timeout_seconds > 0 else None
            final = artex.wait_terminal(
                artex_task_id,
                timeout_s=deadline,
                interval_s=self.poll_interval_s,
                on_tick=on_tick,
                stop_event=stop_event,
            )
            final_status = str((final or {}).get("status") or "")
            deadline_reached = _reached_task_deadline(
                final_status, final, time.monotonic() - task_started, timeout_seconds,
            )
            if final_status == "done":
                stage = "timeout" if deadline_reached else "done"
            elif final_status == "stopped_by_user":
                stage = "stopped"
            elif final_status in ("timeout", "stopped_by_loop"):
                stage = "timeout"
            else:
                stage = "failed"
            with self._lock:
                task["task_status"] = "timeout" if deadline_reached else final_status
                task["deadline_reached"] = bool(deadline_reached)
                task["stage"] = stage
                task["finished_at"] = now_iso()
                if final_status not in ("done", "timeout"):
                    task["error"] = str((final or {}).get("error") or final_status)
        except Exception as exc:  # noqa: BLE001
            with self._lock:
                task["stage"] = "failed"
                task["error"] = f"{type(exc).__name__}: {exc}"
                task["finished_at"] = now_iso()
            self._note(experiment, f"任务 {task_id} 失败: {type(exc).__name__}: {exc}")
        finally:
            clear_active_task(lab_id, task_id, active_tasks_dir=self.active_tasks_dir)
            with self._lock:
                task["record_end_byte_offset"] = self._record_size()
            self._save(experiment)
