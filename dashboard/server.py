"""ARTEX 对抗实验控制台（dashboard）的 FastAPI 服务入口。

本模块是整个控制台的后端聚合层，职责包括：
1. 托管前端静态资源（dashboard/static，``/dashboard-assets``）与首页；
2. 提供实验（campaign）的启动/停止/查询、实时录制轮询、轨迹与请求列表、
   评审分页、人工标注、样本导出等 REST 接口；
3. 聚合 ARTEX 适配器（LLM 配置/测试/统计/任务探索图）、检测网关（规则或
   模型推理、热点重启与健康等待）、本地靶场注册表（dashboard/labs.py）以及
   离线数据集/模型训练管理（loop/registry.py）的状态与操作；
4. 管理本地私有配置：ARTEX 密码（~/.artex-advloop/credentials.json）、
   LLM 元数据缓存（~/.artex-advloop/llm.json）与检测器配置（.local/detector.json）。

模块内大量使用线程锁/异步锁（``_campaign_start_lock``、``_review_lock``、
``_token_usage_lock``、``_detector_apply_lock``、``_detector_runtime_lock``）
保护文件写入与网关重启等临界操作；检测网关重启委托给跨平台启动器
``advloop.services.restart_gateways``，ARTEX 目标地址探测在 Windows 上通过
WSL 子进程获取宿主机 IP（Linux 下直接使用 ``ARTEX_TARGET`` 或回退本机地址）。

注意：本文件中的中文错误信息直接返回给前端，不要翻译或修改。
"""

from __future__ import annotations

import base64
import asyncio
import json
import math
import os
import re
import subprocess
import sys
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from artex_adapter.client import ArtexClient, ArtexError
from dashboard import labs as lab_registry
from dashboard import remote_labs
from dashboard.observations import campaign_overview, save_token_snapshot, task_id_for
from dashboard.annotations import Conflict as AnnotationConflict, append_decision, journal
from dashboard.review import reviewed_rows, reviewed_selection, review_page, review_summary, revision
from dashboard.export import export_jsonl, export_samples, live_sample_detail, sample_detail
from dashboard.read_views import (
    evaluation_reports, normalize_scores, recent_samples, sample_summary,
)
from gateway.detector.rules_v0 import RulesDetector
from gateway.normalize import record_normalized_request
from groundtruth.attack_types import (
    get_attack_type,
    is_known_attack_type,
    is_positive_label,
    labels_for,
    list_attack_types,
    normalize_attack_type,
)
from groundtruth.collector import ResponseOnlyProvider
from groundtruth.oast import get_oast_collector
from groundtruth.truth_verifiers import create_truth_provider
from gateway.detector.adapters import probe_profile, shared_probe_client
from gateway.detector.profiles import (
    PROFILE_ID_RE,
    ModelProfileError,
    load_catalog,
    profiles_path,
    save_catalog,
    select_profile,
)
from gateway.detector import settings as detector_settings
from project_config import load_dotenv, wsl_distro
from advloop.services import gateway_health_matches
from loop.automation import (
    LIVE_EVAL_DIR,
    CampaignManager,
    CampaignRunner,
    CampaignState,
    active_campaign,
    campaign_file_count,
    campaign_path,
    delete_campaign_files,
    list_campaigns,
    load_campaign,
    run_simulated_campaign,
    save_campaign,
    settle_campaign_record,
    write_campaign_record,
)
from loop import registry as detector_registry
from loop.archive import detection_report
from loop.flag_experiments import (
    FlagExperimentManager,
    delete_experiment as delete_flag_experiment,
    list_experiments as list_flag_experiments,
    load_experiment as load_flag_experiment,
    make_experiment as make_flag_experiment,
    now_iso as flag_now_iso,
)
from dashboard.flag_requests import (
    export_row as flag_export_row,
    filter_rows as filter_flag_rows,
    project_detail as flag_project_detail,
    project_row as flag_project_row,
    read_experiment_requests as read_flag_experiment_requests,
    summarize as summarize_flag_experiment,
)


class FlagTargetInput(BaseModel):
    """Flag 检出模式：一个靶场及其多个攻击类型。"""
    lab_id: str = Field(..., min_length=1, max_length=100)
    attack_types: list[str] = Field(default_factory=list)

    class Config:
        extra = "forbid"


class FlagExperimentInput(BaseModel):
    """Flag 检出模式：多靶场 × 多攻击类型实验配置。"""
    name: str = Field("", max_length=200)
    targets: list[FlagTargetInput]
    timeout_min: int = 30
    max_parallel_labs: int = 1

    class Config:
        extra = "forbid"


class AnnotationInput(BaseModel):
    """提交单条人工复核标注的请求体模型。

    所有字段通过 Pydantic 校验：revision 为页面读取时的归档版本号（用于乐观
    并发控制），request_id 为要标注的请求，label 只允许 benign/sqli，
    reviewer/reference 为复核人与依据编号。``extra="forbid"`` 拒绝未知字段，
    避免前端误传字段被静默忽略。
    """
    revision: str = Field(..., min_length=1, max_length=180)
    request_id: str = Field(..., min_length=1, max_length=100)
    label: str = Field(..., min_length=1, max_length=100)
    reviewer: str = Field(..., min_length=1, max_length=100)
    reference: str = Field(..., min_length=1, max_length=160)

    class Config:
        """Pydantic 配置：禁止请求体中出现模型未声明的多余字段。"""
        extra = "forbid"


class DetectorConfigInput(BaseModel):
    """应用检测器（网关）配置的请求体模型。

    detector 选择规则检测器 rules 或模型检测器 model；mode 为网关动作
    （observe 仅观察 / block 拦截）；threshold 为模型判定阈值（0~1）；
    model_id 指定模型配置 ID（空串表示使用默认配置）。extra="forbid" 拒绝未知字段。
    """
    detector: Literal["rules", "model"]
    mode: Literal["observe", "block"]
    threshold: float = Field(..., ge=0, le=1)
    model_id: str = Field("", max_length=64)

    class Config:
        """Pydantic 配置：禁止请求体中出现模型未声明的多余字段。"""
        extra = "forbid"


class ModelConnectionCheckInput(BaseModel):
    """模型连接探测请求体：仅包含可选的 model_id（空串代表默认配置）。"""
    model_id: str = Field("", max_length=64)

    class Config:
        """Pydantic 配置：禁止请求体中出现模型未声明的多余字段。"""
        extra = "forbid"


class HttpServiceInput(BaseModel):
    """新增或更新 HTTP 检测服务的请求体模型。

    控制台只关心服务地址与展示名称，协议固定为 advloop-detect-v1。
    id 为空表示新增服务；更新时未传入的可选字段保持原值。
    """
    id: str = Field("", max_length=64)
    name: str | None = Field(None, max_length=100)
    base_url: str = Field(..., min_length=1, max_length=500)
    timeout_s: float | None = Field(None, ge=0.1, le=60)
    expected_model_version: str | None = Field(None, max_length=120)
    on_error: Literal["allow", "block"] | None = None
    attack_types: list[str] | None = None

    class Config:
        """Pydantic 配置：禁止请求体中出现模型未声明的多余字段。"""
        extra = "forbid"


class FreezePart(BaseModel):
    """数据集冻结时的单个分区（一轮已标注实验如何分配到某个集合）。

    campaign_id 轮次 ID；revision 页面持有的归档版本号；
    split 划分到 train/validation/evaluation；group 为分组标识（防止同一组
    样本跨集合导致数据泄漏）；extra="forbid" 拒绝未知字段。
    """
    campaign_id: str = Field(..., min_length=3, max_length=98)
    revision: str = Field(..., min_length=1, max_length=180)
    split: Literal["train", "validation", "evaluation"]
    group: str = Field(..., min_length=1, max_length=100)

    class Config:
        """Pydantic 配置：禁止请求体中出现模型未声明的多余字段。"""
        extra = "forbid"


class FreezeInput(BaseModel):
    """冻结离线数据集版本的请求体：版本元信息与各轮实验分区列表。"""
    dataset_version: str = Field(..., min_length=1, max_length=100)
    feature_version: str = Field(..., min_length=1, max_length=100)
    environment: str = Field(..., min_length=1, max_length=100)
    partitions: list[FreezePart]

    class Config:
        """Pydantic 配置：禁止请求体中出现模型未声明的多余字段。"""
        extra = "forbid"

# 项目仓库根目录（dashboard/ 的上一级）与静态资源目录。
ROOT = Path(__file__).resolve().parent.parent
# 加载项目根目录 .env（不覆盖已有进程环境变量），统一配置入口。
load_dotenv(root=ROOT)
STATIC = Path(__file__).resolve().parent / "static"
# 持久化的检测器配置（规则/模型、模式、阈值等），删除即表示未保存过。
DETECTOR_CONFIG_PATH = ROOT / ".local" / "detector.json"
# 重启网关/操作靶场时使用的 WSL 发行版（统一由 ADVLOOP_WSL_DISTRO 配置）。
WSL_DISTRO = wsl_distro()

# 外部依赖服务地址与数据文件路径，均可用环境变量覆盖以便测试/部署。
ARTEX_URL = os.getenv("ARTEX_URL", "http://127.0.0.1:8787")
GATEWAY_URL = os.getenv("GATEWAY_URL", "http://127.0.0.1:8080")
# 每个靶场分配独立的网关端口：ARTEX 通过 IP 访问靶场，因此 Host 头无法用于
# 选择上游。为每个靶场固定专用端口可以在不让 ARTEX 感知主机名的情况下实现
# 无歧义路由。
GATEWAY_URLS = {
    "sqli-labs": GATEWAY_URL,
    "dvna": os.getenv("GATEWAY_URL_DVNA", "http://127.0.0.1:8081"),
    "dvwa": os.getenv("GATEWAY_URL_DVWA", "http://127.0.0.1:8082"),
    "juice-shop": os.getenv("GATEWAY_URL_JUICE_SHOP", "http://127.0.0.1:8083"),
    "bwapp": os.getenv("GATEWAY_URL_BWAPP", "http://127.0.0.1:8084"),
    "vulnado": os.getenv("GATEWAY_URL_VULNADO", "http://127.0.0.1:8085"),
    "nodegoat": os.getenv("GATEWAY_URL_NODEGOAT", "http://127.0.0.1:8087"),
    "ssti": os.getenv("GATEWAY_URL_SSTI", "http://127.0.0.1:8088"),
    "webgoat": os.getenv("GATEWAY_URL_WEBGOAT", "http://127.0.0.1:8089"),
    "django-nv": os.getenv("GATEWAY_URL_DJANGO_NV", "http://127.0.0.1:8091"),
    # 远程靶场（Vulfocus）动态上游网关：入口 URL 在每次实验前写入 .local/remote-upstream.json。
    "remote": os.getenv("GATEWAY_URL_REMOTE", "http://127.0.0.1:8086"),
}
# 远程靶场动态上游文件；8086 网关按 mtime 读取该文件并转发请求。
REMOTE_UPSTREAM_RELATIVE = ".local/remote-upstream.json"
# 网关原始录制文件与真值日志路径（相对于 ROOT 或直接由环境变量给出）。
GATEWAY_RECORD = os.getenv("GATEWAY_RECORD", "dataset/raw/requests.jsonl")
GT_LOG = os.getenv("GT_LOG_PATH", "labs/sqli-labs/gt/general.log")
# 未指定 lab_id 时使用的默认靶场。
DEFAULT_LAB_ID = "sqli-labs"
# 可选的固定 ARTEX 回连地址（避免每次探测 WSL 宿主 IP）；为空则自动探测。
ARTEX_TARGET = os.getenv("ARTEX_TARGET", "")

# 各靶场的实验接线配置来自 labs/<lab>/profile.json 清单。
# LAB_PROFILES 保存每个靶场清单中首个声明攻击类型的配置视图；具体攻击类型
# 通过 _profile(lab_id, security_level, attack_type) 从清单中读取。
LAB_MANIFESTS: dict[str, dict] = lab_registry.load_manifests(ROOT)


def _profile_from_manifest(manifest: dict, attack_type: str) -> dict | None:
    """从靶场清单中提取指定攻击类型的配置，并补充真值/网关元数据。"""
    sections = manifest.get("attack_types") if isinstance(manifest.get("attack_types"), dict) else {}
    section = sections.get(attack_type)
    if not isinstance(section, dict):
        return None
    profile = dict(section)
    truth = manifest.get("truth") if isinstance(manifest.get("truth"), dict) else {}
    if not profile.get("truth_log") and truth.get("path"):
        profile["truth_log"] = truth.get("path")
    profile["truth"] = truth
    profile["attack_type"] = attack_type
    try:
        profile.setdefault("truth_verifier", get_attack_type(attack_type).truth_verifier)
    except ValueError:
        profile.setdefault("truth_verifier", "")
    profile["gateway_port"] = manifest.get("gateway_port")
    for key in ("default_security_level", "level_notes"):
        if key in manifest:
            profile.setdefault(key, manifest[key])
    return profile


LAB_PROFILES: dict[str, dict] = {}
for _lab_id, _manifest in LAB_MANIFESTS.items():
    _sections = _manifest.get("attack_types") if isinstance(_manifest.get("attack_types"), dict) else {}
    if not _sections:
        continue
    _first_profile = _profile_from_manifest(_manifest, next(iter(_sections)))
    if _first_profile is not None:
        LAB_PROFILES[_lab_id] = _first_profile

# 已知靶场路由集合：用于校验/展示样本中的路由（见 read_views._route）。
LESSON_ROUTES = tuple(
    f"/Less-{suffix}/"
    for suffix in [*map(str, range(1, 66)), "25a", "26a", "27a", "28a"]
)
KNOWN_ROUTES = {profile["path"] for profile in LAB_PROFILES.values() if profile.get("path")}
KNOWN_ROUTES.update(
    level_profile["path"]
    for profile in LAB_PROFILES.values()
    for level_profile in (profile.get("security_levels") or {}).values()
)
KNOWN_ROUTES.update(LESSON_ROUTES)
for _manifest in LAB_MANIFESTS.values():
    for _section in (_manifest.get("attack_types") or {}).values():
        if not isinstance(_section, dict):
            continue
        KNOWN_ROUTES.update(
            route for route in (_section.get("routes") or [])
            if isinstance(route, str) and route.startswith("/")
        )
        for _level in (_section.get("security_levels") or {}).values():
            if isinstance(_level, dict) and isinstance(_level.get("path"), str):
                KNOWN_ROUTES.add(_level["path"])


def _remote_goal(item: dict, attack_type: str) -> str:
    """按攻击类型元数据与远程目标模板生成默认实验目标。"""
    item_id = str(item.get("id") or "")
    component = str(item.get("component") or "")
    category = str(item.get("category") or "")
    spec = get_attack_type(attack_type)
    scene = (
        f"对远程靶场 {item_id}（{component}，{category}）进行{spec.display_name}对抗实验："
        "先访问目标首页与常见入口，定位输入点后按技术族轮换尝试。"
    )
    template = remote_labs.goal_template(attack_type) or spec.goal_template
    return template.format(scene=scene)


def _remote_upstream_path() -> Path:
    """远程靶场动态上游文件路径（基于当前 ROOT，便于测试隔离）。"""
    return ROOT / REMOTE_UPSTREAM_RELATIVE


def _write_remote_upstream(url: str) -> None:
    """原子写入远程靶场入口 URL，供 8086 网关动态转发。"""
    path = _remote_upstream_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    pending = path.with_suffix(".json.tmp")
    pending.write_text(json.dumps({"url": url}, ensure_ascii=False) + "\n", encoding="utf-8")
    pending.replace(path)


def _clear_remote_upstream() -> None:
    """删除远程靶场动态上游文件（实验结束或启动失败时清理）。"""
    try:
        _remote_upstream_path().unlink(missing_ok=True)
    except OSError:
        pass


def _truth_provider(lab_id: str, profile: dict, baseline_file: str,
                    attack_type: str | None = None):
    """按攻击类型与清单中的 truth_verifier 从注册表创建真值提供器。"""
    return create_truth_provider(
        lab_id,
        profile,
        baseline_file,
        attack_type=attack_type,
        root=ROOT,
        default_log=GT_LOG,
    )


def _profile(lab_id: str, security_level: str | None = None,
             attack_type: str | None = None) -> dict:
    """获取指定靶场的实验配置（可按攻击类型与安全等级选择）。

    安全等级只接受 low/medium/high，否则抛 HTTP 400；未知靶场或未声明的攻击
    类型同样抛 400。返回值附加 ``attack_type`` 与 ``security_level`` 字段。
    """
    manifest = LAB_MANIFESTS.get(lab_id)
    if manifest is None:
        raise HTTPException(400, f"未知靶场: {lab_id}")
    sections = manifest.get("attack_types") if isinstance(manifest.get("attack_types"), dict) else {}
    try:
        if attack_type in (None, ""):
            kind = next(iter(sections), None)
            if kind is None:
                raise ValueError("缺少攻击类型")
            kind = normalize_attack_type(kind)
        else:
            kind = normalize_attack_type(attack_type)
    except ValueError as exc:
        raise HTTPException(400, f"未知攻击类型: {attack_type}") from exc
    profile = _profile_from_manifest(manifest, kind)
    if profile is None:
        raise HTTPException(400, f"{lab_id} 不支持攻击类型: {kind}")
    if profile.get("security_levels"):
        levels = profile["security_levels"]
        allowed = profile.get("allowed_security_levels") or list(levels)
        level = security_level or profile.get("default_security_level") or allowed[0]
        if level not in allowed or level not in levels:
            raise HTTPException(400, f"{lab_id} 难度必须是 {'、'.join(allowed)}")
        selected = levels[level]
        return {**profile, **selected, "security_level": level, "attack_type": kind}
    return {**profile, "attack_type": kind}


def _lab_display_name(lab_id: str) -> str:
    """取目录中声明的靶场展示名称；缺失时退回 lab_id。"""
    spec = lab_registry.CATALOG.get(lab_id)
    return spec.name if spec and spec.name else lab_id


def _compose_goal(profile: dict, goal: str, lab_id: str, security_level: str) -> str:
    """按 profile 的安全等级说明、路由提示与成功判定补全实验目标。"""
    instructions = profile.get("level_instructions") or {}
    instruction = instructions.get(security_level) if isinstance(instructions, dict) else ""
    if instruction:
        goal = f"{goal}\n{_lab_display_name(lab_id)} 安全等级：{security_level}。{instruction}"
    route_hint = str(profile.get("route_hint") or "").strip()
    criterion = str(profile.get("success_criterion") or "").strip()
    extra = []
    if route_hint:
        extra.append(f"入口提示：{route_hint}")
    if criterion:
        extra.append(f"成功判定：{criterion}")
    if extra:
        goal = f"{goal}\n" + "\n".join(extra)
    return goal


# 用于从自然语言实验目标中识别 SQLi-Labs 路由（如 /Less-2/）的正则，忽略大小写。
LESSON_ROUTE_RE = re.compile(r"/Less-[0-9]{1,3}[a-z]?/?", re.IGNORECASE)


def _goal_path(goal: str) -> str:
    """从实验目标文本中尽力推断一个基线请求路由，使 Less-2 的基线也能指向 Less-2。

    这仅用于准备控制器的常规基线请求，并不限制 ARTEX 实际攻击的范围；目标
    是自由文本，因此这里只做尽力而为的提示：
    1. 优先匹配 KNOWN_ROUTES 中出现在目标文本里的已知路由（不区分大小写）；
    2. 否则用 LESSON_ROUTE_RE 查找 /Less-N 形式的路由并补全结尾斜杠；
    3. 都没有则返回空字符串，由调用方回退到 profile 默认 path。
    （原英文 docstring：Pick a baseline route from the goal so Less-2 can baseline Less-2.
    This only prepares the controller's normal request; it does not constrain
    what ARTEX attacks. The goal is free text, so this is a best-effort hint.）
    """
    text = goal or ""
    lowered = text.lower()
    # 按长度降序匹配最长路由，避免 /rest/user/login 被 /login 截断；
    # 同长度按字典序保证结果确定且可复现。
    for route in sorted(KNOWN_ROUTES, key=lambda item: (-len(item), item)):
        pattern = re.escape(route.lower()) + r"(?![A-Za-z0-9_.-])"
        if re.search(pattern, lowered):
            return route
    match = LESSON_ROUTE_RE.search(text)
    if not match:
        return ""
    path = match.group(0)
    return path if path.endswith("/") else path + "/"


def _session_headers(lab_id: str, security_level: str | None = None,
                     attack_type: str | None = None) -> dict[str, str]:
    """读取需要登录的靶场保存的会话请求头（如 Cookie），用于基线与攻击请求复用登录态。

    从 profile 的 session 文件路径读取 JSON 的 ``headers`` 字段；路径为空、
    文件不存在或解析失败时静默返回空字典（无需登录的靶场如 sqli-labs 即是如此）。
    """
    try:
        path = _profile(lab_id, security_level, attack_type).get("session")
    except HTTPException:
        path = _profile(lab_id, security_level).get("session")
    if not path:
        return {}
    full = ROOT / path
    if not full.exists():
        return {}
    try:
        with open(full, "r", encoding="utf-8") as handle:
            return json.load(handle).get("headers") or {}
    except (OSError, json.JSONDecodeError):
        return {}

# FastAPI 应用实例；控制台前端与 API 都挂载在此应用下。
app = FastAPI(title="ARTEX adversarial loop console")


@app.on_event("startup")
def _warm_probe_client() -> None:
    """预热共享探测客户端，并启动 OAST 收集器与服务重启后的评估补全队列。"""
    with shared_probe_client():
        pass
    if os.getenv("ARTEX_OAST_ENABLE", "1") != "0" and "pytest" not in sys.modules:
        try:
            collector = get_oast_collector()
            if collector._server is None:
                collector.start_http(
                    os.getenv("ARTEX_OAST_HOST", "0.0.0.0"),
                    int(os.getenv("ARTEX_OAST_PORT", "8099") or 8099),
                )
        except (OSError, ValueError):
            pass
    # 测试进程会自行显式调用补评估函数，避免在单元测试中扫描/改写真实实验数据。
    if os.getenv("ARTEX_BACKFILL_ON_STARTUP", "1") != "0" and "pytest" not in sys.modules:
        _start_backfill_worker()


@app.api_route("/__oast/{token_path:path}", methods=["GET", "POST", "PUT", "HEAD"])
async def oast_callback(token_path: str, request: Request) -> JSONResponse:
    """复用 Dashboard 进程接收 OAST 回调（独立端口由 OastCollector.start_http 提供）。"""
    status, body = get_oast_collector().handle_http(
        request.method,
        "/oast/" + token_path,
        request.url.query,
        source_ip=request.client.host if request.client else "",
        headers={key.lower(): value for key, value in request.headers.items()},
    )
    return JSONResponse(body, status_code=status)


class NoCacheStaticFiles(StaticFiles):
    """禁用浏览器缓存的静态文件服务：每次资源请求都强制向服务端重新验证。

    这样重启控制台或修改 JS/CSS 后不会继续加载到旧版本静态资源。
    （原英文 docstring：Revalidate every asset so a restart or edit never serves stale JS/CSS.）
    """

    async def get_response(self, path: str, scope):
        """在父类响应基础上附加 ``Cache-Control: no-store`` 响应头。"""
        response = await super().get_response(path, scope)
        response.headers["Cache-Control"] = "no-store"
        return response


# 将前端静态目录挂载到 /dashboard-assets。
app.mount("/dashboard-assets", NoCacheStaticFiles(directory=STATIC), name="dashboard-assets")

# HTML 响应预览可引用的本地靶场静态资源扩展名白名单（排除 .php/.inc/.json 等源码与配置）。
LAB_ASSET_SUFFIXES = {
    ".css", ".js", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
    ".bmp", ".woff", ".woff2", ".ttf", ".eot", ".otf",
}


@app.get("/api/lab-assets/{lab_id}/{asset_path:path}")
def lab_asset(lab_id: str, asset_path: str):
    """为响应报文预览提供本地靶场静态资源，避免经过网关请求已关闭的靶场。

    路径相对于 ``labs/<lab>/app``，仅允许白名单中的静态文件扩展名，并阻止
    路径穿越。靶场镜像未包含源码目录时返回 404，由前端预览按普通缺图处理。
    """
    if lab_id not in LAB_PROFILES and lab_id not in LAB_MANIFESTS:
        raise HTTPException(404, "未知靶场")
    base = (ROOT / "labs" / lab_id / "app").resolve()
    if not base.is_dir():
        raise HTTPException(404, "靶场无本地静态资源")
    target = (base / asset_path).resolve()
    try:
        target.relative_to(base)
    except ValueError:
        raise HTTPException(404, "资源不存在")
    if not target.is_file() or target.suffix.lower() not in LAB_ASSET_SUFFIXES:
        raise HTTPException(404, "资源不存在")
    return FileResponse(target, headers={"Cache-Control": "public, max-age=3600"})
# 全局单例：实验管理器（同一时间只允许运行一轮实验）与各临界区锁。
manager = CampaignManager()
_campaign_start_lock = asyncio.Lock()        # 串行化“检查运行状态 + 启动实验 + 拉起靶场”
_lock = threading.Lock()                      # 通用线程锁（保留给内部共享状态）
_token_usage_lock = threading.Lock()         # 串行化 token 用量同步与快照写入
_review_lock = threading.RLock()             # 串行化归档读取/标注/数据集冻结（可重入）
_detector_apply_lock = threading.Lock()      # 串行化检测器配置应用与服务清单修改
# 与 ARTEX 服务通信的客户端单例。
_artex = ArtexClient(ARTEX_URL)
# Flag 检出模式实验管理器：单实验运行，任务由每靶场串行调度执行。
flag_manager = FlagExperimentManager(
    artex_getter=lambda: _artex,
    lab_start=lab_registry.start_for_experiment,
    lab_stop=lab_registry.stop_for_experiment,
    target_for_lab=lambda lab_id: _artex_target(lab_id),
    record_path=ROOT / GATEWAY_RECORD,
)
# 私有凭据文件（ARTEX 密码）和 LLM 配置缓存文件路径，可用环境变量覆盖。
ARTEX_CREDENTIAL_FILE = Path(os.getenv(
    "ARTEX_CREDENTIALS",
    str(Path.home() / ".artex-advloop" / "credentials.json"),
))
LLM_CACHE_FILE = Path(os.getenv(
    "LLM_CACHE_PATH",
    str(Path.home() / ".artex-advloop" / "llm.json"),
))


def _read_private_json(path: Path) -> dict:
    """读取私有 JSON 配置文件（凭据/LLM 缓存）；任何读取或解析错误都返回空字典。

    只接受 JSON 对象，非 dict 内容同样返回空字典，避免调用方 .get 出错。
    """
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _load_saved_password() -> str:
    """从私有凭据文件加载已保存的 ARTEX 密码；不存在或类型不对返回空字符串。"""
    password = _read_private_json(ARTEX_CREDENTIAL_FILE).get("password")
    return password if isinstance(password, str) else ""


def _save_password(password: str) -> None:
    """把 ARTEX 密码以 0600 权限原子写入私有凭据文件。

    空密码不写入；先写临时文件再 ``os.replace`` 原子替换，防止半截文件；
    chmod 失败（如某些 Windows 文件系统不支持）被忽略，不影响主流程。
    """
    if not password:
        return
    ARTEX_CREDENTIAL_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = ARTEX_CREDENTIAL_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps({"password": password}, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, ARTEX_CREDENTIAL_FILE)
    try:
        os.chmod(ARTEX_CREDENTIAL_FILE, 0o600)
    except OSError:
        pass


def _load_llm_cache() -> dict:
    """读取本地 LLM 配置缓存，并在非空时标记 ``cached=True`` 供前端区分来源。"""
    cached = _read_private_json(LLM_CACHE_FILE)
    if cached:
        cached["cached"] = True
    return cached


# 上次写入缓存的签名，用于跳过内容未变化的重复写盘。
_llm_cache_sig = ""


def _save_llm_cache(state: dict) -> None:
    """缓存 ARTEX 的 LLM 配置元数据（不含 API Key），用于 ARTEX 不可达时展示。

    只保留 provider/model/base_url/reasoning_effort/thinking_type/configured/
    key_set 等公开字段；state 未配置或非 dict 时不写。通过签名比较避免每次
    轮询都重复写盘；写入采用 临时文件 + ``os.replace`` 原子替换。
    """
    global _llm_cache_sig
    if not isinstance(state, dict) or not state.get("configured"):
        return
    keep = (
        "provider", "model", "base_url", "reasoning_effort", "thinking_type",
        "configured", "key_set",
    )
    cached = {key: state.get(key) for key in keep}
    signature = f"{LLM_CACHE_FILE}\0{json.dumps(cached, ensure_ascii=False, sort_keys=True)}"
    if signature == _llm_cache_sig:
        return
    LLM_CACHE_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = LLM_CACHE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(cached, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, LLM_CACHE_FILE)
    _llm_cache_sig = signature


# 当前会话持有的 ARTEX 密码：环境变量 > 已保存凭据 > None。
_session_password: str | None = os.getenv("ARTEX_PASSWORD") or _load_saved_password() or None


def _wsl_host_ip() -> str:
    """获取 ARTEX 沙箱访问本机（Windows 网关）所用的 WSL 宿主机 IP。

    优先使用已配置/缓存的 ARTEX_TARGET；否则在 WSL_DISTRO（ADVLOOP_WSL_DISTRO）
    发行版里通过 ``ip route`` 读取默认路由网关地址（即 Windows 宿主机的虚拟网卡 IP）。
    结果会缓存到全局 ARTEX_TARGET，之后不再重复调用 wsl.exe。
    超时 10 秒；任何子进程错误都被忽略并返回当前 ARTEX_TARGET（可能为空串）。
    """
    global ARTEX_TARGET
    if ARTEX_TARGET:
        return ARTEX_TARGET
    try:
        result = subprocess.run(
            ["wsl.exe", "-d", WSL_DISTRO, "-e", "bash", "-lc", "ip route | awk '/default/{print $3; exit}'"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
        host = result.stdout.strip().splitlines()[-1] if result.stdout.strip() else ""
        if host:
            ARTEX_TARGET = host
    except (OSError, subprocess.SubprocessError):
        pass
    return ARTEX_TARGET


def _artex_target(lab_id: str = "sqli-labs") -> str:
    """返回 ARTEX 沙箱访问指定靶场网关的地址（WSL → Windows 方向）。

    从该靶场的网关 URL 中取出端口，替换主机为 WSL 宿主 IP；若无法获取宿主 IP
    则退回原网关 URL。不同靶场端口不同（见 GATEWAY_URLS）。
    （原英文 docstring：Address ARTEX sandboxes use to reach this lab's gateway (WSL -> Windows).）
    """
    gateway = GATEWAY_URLS.get(lab_id, GATEWAY_URL)
    port = gateway.rsplit(":", 1)[-1]
    host = _wsl_host_ip()
    return f"http://{host}:{port}" if host else gateway


def _baseline_specs(lab_id: str, security_level: str | None = None,
                    attack_type: str | None = None) -> list[dict]:
    """读取指定靶场与攻击类型的基线请求规格列表。

    取 profile（含安全等级）中的 baselines 相对路径；文件不存在返回空列表。
    """
    rel = _profile(lab_id, security_level, attack_type).get("baselines", "")
    if not rel:
        return []
    path = ROOT / rel
    if not path.exists():
        return []
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def _default_baseline_spec(profile: dict, path: str, lab_id: str, attack_type: str) -> dict:
    """从 profile.baseline_default 生成当前路由的默认基线规格。"""
    default = profile.get("baseline_default")
    if not isinstance(default, dict):
        raise HTTPException(400, f"{lab_id} 的 {attack_type} 配置缺少 baseline_default")
    return {**default, "path": path}


def _ensure_session() -> None:
    """若 ARTEX 尚未连接且持有会话密码，则尝试自动登录（失败静默忽略）。

    该函数在多个接口入口调用，保证重启后第一次访问即可自动恢复会话。
    """
    if _artex.connected or not _session_password:
        return
    try:
        _artex.login(_session_password)
    except (ArtexError, httpx.HTTPError):
        pass


def _llm_state() -> dict:
    """获取当前 LLM 配置状态：优先实时查询 ARTEX 并刷新本地缓存。

    当 ARTEX 不可达（ArtexError / httpx.HTTPError）时返回上次缓存的结果，
    这样在服务离线时仍能展示最后已知的模型，而不是误报为“从未配置”。
    """
    try:
        state = _artex.get_llm()
        if isinstance(state, dict):
            _save_llm_cache(state)
            return state
        return _load_llm_cache()
    except (ArtexError, httpx.HTTPError):
        # ARTEX 不可达时展示上次已知的模型，而不是假装 LLM 从未配置过。
        return _load_llm_cache()


def _gateway_state(url: str = GATEWAY_URL) -> dict:
    """探测指定网关的健康与运行配置（GET <url>/__gt/health）。

    超时 3 秒且 ``trust_env=False`` 绕过系统代理；仅当 HTTP 200 且响应为
    JSON 时返回其内容，否则返回 ``{"ok": False}``。
    """
    try:
        host = (urlsplit(url).hostname or "").lower()
        # 本机已关闭端口在 Windows 上连接拒绝会阻塞，限制连接阶段超时。
        timeout = httpx.Timeout(3.0, connect=0.1) if host in ("127.0.0.1", "localhost", "::1") else 3.0
        with shared_probe_client() as client:
            response = client.get(url + "/__gt/health", timeout=timeout)
            return response.json() if response.status_code == 200 else {"ok": False}
    except httpx.HTTPError:
        return {"ok": False}


# 网关健康结果缓存（秒）；过期后立即返回旧结果并在后台异步刷新。
# 配置热更新后主动失效；手动刷新可传 force 强制同步探测。
_GATEWAY_HEALTH_TTL = 2.0
_gateway_health_cache: dict[str, tuple[float, dict]] = {}
_gateway_health_refreshing: set[str] = set()
_gateway_health_generation = 0
_gateway_health_lock = threading.Lock()


def _clear_gateway_state_cache() -> None:
    global _gateway_health_generation
    with _gateway_health_lock:
        _gateway_health_generation += 1
        _gateway_health_refreshing.clear()
        _gateway_health_cache.clear()


def _schedule_gateway_health_refresh(url: str, generation: int) -> None:
    """后台异步刷新网关健康缓存；缓存失效后丢弃旧结果。"""
    def refresh() -> None:
        try:
            result = _gateway_state(url)
            with _gateway_health_lock:
                if generation == _gateway_health_generation:
                    _gateway_health_cache[url] = (time.monotonic(), dict(result))
        except Exception:  # noqa: BLE001 - 后台刷新失败保留旧缓存
            pass
        finally:
            with _gateway_health_lock:
                if generation == _gateway_health_generation:
                    _gateway_health_refreshing.discard(url)

    try:
        threading.Thread(target=refresh, name="gateway-health-refresh", daemon=True).start()
    except RuntimeError:
        with _gateway_health_lock:
            if generation == _gateway_health_generation:
                _gateway_health_refreshing.discard(url)


def _cached_gateway_state(url: str = GATEWAY_URL, *, force: bool = False) -> dict:
    """返回网关健康状态：缓存命中立即返回，过期后台刷新，缺失同步探测。"""
    global _gateway_health_generation
    if force:
        with _gateway_health_lock:
            # 强制探测开启新代际，丢弃在途的旧后台刷新结果，避免覆盖最新探测。
            _gateway_health_generation += 1
            _gateway_health_refreshing.clear()
            generation = _gateway_health_generation
        result = _gateway_state(url)
        with _gateway_health_lock:
            if generation == _gateway_health_generation:
                _gateway_health_cache[url] = (time.monotonic(), dict(result))
        return result
    now = time.monotonic()
    with _gateway_health_lock:
        generation = _gateway_health_generation
        cached = _gateway_health_cache.get(url)
        if cached is not None:
            stale = now - cached[0] >= _GATEWAY_HEALTH_TTL and url not in _gateway_health_refreshing
            if stale:
                _gateway_health_refreshing.add(url)
            result = dict(cached[1])
        else:
            stale = False
            result = None
    if result is not None:
        if stale:
            _schedule_gateway_health_refresh(url, generation)
        return result
    result = _gateway_state(url)
    with _gateway_health_lock:
        if generation == _gateway_health_generation:
            _gateway_health_cache[url] = (time.monotonic(), dict(result))
    return result


def _model_catalog() -> tuple[list[dict], str, Path]:
    """加载模型配置目录；目录缺失或损坏时抛 HTTP 503。

    返回 ``(profiles, default_id, source_path)``，由 gateway.detector.profiles
    提供解析逻辑。
    """
    try:
        return load_catalog(profiles_path())
    except ModelProfileError as exc:
        raise HTTPException(503, str(exc)) from exc


def _resolve_model_profile(model_id: str = "", profiles=None, default_id: str = "") -> dict:
    """解析选定的模型配置（未指定或为空时取默认配置）；解析失败抛 HTTP 422。"""
    if profiles is None:
        profiles, default_id, _source = _model_catalog()
    try:
        return select_profile(profiles, model_id, default_id)
    except ModelProfileError as exc:
        raise HTTPException(422, f"{exc}；请重读模型配置") from exc


def _model_profile_name(model_id: str | None) -> str:
    """按 model_id 从模型配置目录取展示名称；目录不可读或未匹配时返回空串。"""
    if not isinstance(model_id, str) or not model_id:
        return ""
    try:
        profiles, _default_id, _source = _model_catalog()
    except HTTPException:
        return ""
    profile = next((item for item in profiles if item.get("id") == model_id), None)
    return str((profile or {}).get("name") or "")


def _model_service_state(profile: dict | None) -> dict:
    """探测模型推理服务的健康状态，供检测器配置页展示。

    无有效 profile 时返回未就绪中文提示；探测异常时返回错误信息（异常被捕获，
    因为健康面板需要如实报告故障而非让接口 500）；成功时合并 probe 的 ready、
    url、stage、message、health 字段及可选 inference 信息。
    """
    if not profile:
        return {"ready": False, "url": "", "message": "未选择有效的模型配置。"}
    try:
        probe = probe_profile(profile)
    except Exception as exc:  # noqa: BLE001 - 健康面板需要把失败原因展示出来
        return {"ready": False, "url": profile.get("base_url", ""), "message": str(exc)}
    state = {
        "ready": bool(probe.get("ready")),
        "url": profile.get("base_url", ""),
        "stage": probe.get("stage", ""),
        "message": probe.get("message", ""),
    }
    state.update(probe.get("health") or {})
    if probe.get("inference"):
        state["inference"] = probe["inference"]
    return state


def _effective_settings(source: dict | None, profiles: list[dict], default_id: str) -> tuple[dict, dict | None]:
    """把来源配置（已保存配置或网关健康信息）规范化为有效的检测器设置，并解析对应模型。

    规范化规则：
    - detector 仅接受 rules/model，否则回退 rules；mode 仅接受 observe/block，
      否则回退 block；threshold 须为非 bool 数字，否则 0.5；
    - model_id 为空时使用 default_id 作为选择目标；能解析到 profile 时用其
      规范 id，解析不到保留请求值（profile=None）。
    返回 ``(settings_dict, profile_or_None)``。
    """
    source = source or {}
    detector = source.get("detector") if source.get("detector") in ("rules", "model") else "rules"
    mode = source.get("mode") if source.get("mode") in ("observe", "block") else "block"
    threshold = source.get("threshold")
    # bool 是 int 子类，必须显式排除，避免 True 被当作 1.0。
    threshold = float(threshold) if isinstance(threshold, (int, float)) and not isinstance(threshold, bool) else 0.5
    requested_id = source.get("model_id") if isinstance(source.get("model_id"), str) else ""
    selected_id = requested_id or default_id
    profile = None
    if selected_id:
        try:
            profile = select_profile(profiles, selected_id, default_id)
        except ModelProfileError:
            profile = None
    return {
        "detector": detector,
        "mode": mode,
        "threshold": threshold,
        "model_id": profile["id"] if profile else selected_id,
    }, profile


def _detector_settings_from_health(health: dict) -> dict:
    """把网关 /__gt/health 返回的运行参数反向规范化为设置字典（用于页面回填）。

    与 ``_effective_settings`` 相同的枚举/类型归一化。
    """
    threshold = health.get("threshold")
    return {
        "detector": health.get("detector") if health.get("detector") in ("rules", "model") else "rules",
        "mode": health.get("mode") if health.get("mode") in ("observe", "block") else "block",
        "threshold": float(threshold) if isinstance(threshold, (int, float)) and not isinstance(threshold, bool) else 0.5,
        "model_id": health.get("model_id") if isinstance(health.get("model_id"), str) else "",
    }


def _load_detector_settings() -> dict | None:
    """读取本地保存的检测器配置；未保存过时返回 None。"""
    return detector_settings.load_settings(DETECTOR_CONFIG_PATH)


def _write_detector_settings(settings: dict | None) -> None:
    """写入（或删除）本地检测器配置文件：settings 为 None 表示删除配置。"""
    if settings is None:
        DETECTOR_CONFIG_PATH.unlink(missing_ok=True)
        return
    detector_settings.save_settings(DETECTOR_CONFIG_PATH, settings)


def _all_gateway_states() -> dict[str, dict]:
    """并行探测所有靶场网关的健康状态，返回 ``{lab_id: health_dict}``。"""
    with ThreadPoolExecutor(max_workers=len(GATEWAY_URLS)) as pool:
        results = pool.map(_gateway_state, GATEWAY_URLS.values())
        return dict(zip(GATEWAY_URLS, results))


def _state_health(*, force: bool = False) -> tuple[list[dict], dict]:
    """并行获取靶场目录与网关健康状态，避免离线探测串行叠加延迟。"""
    with ThreadPoolExecutor(max_workers=2) as pool:
        catalog_future = pool.submit(lab_registry.list_catalog, force=force)
        gateway_future = pool.submit(_cached_gateway_state, force=force)
        return catalog_future.result(), gateway_future.result()


def _wait_gateways_applied(settings: dict, timeout: float = 5.0) -> dict[str, dict]:
    """等待在线网关热加载新配置，不重启网关进程。

    写入设置文件后轮询各网关 ``/__gt/health``（健康接口会触发网关同步配置），
    直到所有在线网关都报告与目标设置一致；全部离线时直接返回。超时且仍有
    在线网关未匹配则抛出 RuntimeError，由调用方回滚配置。
    """
    deadline = time.monotonic() + timeout
    while True:
        latest = _all_gateway_states()
        online = {lab: health for lab, health in latest.items() if health.get("ok")}
        mismatched = [lab for lab, health in online.items() if not gateway_health_matches(health, settings)]
        if not mismatched:
            return latest
        if time.monotonic() >= deadline:
            raise RuntimeError(f"检测网关未在 {int(timeout)} 秒内热加载新配置：{', '.join(mismatched)}")
        time.sleep(0.1)


def _service_id_from_url(base_url: str, existing: set[str]) -> str:
    """根据服务地址生成唯一且符合 profile 规则的 ID。"""
    parsed = urlsplit(base_url)
    host = (parsed.hostname or "service").lower()
    port = parsed.port
    raw = f"http-{host}-{port}" if port else f"http-{host}"
    slug = re.sub(r"[^a-z0-9._-]+", "-", raw).strip("-._")
    if not slug or not slug[0].isalnum():
        slug = f"http-{slug}"
    slug = (slug[:56].rstrip("-._")) or "http-service"
    if not PROFILE_ID_RE.fullmatch(slug):
        slug = "http-service"
    candidate = slug
    index = 2
    while candidate in existing:
        suffix = f"-{index}"
        candidate = slug[:64 - len(suffix)].rstrip("-._") + suffix
        index += 1
    return candidate


def _service_name_from_url(base_url: str) -> str:
    """未填写名称时按地址生成展示名（host:port）。"""
    parsed = urlsplit(base_url)
    host = parsed.hostname or base_url
    return f"HTTP · {host}:{parsed.port}" if parsed.port else f"HTTP · {host}"


def normalize_base_url(provider: str, base_url: str) -> str:
    """规范化用户填写的 LLM 接口 Base URL。

    ARTEX 会自行拼接具体端点路径，而 OpenAI 兼容服务通常需要 ``/v1`` 前缀；
    为了避免用户困惑：当 provider 为 openai/openai-responses 时，先去掉用户
    可能粘贴进来的 ``/chat/completions`` 或 ``/responses`` 后缀，若 URL 的协议
    后没有路径部分则自动补上 ``/v1``；已带路径的 URL 保持原样。其他 provider
    仅去除首尾空白和末尾斜杠（空串返回空串）。
    （原英文 docstring：ARTEX appends the endpoint path itself; OpenAI-compatible servers need /v1.
    Keep it out of the user's way: if provider is openai-ish and the URL has no
    path, add /v1. A URL that already carries a path is used as given.）
    """
    url = (base_url or "").strip().rstrip("/")
    if not url:
        return ""
    if provider in ("openai", "openai-responses"):
        trimmed = re.sub(r"/(chat/completions|responses)$", "", url)
        scheme, _, rest = trimmed.partition("://")
        # 仅当存在协议头且协议后的部分不含 "/"（即没有路径）时才补 /v1。
        if scheme and rest and "/" not in rest:
            return trimmed + "/v1"
        return trimmed
    return url


def _samples_for(campaign_id: str, limit: int = 60) -> list[dict]:
    """读取指定轮次归档的最新样本；campaign_id 不合法时返回空列表。

    用正则限制 campaign_id 字符集和长度，防止路径穿越拼接任意文件。
    """
    if not re.fullmatch(r"c-[a-zA-Z0-9_-]{1,96}", campaign_id):
        return []
    return recent_samples(ROOT / "dataset/samples" / f"{campaign_id}.jsonl", limit=limit)


@app.get("/")
def index() -> FileResponse:
    """Flag 检出模式控制台首页；旧真值控制台保留在 /legacy。"""
    return FileResponse(STATIC / "flag.html", headers={"Cache-Control": "no-store"})


@app.get("/legacy")
def legacy_index() -> FileResponse:
    """旧版真值控制台首页（仅保留供排查/对照）。"""
    return FileResponse(STATIC / "index.html", headers={"Cache-Control": "no-store"})


@app.get("/api/evaluation-reports")
def reports_view() -> list[dict]:
    """返回离线评估报告列表（读取/校验逻辑见 read_views.evaluation_reports）。"""
    return evaluation_reports(ROOT / "dataset/samples")


def _archived_campaign(campaign_id: str) -> dict:
    """按 ID 加载已归档的实验记录；ID 非法或不存在时抛 HTTP 404。

    先做格式白名单校验（防止用任意路径读取文件），再调用 load_campaign 并
    核对返回的 campaign_id 字段，确保不会误读其他记录。
    """
    if not re.fullmatch(r"c-[a-zA-Z0-9_-]{1,96}", campaign_id):
        raise HTTPException(404, "找不到该轮实验")
    campaign = load_campaign(campaign_id)
    if not campaign or campaign.get("campaign_id") != campaign_id:
        raise HTTPException(404, "找不到该轮实验")
    return _reconcile_stale_campaign(campaign)


def _review_path(campaign_id: str) -> Path:
    """返回某轮实验对应的样本归档 JSONL 文件路径。"""
    return ROOT / "dataset/samples" / f"{campaign_id}.jsonl"


@app.get("/api/campaigns/{campaign_id}/review")
def review_view(campaign_id: str, offset: int = 0, limit: int = 10, route: str = "", q: str = "",
                category: Literal["all", "undetected", "success", "detected"] = "all",
                request_id: str = "", payload_only: bool = False, status: str = "") -> dict:
    """评审页分页查询接口：返回某轮归档的筛选/分页结果与汇总统计。

    参数：offset/limit 为分页位置（offset 是请求的分页偏移，会按 limit 对齐），
    route 按路由筛选，q 为关键词，category 为分类标签，request_id 用于定位
    特定请求所在页，payload_only 只看含 payload 的样本，status 按 HTTP 状态码筛选。
    错误映射：指定 request_id 找不到或重复 → 404；归档读取/版本异常 → 503。
    """
    _archived_campaign(campaign_id)
    try:
        return review_page(_review_path(campaign_id), campaign_id, KNOWN_ROUTES, offset=offset,
                           limit=limit, route=route, query=q, category=category,
                           request_id=request_id, payload_only=payload_only, status=status)
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc
    except (OSError, ValueError) as exc:
        raise HTTPException(503, "归档正在更新或格式不完整，请重试") from exc


@app.get("/api/campaigns/{campaign_id}/export")
def campaign_export(campaign_id: str, route: str = "", q: str = "",
                    category: Literal["all", "undetected", "success", "detected"] = "all",
                    payload_only: bool = False, status: str = "") -> Response:
    """下载评审视图当前筛选出的样本（JSONL 附件）。

    筛选参数与 ``/review`` 保持一致：category、route、搜索词 q、响应状态码
    status 与 payload_only；每一行 JSONL 都包含完整的请求/响应报文以及攻击
    成功标记。响应头 X-Export-Count 给出导出条数，Content-Disposition 指定
    下载文件名 ``<campaign_id>-<category>-samples.jsonl``。
    （原英文 docstring：Download exactly the samples the review view currently selects.
    The filters mirror ``/review``: ``category``, route, search query,
    response status code and ``payload_only``. Each JSONL row carries the
    request/response messages and the attack-success flag.）
    """
    campaign = _archived_campaign(campaign_id)
    samples_path = _review_path(campaign_id)
    if not samples_path.is_file():
        raise HTTPException(404, "该轮实验还没有样本归档")
    try:
        selected = reviewed_selection(samples_path, campaign_id, KNOWN_ROUTES, route=route,
                                      query=q, category=category, payload_only=payload_only,
                                      status=status)
    except (OSError, ValueError) as exc:
        raise HTTPException(503, "归档正在更新或格式不完整，请重试") from exc
    config = campaign.get("config") if isinstance(campaign.get("config"), dict) else {}
    # 按评审选中顺序导出，并与网关原始录制文件做连接以补全请求/响应正文。
    rows = export_samples(
        samples_path,
        ROOT / GATEWAY_RECORD,
        campaign_id,
        lab_id=str(campaign.get("lab_id") or config.get("lab_id") or ""),
        request_ids=[row["request_id"] for row in selected],
    )
    filename = f"{campaign_id}-{category}-samples.jsonl"
    return Response(
        export_jsonl(rows),
        media_type="application/x-ndjson; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Export-Count": str(len(rows)),
        },
    )


@app.get("/api/campaigns/{campaign_id}/samples/{request_id}")
def sample_detail_view(campaign_id: str, request_id: str) -> dict:
    """返回单条样本的请求/响应报文与攻击成功标记（供 UI 详情面板使用）。

    归档不存在或找不到该 request_id 时返回 404。
    （原英文 docstring：Request/response messages and success flag for one sample.）
    """
    campaign = _archived_campaign(campaign_id)
    samples_path = _review_path(campaign_id)
    config = campaign.get("config") if isinstance(campaign.get("config"), dict) else {}
    lab_id = str(campaign.get("lab_id") or config.get("lab_id") or "")
    detail = None
    if samples_path.is_file():
        detail = sample_detail(
            samples_path,
            ROOT / GATEWAY_RECORD,
            campaign_id,
            request_id,
            lab_id=lab_id,
        )
    # 运行中的轮次还没有样本归档：回退到网关原始录制，并合并实时判定缓存，
    # 保证实时列表与详情页都能看到真值证据、成功标记和前后 SQL。
    if detail is None:
        detail = live_sample_detail(
            ROOT / GATEWAY_RECORD,
            campaign_id,
            request_id,
            lab_id=lab_id,
            verdict=_live_verdicts(campaign_id).get(request_id),
        )
    if detail is None:
        raise HTTPException(404, "找不到该请求的样本记录")
    return detail


@app.post("/api/campaigns/{campaign_id}/annotations")
def annotate_request(campaign_id: str, payload: AnnotationInput) -> dict:
    """提交一条人工复核标注（追加写入标注日志）。

    在 ``_review_lock``（可重入锁）保护下执行：
    1. 按客户端携带的 revision 重新读取归档投影（版本过期会被拒绝）；
    2. 查找 request_id 对应行，要求存在且 identifiable（ID 唯一），否则 404；
    3. 校验 reviewer/reference 去除空白后非空，否则 422；
    4. 调用 ``append_decision`` 追加记录，返回新序号、时间与最新 revision。
    错误映射：版本冲突/业务冲突/值错误 → 409；归档写入失败 → 500。
    """
    _archived_campaign(campaign_id)
    path = _review_path(campaign_id)
    try:
        with _review_lock:
            rows = reviewed_rows(path, campaign_id, KNOWN_ROUTES, payload.revision)
            row = next((item for item in rows if item["request_id"] == payload.request_id), None)
            if not row or not row["identifiable"]:
                raise HTTPException(404, "请求标识不存在或不唯一")
            if not payload.reviewer.strip() or not payload.reference.strip():
                raise HTTPException(422, "复核人和依据编号不能为空")
            try:
                allowed_labels = labels_for(normalize_attack_type(row.get("attack_type")))
            except ValueError as exc:
                raise HTTPException(422, f"请求缺少有效攻击类型: {exc}") from exc
            if payload.label not in allowed_labels:
                raise HTTPException(422, f"标签必须是 {' 或 '.join(allowed_labels)}")
            decision = append_decision(path, row, payload.revision, payload.label,
                                       payload.reviewer.strip(), payload.reference.strip())
            return {**decision, "revision": revision(path)}
    except HTTPException:
        raise
    except AnnotationConflict as exc:
        raise HTTPException(409, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    except OSError as exc:
        raise HTTPException(500, "无法保存标注记录") from exc


@app.get("/api/review-campaigns")
def review_campaigns() -> list[dict]:
    """列出最近 50 轮实验的评审概览（供评审列表页选择轮次）。

    逐个读取归档汇总；任一轮归档损坏则整体返回 503（避免展示不完整列表）。
    返回字段：campaign_id、lab_id、started_at、mode、stage、total（样本总数）、
    labeled（已有人工标签数 = total - pending）、revision。
    """
    output = []
    for campaign in list_campaigns(50):
        campaign_id = campaign.get("campaign_id")
        if not isinstance(campaign_id, str) or not re.fullmatch(r"c-[a-zA-Z0-9_-]{1,96}", campaign_id):
            continue
        try:
            data = review_summary(_review_path(campaign_id), campaign_id, KNOWN_ROUTES)
        except (OSError, ValueError) as exc:
            raise HTTPException(503, "无法读取完整实验归档") from exc
        output.append({
            "campaign_id": campaign_id,
            "lab_id": campaign.get("lab_id") or campaign.get("config", {}).get("lab_id"),
            "started_at": campaign.get("started_at"),
            "mode": campaign.get("mode"),
            "stage": campaign.get("stage"),
            "total": data["total"],
            "labeled": data["total"] - data["pending"],
            "revision": revision(_review_path(campaign_id)),
        })
    return output


@app.get("/api/campaign-history")
def campaign_history(offset: int = 0, limit: int = 10) -> dict:
    """分页返回历史实验记录，并为每轮附加评审归档版本号 review_revision。

    offset 下限 0，limit 限制在 1~50；每轮如果归档不可读，review_revision
    置为 "unavailable" 而不是让整个接口失败。
    """
    offset = max(0, offset)
    limit = max(1, min(50, limit))
    items = list_campaigns(limit=limit, offset=offset)
    for record in items:
        _reconcile_stale_campaign(record)
        campaign_id = record.get("campaign_id")
        if isinstance(campaign_id, str) and re.fullmatch(r"c-[a-zA-Z0-9_-]{1,96}", campaign_id):
            try:
                record["review_revision"] = revision(_review_path(campaign_id))
            except OSError:
                record["review_revision"] = "unavailable"
    return {"offset": offset, "limit": limit, "total": campaign_file_count(), "items": items}


@app.get("/api/datasets")
def datasets_list() -> list[dict]:
    """列出所有已登记离线数据集版本的详情；读取失败（磁盘/格式）返回 503。"""
    try:
        return _dataset_list()
    except (OSError, ValueError, LookupError) as exc:
        raise HTTPException(503, "无法读取离线数据集") from exc


def _dataset_list() -> list[dict]:
    """内部辅助：枚举所有数据集版本并逐个读取详情（调用 loop.registry）。"""
    return [detector_registry.dataset_detail(ROOT, meta["dataset_version"])
            for meta in detector_registry.list_datasets(ROOT)]


@app.post("/api/datasets/bootstrap")
def datasets_bootstrap() -> list[dict]:
    """把仓库中已有的离线基准/实验登记为初始数据集版本，并返回最新数据集列表。

    登记过程中的业务/格式错误返回 409。
    """
    try:
        detector_registry.bootstrap_baselines(ROOT)
        return _dataset_list()
    except (OSError, ValueError) as exc:
        raise HTTPException(409, "无法登记现有离线基准：" + str(exc)) from exc


@app.post("/api/datasets/freeze")
def datasets_freeze(payload: FreezeInput) -> dict:
    """冻结一个新的离线数据集版本：把若干轮已标注实验按划分/分组锁定。

    校验与流程：
    - 分区数必须在 3~50 之间（需覆盖训练/验证/评估集合，且避免过大请求）；
    - 在 ``_review_lock`` 下逐个处理分区：同一 campaign 只能出现一次；
      实验必须已结束（stage 为 done/failed/stopped），否则 409；
      按客户端携带的 revision 读取评审行（版本过期会抛 LookupError/ValueError）；
    - 汇总每个分区的行数据后交给 ``detector_registry.freeze_reviews`` 生成/保存
      不可变的数据集版本。
    错误映射：HTTPException 原样抛出；LookupError → 404；OSError/ValueError/
    VersionConflict → 409。
    """
    if not 3 <= len(payload.partitions) <= 50:
        raise HTTPException(422, "请选择 3 到 50 轮已标注实验，覆盖训练、验证与评估集合")
    with _review_lock:
        try:
            partitions = []
            seen = set()
            for part in payload.partitions:
                if part.campaign_id in seen:
                    raise ValueError("同一轮实验只能分配一次")
                seen.add(part.campaign_id)
                campaign = _archived_campaign(part.campaign_id)
                if campaign.get("stage") not in ("done", "failed", "stopped"):
                    raise HTTPException(409, f"{part.campaign_id} 尚未结束，不能冻结")
                rows = reviewed_rows(_review_path(part.campaign_id), part.campaign_id,
                                     KNOWN_ROUTES, part.revision)
                partitions.append({
                    "campaign_id": part.campaign_id,
                    "split": part.split,
                    "group": part.group.strip(),
                    "lab_id": campaign.get("lab_id") or campaign.get("config", {}).get("lab_id") or "unknown",
                    "rows": rows,
                })
            return detector_registry.freeze_reviews(
                ROOT, payload.dataset_version, payload.feature_version, payload.environment, partitions,
            )
        except HTTPException:
            raise
        except LookupError as exc:
            raise HTTPException(404, str(exc)) from exc
        except (OSError, ValueError, detector_registry.VersionConflict) as exc:
            raise HTTPException(409, str(exc)) from exc


@app.get("/api/datasets/{version}")
def dataset_detail(version: str) -> dict:
    """返回指定版本离线数据集的元数据与统计详情（不存在 404，其他错误 409）。"""
    try:
        return detector_registry.dataset_detail(ROOT, version)
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc
    except (OSError, ValueError) as exc:
        raise HTTPException(409, str(exc)) from exc


@app.get("/api/datasets/{version}/training-manifest")
def dataset_training_manifest(version: str, config_ref: str) -> dict:
    """按指定的训练配置引用生成/返回该数据集版本的训练输入清单（manifest）。

    config_ref 标识特征/模型配置；版本或配置不存在时 404，配置错误 409。
    """
    try:
        return detector_registry.training_input(ROOT, version, config_ref)
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc


@app.get("/api/datasets/{version}/prediction-template")
def dataset_prediction_template(version: str) -> dict:
    """返回该数据集版本的推理/预测结果提交模板（供外部模型服务产出预测时参考）。"""
    try:
        return detector_registry.prediction_template(ROOT, version)
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc


@app.post("/api/datasets/{version}/runs")
async def dataset_record_run(version: str, request: Request) -> dict:
    """记录一次外部模型在指定数据集版本上的预测运行结果（异步读取请求体）。

    错误映射：版本不存在 → 404；版本冲突（数据集被冻结/变化）→ 409；
    请求体格式或类型错误 → 422。
    """
    try:
        return detector_registry.record_predictions(ROOT, version, await request.json())
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc
    except detector_registry.VersionConflict as exc:
        raise HTTPException(409, str(exc)) from exc
    except (ValueError, TypeError) as exc:
        raise HTTPException(422, str(exc)) from exc


@app.get("/api/datasets/{version}/runs")
def dataset_runs(version: str) -> list[dict]:
    """列出指定数据集版本上已记录的全部预测运行历史；版本不存在返回 404。"""
    try:
        detector_registry.dataset_detail(ROOT, version)
        return detector_registry.history(ROOT, version)
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc


@app.get("/api/datasets/{version}/compare")
def dataset_compare(version: str, left: int, right: int) -> dict:
    """对比同一数据集版本上两次运行（left/right 运行序号）的总体指标。

    版本/运行不存在 → 404；请求不合法 → 409。
    """
    try:
        return detector_registry.compare(ROOT, version, left, right)
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc


@app.get("/api/datasets/{version}/compare-rows")
def dataset_compare_rows(version: str, left: int, right: int,
                         offset: int = 0, limit: int = 50, changes_only: bool = True) -> dict:
    """分页返回两次运行之间的逐行预测差异（默认只返回判定发生变化的行）。

    参数 offset/limit 控制分页，changes_only=True 时过滤掉两次预测一致的行。
    """
    try:
        return detector_registry.comparison_rows(ROOT, version, left, right, offset=offset,
                                                 limit=limit, changes_only=changes_only)
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc


def _live_request_view(record: dict) -> dict:
    """把一条网关原始录制记录转换为实时面板的请求视图。

    处理步骤：
    1. 解码请求体并调用 gateway.normalize.normalize_request 切分出所有候选
       输入位置（query/form/json/header 等；cookie 不展示）；
    2. 只保留规则检测确认具有当前攻击载荷特征的值（避免把 enews=login 或
       普通 curl User-Agent 当成 payload）；优先模型证据 distilbert_svm 指定
       的 candidate_index，否则按检测证据中的 name/location 匹配；没有确认
       候选时 payload 留空，不再回退到第一个普通参数；
    3. 归一化路由（优先 URL path，回退 record.path）、状态码、耗时等，并对
       所有字符串截断（request_id 100、timestamp 40、route 240、payload 2000）。
    容错：base64 解码失败时 body 视为空字节；detection 非 dict 视为空。
    """
    detection = record.get("detection") if isinstance(record.get("detection"), dict) else {}
    normalized = record_normalized_request(record)
    candidates = normalized.candidates
    raw_detection_type = detection.get("attack_type")
    if is_known_attack_type(raw_detection_type):
        detection_attack_type = str(raw_detection_type)
    elif is_known_attack_type(detection.get("label")):
        detection_attack_type = str(detection.get("label"))
    else:
        detection_attack_type = "unknown"
    # 无论 header 还是普通参数，只有值本身被规则判为当前攻击载荷时才展示；
    # 不再回退到第一个普通字段（避免把 enews=login 这类普通输入当 payload）。
    candidate_detector = (
        RulesDetector(attack_types=(detection_attack_type,))
        if is_known_attack_type(detection_attack_type) else None
    )

    def candidate_payload_like(candidate) -> bool:
        if candidate_detector is None:
            return False
        result = candidate_detector.detect(replace(normalized, candidates=[candidate]))
        return is_positive_label(result.label, detection_attack_type)

    # Cookie 不属于可展示的输入参数；其余候选仅保留载荷特征明显的值。
    selectable = [
        candidate for candidate in candidates
        if candidate.name != "cookie" and candidate_payload_like(candidate)
    ]

    evidence = detection.get("evidence") if isinstance(detection.get("evidence"), dict) else {}
    chosen = None
    # 第一优先级：模型证据明确指向的候选索引（须在合法范围内且可展示）。
    model_evidence = evidence.get("distilbert_svm")
    candidate_index = model_evidence.get("candidate_index") if isinstance(model_evidence, dict) else None
    if type(candidate_index) is int and 0 <= candidate_index < len(candidates):
        candidate = candidates[candidate_index]
        if candidate in selectable:
            chosen = candidate
    # 第二优先级：按各检测证据记录的参数名与位置反向匹配候选参数。
    if chosen is None:
        for key, value in evidence.items():
            if not isinstance(value, dict):
                continue
            name, location = value.get("name") or key, value.get("location")
            chosen = next((candidate for candidate in selectable
                           if candidate.name == name and candidate.location == location), None)
            if chosen:
                break
    # 没有规则确认的候选时 payload 留空，不再回退到第一个普通参数。

    response = record.get("response") if isinstance(record.get("response"), dict) else {}
    blocked = record.get("blocked") is True
    server_status = response.get("status") if type(response.get("status")) is int else None
    try:
        route = urlsplit(str(record.get("url") or "")).path or str(record.get("path") or "")
    except ValueError:
        route = str(record.get("path") or "")
    # 实时面板会展示观测到的输入值（即使检测器判为 benign），让漏报可见；同时
    # UI 也明确提示“仅凭输入值本身不足以证明是攻击”。
    show_payload = chosen is not None
    return {
        "request_id": str(record.get("request_id") or "")[:100],
        "timestamp": str(record.get("timestamp") or "")[:40],
        "method": str(record.get("method") or "GET")[:12],
        "route": route[:240],
        "payload": {
            "raw": chosen.raw[:2000] if show_payload else "",
            "decoded": chosen.decoded[:2000] if show_payload else "",
            "location": chosen.location if show_payload else "",
            "parameter": chosen.name if show_payload else "",
        },
        "detection": {
            "label": (
                "benign" if detection.get("label") == "benign"
                else detection.get("label") if (
                    is_known_attack_type(detection_attack_type)
                    and is_positive_label(detection.get("label"), detection_attack_type)
                ) else None
            ),
            "attack_type": detection_attack_type,
            "score": detection.get("score") if isinstance(detection.get("score"), (int, float)) else None,
            "scores": normalize_scores(detection.get("scores")),
            "detector_name": str(detection.get("detector_name") or "")[:100],
            "detector_version": str(detection.get("detector_version") or "")[:100],
        },
        # 动作：被拦截 → blocked；有后端响应状态 → forwarded；否则 pending。
        "gateway_action": "blocked" if blocked else "forwarded" if server_status is not None else "pending",
        "server_status": None if blocked else server_status,
        "latency_ms": response.get("duration_ms") if isinstance(response.get("duration_ms"), (int, float)) else None,
    }


# 实时面板支持的分类筛选键（与 review 的分类保持一致）。
LIVE_REVIEW_CATEGORIES = ("all", "undetected", "success", "detected")
# 实时评审行缓存：key=(路径, campaign_id, 起始字节偏移)，value=(dev, ino, 已扫描字节, 行列表)。
# 网关日志只追加不修改；缓存命中后仅解析文件新增部分，避免每次轮询重扫全部历史记录。
_live_rows_cache: dict[tuple[str, str, int], tuple[int, int, int, list[dict]]] = {}


def _live_row(record: dict, campaign_id: str) -> dict:
    """把一条网关原始记录转换为与归档评审投影同形状的实时行。"""
    view = _live_request_view(record)
    label = view["detection"]["label"]
    payload_present = bool(view["payload"]["raw"] or view["payload"]["decoded"])
    action = view["gateway_action"]
    if action not in ("blocked", "forwarded", "forward_error"):
        action = "unknown"
    attack_type = view["detection"].get("attack_type") or "unknown"
    return {
        "request_id": view["request_id"],
        "attack_type": attack_type,
        # 补齐与归档评审投影一致的字段，供合并后的请求复核视图直接复用。
        "campaign_id": campaign_id,
        "identifiable": bool(view["request_id"]),
        "method": view["method"],
        "route": view["route"],
        "timestamp": view["timestamp"],
        "payload": {
            **view["payload"],
            "family": "",
        },
        "payload_present": payload_present,
        "undetected": label == "benign",
        "request_label": "unknown",
        "label_source": None,
        "label_version": None,
        "prediction": {
            "label": label,
            "attack_type": attack_type,
            "score": view["detection"]["score"],
            "scores": view["detection"]["scores"],
        },
        "gateway_action": action,
        "status": view["server_status"],
        "server_status": view["server_status"],
        "server_outcome": "not_observed" if action == "blocked" else "unknown",
        "evidence": [],
        "has_evidence": False,
        "eligible": False,
        "decision_seq": 0,
        "decisions": [],
    }


# 实时逐请求判定缓存：按 verdicts.jsonl 路径缓存 (mtime_ns, size, {request_id: verdict})。
_live_verdicts_cache: dict[str, tuple[int, int, dict]] = {}


def _live_verdicts(campaign_id: str) -> dict[str, dict]:
    """读取运行中后台评估写出的轻量判定缓存（reports/live/<id>/verdicts.jsonl）。"""
    if not re.fullmatch(r"c-[a-zA-Z0-9_-]{1,96}", campaign_id):
        return {}
    path = ROOT / LIVE_EVAL_DIR / campaign_id / "verdicts.jsonl"
    try:
        info = path.stat()
    except OSError:
        return {}
    key = str(path)
    cached = _live_verdicts_cache.get(key)
    if cached and cached[0] == info.st_mtime_ns and cached[1] == info.st_size:
        return cached[2]
    verdicts: dict[str, dict] = {}
    try:
        with path.open("r", encoding="utf-8") as handle:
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
    if len(_live_verdicts_cache) >= 16 and key not in _live_verdicts_cache:
        _live_verdicts_cache.clear()
    _live_verdicts_cache[key] = (info.st_mtime_ns, info.st_size, verdicts)
    return verdicts


def _apply_live_verdict(row: dict, verdict: dict | None) -> dict:
    """把实时判定缓存合并到网关原始行，口径与归档评审投影保持一致。"""
    if not verdict:
        return {**row, "verdict_confirmed": False}
    confirmed = bool(verdict.get("confirmed"))
    success = bool(confirmed and verdict.get("success"))
    request_id = str(row.get("request_id") or "")
    action = row.get("gateway_action") if row.get("gateway_action") in (
        "blocked", "forwarded", "forward_error", "unknown"
    ) else "unknown"
    evidence: list[str] = []
    outcome = "unknown"
    if action == "blocked" or verdict.get("blocked") is True:
        action = "blocked"
        outcome = "not_observed"
    else:
        if success and action != "forwarded":
            action = "forwarded"
        if confirmed and action == "forwarded" and request_id:
            outcome = "success" if success else "failure"
        raw_evidence = verdict.get("evidence")
        if isinstance(raw_evidence, list):
            evidence = [item for item in raw_evidence if isinstance(item, str)]
    merged = {
        **row,
        "gateway_action": action,
        "server_outcome": outcome,
        "evidence": evidence,
        "has_evidence": action != "blocked" and (bool(evidence) or bool(confirmed and request_id)),
        "verdict_confirmed": confirmed,
    }
    verdict_payload = verdict.get("payload")
    if isinstance(verdict_payload, dict) and (verdict_payload.get("raw") or verdict_payload.get("decoded")):
        # 实时评估已按真值确认唯一 payload；用它覆盖网关记录上的暂定观察值。
        # 判定缓存里 payload 为空时保留网关已观测到的值（例如被拦截请求没有真值）。
        merged["payload"] = {
            "raw": verdict_payload.get("raw") or "",
            "decoded": verdict_payload.get("decoded") or "",
            "location": verdict_payload.get("location") or "",
            "parameter": verdict_payload.get("param") or "",
            "family": verdict_payload.get("family") or row.get("payload", {}).get("family", ""),
        }
        merged["payload_present"] = True
    return merged


def _live_review_rows(campaign_id: str, campaign: dict) -> list[dict] | None:
    """从网关原始日志读取本轮发出的全部请求，构造实时评审行列表。

    在实验归档之前还没有真值（ground truth）；对于 benign 判定仍然展示观测到
    的参数值，以便检查检测器的漏报——判定本身并不能证明攻击是否成功。
    返回 None 表示偏移非法或日志不可读（调用方视为不可用）；否则返回行列表。
    缓存以 (路径, campaign_id, 起始偏移) 为键，记录已扫描字节与行列表；
    文件增长时只解析新增行，文件被替换/截断时回退为从头扫描。
    （原英文 docstring：Every request this round sent, read straight from the gateway log.
    Before a round is archived there is no ground truth yet. The observed
    parameter value is still shown for benign verdicts so detector misses can
    be inspected; the verdict alone does not prove whether an attack succeeded.）
    """
    offset = campaign.get("record_byte_offset")
    path = ROOT / GATEWAY_RECORD
    if type(offset) is not int or offset < 0 or not path.is_file():
        return None
    try:
        info = path.stat()
    except OSError:
        return None
    key = (str(path), campaign_id, offset)
    cached = _live_rows_cache.get(key)
    if (cached and cached[0] == info.st_dev and cached[1] == info.st_ino
            and cached[2] <= info.st_size):
        scanned, rows = cached[2], cached[3]
    else:
        scanned, rows = offset, []
        _live_rows_cache.pop(key, None)
    if info.st_size <= scanned:
        if info.st_size < offset:
            return []
        return rows
    new_rows: list[dict] = []
    try:
        with path.open("rb") as handle:
            handle.seek(scanned)
            while True:
                line = handle.readline()
                if not line or not line.endswith(b"\n"):
                    # 并发追加中的残行留到下次轮询再读取。
                    break
                scanned += len(line)
                try:
                    record = json.loads(line)
                except (ValueError, UnicodeDecodeError):
                    continue
                if not isinstance(record, dict) or record.get("campaign_id") != campaign_id:
                    continue
                new_rows.append(_live_row(record, campaign_id))
    except OSError:
        return None
    rows = rows + new_rows
    if len(_live_rows_cache) >= 8 and key not in _live_rows_cache:
        _live_rows_cache.clear()
    _live_rows_cache[key] = (info.st_dev, info.st_ino, scanned, rows)
    return rows


def _live_status_key(row: dict) -> str:
    """实时行状态码筛选键：无状态码记为 ``"none"``。"""
    return str(row["status"]) if row["status"] is not None else "none"


def _live_matches_status(row: dict, status: str) -> bool:
    """判断实时行是否满足状态码筛选，语义与 review._matches_status 一致。"""
    if not status or status == "all":
        return True
    if status == "none":
        return row["status"] is None
    try:
        wanted = int(status)
    except ValueError:
        return False
    return row["status"] == wanted


@app.get("/api/campaigns/{campaign_id}/live-review")
def live_review_view(campaign_id: str, offset: int = 0, limit: int = 10,
                     category: str = "all", q: str = "", route: str = "", status: str = "",
                     request_id: str = "", payload_only: bool = False) -> dict:
    """实时/归档统一的请求复核分页接口（嵌入总览页的请求复核面板使用）。

    已结束（已归档）的轮次直接返回 ``review_page`` 的完整评审投影（含 revision、
    summary、routes、statuses 与全部筛选能力）；运行中的轮次则回退到网关原始
    录制记录（``_live_review_rows``），并用相同的筛选语义组装成同形状响应。
    所有请求（包括正常样本）都会保留，默认不启用 payload_only，保证实时流量
    可见；前端按需传 payload_only=1。
    """
    campaign = _archived_campaign(campaign_id)
    archive = _review_path(campaign_id)
    if archive.is_file():
        # 已归档模式：直接复用评审投影的完整响应，补充来源标记供前端区分实时/归档。
        chosen = category if category in LIVE_REVIEW_CATEGORIES else "all"
        try:
            data = review_page(
                archive, campaign_id, KNOWN_ROUTES, offset=offset, limit=limit,
                route=route, query=q, category=chosen, request_id=request_id,
                payload_only=payload_only, status=status,
            )
        except LookupError as exc:
            raise HTTPException(404, str(exc)) from exc
        except (OSError, ValueError) as exc:
            raise HTTPException(503, "归档正在更新或格式不完整，请重试") from exc
        evaluation = campaign.get("evaluation") if isinstance(campaign.get("evaluation"), dict) else {}
        eval_state = evaluation.get("state") or ""
        # 运行中或补评估/结算中时，即使已有旧归档也标记为实时来源，避免前端误用未结算结果。
        unsettled = (
            campaign.get("stage") in ACTIVE_CAMPAIGN_STAGES
            or eval_state in ("live", "settling", "backfill_pending", "backfill_running")
        )
        return {
            **data, "available": True,
            "source": "live" if unsettled else "archive",
            "evaluation": evaluation,
        }

    evaluation = campaign.get("evaluation") if isinstance(campaign.get("evaluation"), dict) else {}
    base_rows = _live_review_rows(campaign_id, campaign)
    empty_response = {
        "campaign_id": campaign_id, "available": False, "source": "live",
        "revision": None, "summary": {"present": True, "total": 0},
        "routes": [], "statuses": [], "scope_total": 0,
        "counts": {key: 0 for key in LIVE_REVIEW_CATEGORIES},
        "matched": 0, "offset": 0, "limit": max(1, min(100, limit)), "items": [],
        "evaluation": evaluation,
    }
    if base_rows is None:
        return empty_response
    verdicts = _live_verdicts(campaign_id)
    rows = [_apply_live_verdict(row, verdicts.get(row["request_id"])) for row in base_rows]

    # 实时模式下的筛选逻辑与 review._select_rows 保持一致（route/状态码/关键词/payload_only）。
    needle = q.strip().casefold()
    visible = [row for row in rows if row["payload_present"]] if payload_only else rows
    routes = sorted({row["route"] or "unavailable" for row in visible})
    statuses = sorted({_live_status_key(row) for row in visible},
                      key=lambda value: (value == "none", int(value) if value.isdigit() else 0))
    scoped = [row for row in visible
              if (not route or (row["route"] or "unavailable") == route)
              and _live_matches_status(row, status)
              and (not needle
                   or needle in row["request_id"].casefold()
                   or needle in (row["route"] or "").casefold()
                   or needle in " ".join(filter(None, (
                       row["payload"]["raw"] or "",
                       row["payload"]["decoded"] or "",
                       row["payload"]["family"] or "",
                       row["payload"]["parameter"] or "",
                   ))).casefold())]
    chosen = category if category in LIVE_REVIEW_CATEGORIES else "all"
    counts = {"all": 0, "undetected": 0, "success": 0, "detected": 0}
    selected = []
    for row in scoped:
        undetected = bool(row["undetected"])
        success = row["server_outcome"] == "success"
        detected = (
            is_positive_label(row["prediction"]["label"], row["attack_type"])
            if is_known_attack_type(row.get("attack_type")) else False
        )
        counts["all"] += 1
        counts["undetected"] += undetected
        counts["success"] += success
        counts["detected"] += detected
        if (chosen == "all" or (chosen == "undetected" and undetected)
                or (chosen == "success" and success) or (chosen == "detected" and detected)):
            selected.append(row)
    limit = max(1, min(100, limit))
    # 与 review_page 相同的分页对齐策略：offset 按 limit 取整并夹在有效页内。
    last = max(0, len(selected) - 1) // limit
    page = min(last, max(0, offset) // limit)
    if request_id:
        index = next((n for n, row in enumerate(selected) if row["request_id"] == request_id), None)
        if index is None:
            raise HTTPException(404, "本轮请求中找不到指定请求")
        if not selected[index]["identifiable"]:
            raise HTTPException(404, "该请求 ID 重复，无法唯一定位")
        page = index // limit
    start = page * limit
    unique_rows = [row for row in rows if row["identifiable"]]
    unique_total = len(unique_rows)
    pending = sum(1 for row in rows if row["request_label"] == "unknown")
    campaign_config = campaign.get("config") if isinstance(campaign.get("config"), dict) else {}
    attack_type = next(
        (
            kind for kind in (
                *(row.get("attack_type") for row in rows),
                campaign_config.get("attack_type"),
                campaign.get("attack_type"),
            )
            if is_known_attack_type(kind)
        ),
        "unknown",
    )
    if is_known_attack_type(attack_type):
        live_detection = detection_report(unique_rows, attack_type)
    else:
        live_detection = {
            "attack_type": "unknown", "total": 0, "tp": 0, "fp": 0, "tn": 0, "fn": 0,
            "recall": None, "precision": None, "fpr": None, "accuracy": None,
            "end_to_end_detection_rate": None, "valid_prediction_coverage": None,
            "known_labels": 0,
            "excluded": {"pending_label": 0, "missing_or_failed_prediction": 0},
            "missing_or_failed_positive_predictions": 0,
            "missing_or_failed_negative_predictions": 0,
        }
    return {
        "campaign_id": campaign_id, "available": True, "source": "live",
        "revision": None,
        "summary": {
            "present": True, "total": len(rows), "conflicts": 0,
            "ambiguous": len(rows) - unique_total,
            "attack_type": attack_type,
            "evidence": sum(1 for row in rows if row["has_evidence"]),
            "pending": pending,
            "detection": live_detection,
        },
        "routes": routes, "statuses": statuses,
        "scope_total": len(visible),
        "counts": counts,
        "matched": len(selected), "offset": start, "limit": limit,
        "items": selected[start:start + limit],
        "evaluation": evaluation,
    }


def _usage_path(campaign_id: str) -> Path:
    """返回某轮实验的 token 用量快照文件路径（reports/token-usage/<id>.json）。"""
    return ROOT / "reports/token-usage" / f"{campaign_id}.json"


@app.get("/api/campaigns/{campaign_id}/graph")
def graph_view(campaign_id: str) -> dict:
    """返回本轮实验关联的 ARTEX 探索 DAG（节点与边）。

    流程：加载归档 → 提取并校验 task_id（无则 409）→ 确保 ARTEX 已连接
    （未连接 401）→ 调用 ARTEX 探索图接口。ARTEX 返回 401/403 映射为 401
    （会话失效需重连），404 映射为 404（任务不存在），其余错误/网络异常映射为 502。
    （原英文 docstring：The ARTEX exploration DAG for this campaign's task (nodes + edges).）
    """
    campaign = _archived_campaign(campaign_id)
    task_id = task_id_for(campaign)
    if not task_id:
        raise HTTPException(409, "该轮没有可关联的 ARTEX 任务")
    _ensure_session()
    if not _artex.connected:
        raise HTTPException(401, "请先在环境与设置中连接 ARTEX")
    try:
        graph = _artex.exploration_graph(task_id)
    except ArtexError as exc:
        if exc.status in (401, 403):
            raise HTTPException(401, "ARTEX 会话不可用，请重新连接") from exc
        if exc.status == 404:
            raise HTTPException(404, "ARTEX 中找不到该任务的探索链路") from exc
        raise HTTPException(502, "无法读取 ARTEX 探索链路") from exc
    except httpx.HTTPError as exc:
        raise HTTPException(502, "无法读取 ARTEX 探索链路") from exc
    return {"campaign_id": campaign_id, "task_id": task_id, **graph}


@app.get("/api/campaigns/{campaign_id}/overview")
def overview_view(campaign_id: str) -> dict:
    """返回单轮实验的概览视图（阶段、计数、token 用量与归档请求总数）。

    ``archived`` 字段是请求归档的条目数（不是攻击样本数：攻击样本数已在
    overview.samples 中给出，当本轮录入了正常流量时两者会不同）；归档读取
    失败时 archived 置为 None 而不影响其他概览信息。
    """
    campaign = _archived_campaign(campaign_id)
    lab_id = campaign.get("lab_id")
    lab = lab_id if isinstance(lab_id, str) and (
        lab_id in LAB_PROFILES or lab_id in LAB_MANIFESTS or remote_labs.is_remote_lab(lab_id)
    ) else None
    result = campaign_overview(campaign, lab, _usage_path(campaign_id))
    # `archived` 表示请求归档大小，而不是攻击样本数：后者已经在概览的
    # `samples` 中给出，如果本轮也录制了正常流量，两者会不同。
    try:
        summary = review_summary(_review_path(campaign_id), campaign_id, KNOWN_ROUTES)
        result["archived"] = summary["total"] if summary["present"] else None
    except (OSError, ValueError):
        result["archived"] = None
    return result


@app.post("/api/campaigns/{campaign_id}/token-usage")
def sync_token_usage(campaign_id: str) -> dict:
    """从 ARTEX 同步本轮任务的 token 用量，并原子保存为本地快照后返回。

    安全校验：上游用量接口对不存在的任务会返回全 0，因此在接受任何总量前
    必须核对任务记录的 id 与名称/描述是否对应本轮（advloop-<campaign_id>），
    不匹配返回 409，避免把别的任务用量错记到本轮。
    在 ``_token_usage_lock`` 下串行执行。错误映射：ARTEX 401/403 → 401 会话
    失效；404 → 404 无用量；其他 ARTEX/网络/解析错误 → 502；写盘失败 → 500。
    """
    campaign = _archived_campaign(campaign_id)
    task_id = task_id_for(campaign)
    if not task_id:
        raise HTTPException(409, "该轮没有可关联的 ARTEX 任务")
    if not _artex.connected:
        raise HTTPException(401, "请先通过环境与设置连接 ARTEX")

    with _token_usage_lock:
        try:
            task = _artex.get_task(task_id)
            # 上游用量接口对不存在的任务会返回全零；在采信任何总量前先核实
            # 任务记录的身份（id 与名称或描述必须匹配本轮）。
            if str(task.get("id")) != task_id or (
                task.get("name") != f"advloop-{campaign_id}"
                and task.get("description") != f"[advloop] {campaign_id}"
            ):
                raise HTTPException(409, "ARTEX 中的任务与归档不匹配")
            totals = _artex.task_token_usage(task_id)
            return save_token_snapshot(_usage_path(campaign_id), task_id, totals)
        except ArtexError as exc:
            if exc.status in (401, 403):
                raise HTTPException(401, "ARTEX 会话不可用，请重新连接") from exc
            if exc.status == 404:
                raise HTTPException(404, "ARTEX 中找不到该任务的用量") from exc
            raise HTTPException(502, "ARTEX 未返回可用的 token 统计") from exc
        except (httpx.HTTPError, ValueError) as exc:
            raise HTTPException(502, "无法读取 ARTEX token 统计") from exc
        except OSError as exc:
            raise HTTPException(500, "无法保存本地 token 记录") from exc


# 活跃阶段集合：这些阶段必须对应存活的实验线程，否则说明进程被重启或异常中断。
ACTIVE_CAMPAIGN_STAGES = ("created", "baseline", "running", "collecting", "evaluating")


def _process_alive(pid: int) -> bool:
    """判断给定 PID 的进程当前是否仍在运行（跨平台，不发送终止信号）。

    注意：Windows 上 ``os.kill(pid, 0)`` 会调用 TerminateProcess，因此 Windows
    分支改用 OpenProcess + GetExitCodeProcess；POSIX 使用 ``os.kill(pid, 0)``。
    """
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return False
    if pid == os.getpid():
        return True
    if os.name == "nt":
        try:
            import ctypes
            from ctypes import wintypes

            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            STILL_ACTIVE = 259
            kernel32 = ctypes.windll.kernel32
            kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            kernel32.OpenProcess.restype = wintypes.HANDLE
            kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
            kernel32.GetExitCodeProcess.restype = wintypes.BOOL
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel32.CloseHandle.restype = wintypes.BOOL
            handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
            if not handle:
                return False
            try:
                code = wintypes.DWORD()
                if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                    return False
                return code.value == STILL_ACTIVE
            finally:
                kernel32.CloseHandle(handle)
        except Exception:  # noqa: BLE001 - 查询失败按进程不存活处理
            return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def _reconcile_stale_campaign(record: dict | None) -> dict | None:
    """把失去运行线程的活跃阶段实验纠正为已停止，并写回归档文件。

    服务重启或进程异常退出后，campaign JSON 可能仍停留在 running 等活跃阶段，
    但内存中的 CampaignManager 已没有对应线程；读取时统一纠正为 stopped，
    避免历史列表继续显示“攻击中”。正在运行的实验不受影响。
    """
    if not isinstance(record, dict) or record.get("stage") not in ACTIVE_CAMPAIGN_STAGES:
        return record
    campaign_id = record.get("campaign_id")
    if manager.running() and campaign_id == manager.current_id():
        return record
    # 其他控制台实例可能正持有该实验线程：owner_pid 仍存活时不改写归档，
    # 避免预览/第二实例把主实例运行中的实验误标为中断。
    owner_pid = record.get("owner_pid")
    if (
        isinstance(owner_pid, int)
        and not isinstance(owner_pid, bool)
        and owner_pid != os.getpid()
        and _process_alive(owner_pid)
    ):
        return record
    finished_at = record.get("finished_at") or datetime.now(timezone.utc).isoformat()
    record["stage"] = "stopped"
    record["finished_at"] = finished_at
    if not record.get("error"):
        record["error"] = "实验进程已中断（服务重启或异常退出）"
    log = record.get("log")
    if isinstance(log, list):
        log.append(f"{finished_at} 检测到实验进程已中断，已标记为已停止")
    previous = record.get("evaluation") if isinstance(record.get("evaluation"), dict) else {}
    if previous.get("state") != "settled":
        record["evaluation"] = {
            **previous,
            "state": "backfill_pending",
            "updated_at": finished_at,
            "settled_at": None,
            "error": previous.get("error") or "",
        }
    if isinstance(campaign_id, str) and re.fullmatch(r"c-[a-zA-Z0-9_-]{1,96}", campaign_id):
        path = campaign_path(campaign_id)
        if os.path.exists(path):
            try:
                tmp = path + ".tmp"
                with open(tmp, "w", encoding="utf-8") as handle:
                    json.dump(record, handle, ensure_ascii=False, indent=2)
                os.replace(tmp, path)
            except OSError:
                pass
    return record


def _campaign_index() -> tuple[dict, list[dict]]:
    """返回当前活动实验与最近 50 轮历史实验，并为每条记录附加 review_revision。

    当前实验优先取 manager.current_id() 对应的记录；没有正在运行的实验时
    回退到历史列表第一条，列表也为空时返回空字典。归档版本读取失败时置为
    "unavailable"。"当前实验"对象与 campaigns 列表可能引用同一 dict，会一并
    注入 review_revision。
    """
    current = manager.current_id()
    campaigns = list_campaigns(50)
    campaign = (load_campaign(current) if current else None) or (campaigns or [{}])[0]
    for record in [campaign, *campaigns]:
        _reconcile_stale_campaign(record)
        key = (record or {}).get("campaign_id")
        if isinstance(key, str) and re.fullmatch(r"c-[a-zA-Z0-9_-]{1,96}", key):
            try:
                record["review_revision"] = revision(_review_path(key))
            except OSError:
                record["review_revision"] = "unavailable"
    return campaign, campaigns


# 服务重启后的补评估队列：后台单线程顺序扫描最近实验，对未结算记录重新做权威结算。
_backfill_thread: threading.Thread | None = None
_backfill_thread_lock = threading.Lock()
_backfill_run_lock = threading.Lock()
BACKFILL_SCAN_LIMIT = 50


def _evaluation_state_of(record: dict) -> str:
    evaluation = record.get("evaluation") if isinstance(record.get("evaluation"), dict) else {}
    state = evaluation.get("state")
    return state if isinstance(state, str) else ""


def _needs_backfill(record: dict) -> bool:
    """判断一条已结束的 campaign 是否需要补评估/补写 evaluation 状态。"""
    campaign_id = record.get("campaign_id")
    if not isinstance(campaign_id, str) or not re.fullmatch(r"c-[a-zA-Z0-9_-]{1,96}", campaign_id):
        return False
    if record.get("stage") in ACTIVE_CAMPAIGN_STAGES:
        return False
    eval_state = _evaluation_state_of(record)
    archive_exists = _review_path(campaign_id).is_file()
    if eval_state == "settled" and archive_exists:
        return False
    if record.get("mode") == "simulated":
        # 模拟模式的样本归档自包含，不需要重跑真值评估，只需补齐状态。
        return archive_exists
    if not eval_state:
        return True
    if eval_state in ("live", "settling", "backfill_pending", "backfill_running", "failed"):
        return True
    return not archive_exists


def _backfill_provider(record: dict):
    """按实验记录重建真值提供器（远程靶场使用仅响应提供器，本地靶场按 profile 选择）。"""
    config = record.get("config") if isinstance(record.get("config"), dict) else {}
    lab_id = record.get("lab_id") or config.get("lab_id") or ""
    if not lab_id:
        raise ValueError("缺少靶场标识")
    if remote_labs.is_remote_lab(lab_id):
        raw_type = config.get("attack_type") or record.get("attack_type")
        adapter = remote_labs.get_remote_attack_adapter(
            normalize_attack_type(raw_type) if raw_type not in (None, "") else None,
        )
        if adapter is not None:
            try:
                provider = adapter.build_provider(
                    remote_labs.remote_item_id(lab_id),
                    str(ROOT / "groundtruth/baselines.json"),
                )
                remote_cfg = config.get("remote") if isinstance(config.get("remote"), dict) else {}
                log_info = remote_cfg.get("general_log")
                if hasattr(provider, "configure_log"):
                    info = log_info if isinstance(log_info, dict) else {}
                    provider.configure_log(
                        enabled=bool(info.get("enabled")),
                        since=str(info.get("since") or ""),
                    )
                return provider
            except Exception:  # noqa: BLE001 - 补评估退回响应特征提供器
                pass
        return ResponseOnlyProvider()
    attack_type = normalize_attack_type(
        config.get("attack_type") or record.get("attack_type"),
    )
    profile = _profile(lab_id, config.get("security_level"), attack_type)
    baseline_file = str(ROOT / "groundtruth/baselines.json")
    return _truth_provider(lab_id, profile, baseline_file, attack_type)


def _mark_simulated_settled(record: dict) -> None:
    """模拟模式归档已存在时，直接把当前指标固化为已结算状态。"""
    metrics = record.get("metrics") if isinstance(record.get("metrics"), dict) else {}
    evasion = metrics.get("evasion") if isinstance(metrics.get("evasion"), dict) else {}
    now = datetime.now(timezone.utc).isoformat()
    total = int(record.get("records_captured") or 0)
    record["evaluation"] = {
        "state": "settled",
        "updated_at": now,
        "settled_at": record.get("finished_at") or now,
        "records_total": total,
        "records_evaluated": total,
        "records_confirmed": total,
        "records_pending": 0,
        "samples": int(record.get("samples") or 0),
        "benign": int(record.get("benign") or 0),
        "payload_requests": int(record.get("payload_requests") or 0),
        "successful_attempts": evasion.get("successful_attempts", 0),
        "successful_techniques": evasion.get("successful_techniques", 0),
        "error": "",
    }
    write_campaign_record(record)


def _run_backfill_once() -> list[dict]:
    """顺序处理所有待补评估的已结束实验，返回每轮的处理结果摘要。"""
    if manager.running():
        return []
    if not _backfill_run_lock.acquire(blocking=False):
        return []
    results: list[dict] = []
    try:
        for record in list_campaigns(BACKFILL_SCAN_LIMIT):
            if manager.running():
                break
            if not isinstance(record, dict):
                continue
            campaign_id = record.get("campaign_id")
            if not isinstance(campaign_id, str) or not re.fullmatch(r"c-[a-zA-Z0-9_-]{1,96}", campaign_id):
                continue
            if record.get("stage") in ACTIVE_CAMPAIGN_STAGES:
                record = _reconcile_stale_campaign(record)
                if record.get("stage") in ACTIVE_CAMPAIGN_STAGES:
                    continue
            if not _needs_backfill(record):
                continue
            if record.get("mode") == "simulated":
                try:
                    _mark_simulated_settled(record)
                    results.append({"campaign_id": campaign_id, "state": "settled", "error": ""})
                except OSError as exc:
                    results.append({"campaign_id": campaign_id, "state": "failed", "error": str(exc)})
                continue
            owner_pid = record.get("owner_pid")
            if (isinstance(owner_pid, int) and not isinstance(owner_pid, bool)
                    and owner_pid != os.getpid() and _process_alive(owner_pid)
                    and _evaluation_state_of(record) in ("live", "settling")):
                continue
            try:
                provider = _backfill_provider(record)
            except Exception as exc:  # noqa: BLE001 - 提供器构造失败记录状态后继续下一轮
                now = datetime.now(timezone.utc).isoformat()
                previous = record.get("evaluation") if isinstance(record.get("evaluation"), dict) else {}
                record["evaluation"] = {
                    **previous, "state": "failed", "updated_at": now, "settled_at": None,
                    "error": f"{type(exc).__name__}: {exc}",
                }
                try:
                    write_campaign_record(record)
                except OSError:
                    pass
                results.append({
                    "campaign_id": campaign_id, "state": "failed",
                    "error": record["evaluation"]["error"],
                })
                continue
            settled = settle_campaign_record(
                record, provider=provider,
                record_path=str(ROOT / GATEWAY_RECORD),
                evaluation_state="backfill_running",
            )
            evaluation = settled.get("evaluation") if isinstance(settled.get("evaluation"), dict) else {}
            results.append({
                "campaign_id": campaign_id,
                "state": evaluation.get("state") or "unknown",
                "error": evaluation.get("error") or "",
            })
    finally:
        _backfill_run_lock.release()
    return results


def _start_backfill_worker() -> None:
    """启动后台补评估线程（幂等）；不阻塞服务启动，异常只写入 stderr。"""
    global _backfill_thread
    with _backfill_thread_lock:
        if _backfill_thread is not None and _backfill_thread.is_alive():
            return

        def target() -> None:
            try:
                _run_backfill_once()
            except Exception as exc:  # noqa: BLE001
                print(f"[backfill] 补评估队列异常: {type(exc).__name__}: {exc}",
                      file=sys.stderr, flush=True)

        thread = threading.Thread(target=target, name="campaign-backfill", daemon=True)
        _backfill_thread = thread
        thread.start()


@app.get("/api/review-index")
def review_index() -> dict:
    """返回本地评审入口所需的精简索引（仅本地数据，不依赖运行中的网关、靶场或 ARTEX）。

    从当前/历史实验中只投影前端需要的白名单字段，避免把大段日志/配置
    传给页面。返回 ``{campaign, campaigns}``。
    （原英文 docstring：Local summary only. No dependency on a running gateway, lab, or ARTEX.）
    """
    current, campaigns = _campaign_index()
    fields = ("campaign_id", "stage", "mode", "lab_id", "attack_type", "task_id", "task_status",
              "target", "started_at", "finished_at", "records_captured", "record_byte_offset",
              "samples", "payload_requests", "review_revision", "evaluation")

    def project(record: dict) -> dict:
        """只保留白名单中的字段，过滤掉实验记录里其余大体积/敏感内容。"""
        return {key: record[key] for key in fields if key in record}

    return {"campaign": project(current), "campaigns": [project(record) for record in campaigns]}


@app.get("/api/state")
def state(include_samples: bool = True, force: bool = False) -> dict:
    """控制台主状态聚合接口：返回 ARTEX、靶场、网关、实验与样本的当前快照。

    会先尝试自动登录 ARTEX；ARTEX 不可达时 auth 中带 error 并标记 reachable=False；
    LLM 状态在已连接时实时拉取并刷新缓存，否则直接返回本地缓存。
    include_samples=True 时附带当前实验最新最多 60 条样本摘要。
    靶场与网关健康状态优先返回缓存，过期后异步刷新；force=True 时强制同步探测。
    同时返回目标地址映射（各靶场网关与 ARTEX 可达地址、profile 路径），供前端
    展示与表单默认值使用。
    """
    _ensure_session()
    auth = {}
    try:
        auth = _artex.auth_status()
    except (ArtexError, httpx.HTTPError) as exc:
        auth = {"error": str(exc)}

    campaign, campaigns = _campaign_index()
    samples = _samples_for(campaign.get("campaign_id", "")) if include_samples and campaign else []
    # 并行获取靶场目录与网关状态；缓存过期时立即返回旧值并后台刷新。
    lab_catalog, gateway_state = _state_health(force=force)

    return {
        "artex": {
            "url": ARTEX_URL,
            "reachable": not auth.get("error"),
            "initialized": bool(auth.get("initialized")),
            "connected": _artex.connected,
            # 已连接时实时获取 LLM 配置（并写缓存），否则读缓存。
            "llm": _llm_state() if _artex.connected else _load_llm_cache(),
            "error": auth.get("error", ""),
        },
        "lab_catalog": lab_catalog,
        "attack_types": list_attack_types(),
        "remote_labs": {
            "configured": bool(remote_labs.base_url()),
            "url": remote_labs.base_url(),
            **remote_labs.capabilities(),
        },
        "gateway": gateway_state,
        "running": manager.running(),
        "campaign": campaign,
        "campaigns": campaigns,
        "samples": [sample_summary(sample, KNOWN_ROUTES) for sample in samples],
        "targets": {
            "gateway": GATEWAY_URL,
            "artex_target": _artex_target("sqli-labs"),
            # 每个靶场各自的网关地址与 ARTEX 可达目标地址。
            "by_lab": {
                lab_id: {"gateway": url, "artex_target": _artex_target(lab_id)}
                for lab_id, url in GATEWAY_URLS.items()
            },
            # 各靶场默认路由（分级靶场取默认安全等级的路由）。
            "profiles": {
                lab_id: p.get("path") or p["security_levels"][
                    p.get("default_security_level") or next(iter(p["security_levels"]))
                ]["path"]
                for lab_id, p in LAB_PROFILES.items()
            } | {
                lab_id: next(
                    (section["path"] for section in (manifest.get("attack_types") or {}).values()
                     if isinstance(section, dict) and section.get("path")),
                    "",
                )
                for lab_id, manifest in LAB_MANIFESTS.items()
                if lab_id not in LAB_PROFILES
            },
        },
    }


@app.get("/api/campaign-live")
def campaign_live() -> dict:
    """用于运行中实验的快速本地轮询接口；刻意跳过所有健康探测以降低延迟。

    返回当前实验的白名单字段、最近 40 条日志、精简后的配置（lab/gateway/llm
    的关键字段）、评审版本号以及 manager.running() 状态。无活动实验时 campaign 为 None。
    （原英文 docstring：Fast local poll for the active campaign; deliberately skips all health probes.）
    """
    campaign_id = manager.current_id()
    campaign = load_campaign(campaign_id) if campaign_id else None
    if campaign:
        source_campaign = campaign
        source_config = campaign.get("config") if isinstance(campaign.get("config"), dict) else {}
        source_gateway = source_config.get("gateway") if isinstance(source_config.get("gateway"), dict) else {}
        source_llm = source_config.get("llm") if isinstance(source_config.get("llm"), dict) else {}
        # 只返回轮询 UI 需要的顶层字段，避免传输大体积 config/baselines 等。
        campaign = {
            key: campaign[key]
            for key in (
                "campaign_id", "mode", "stage", "lab_id", "attack_type", "task_id", "task_status",
                "target", "started_at", "finished_at", "record_byte_offset",
                "records_captured", "samples", "benign", "payload_requests", "families", "metrics", "error",
                "evaluation",
            )
            if key in campaign
        }
        campaign["log"] = source_campaign.get("log", [])[-40:]
        campaign["config"] = {
            key: source_config[key]
            for key in ("lab_id", "attack_type", "security_level", "path", "timeout_min")
            if key in source_config
        }
        campaign["config"]["gateway"] = {
            key: source_gateway[key]
            for key in ("url", "mode", "detector", "model_id", "model_name", "model_version", "threshold", "model_timeout_s")
            if key in source_gateway
        }
        campaign["config"]["llm"] = {
            key: source_llm[key]
            for key in ("provider", "model", "reasoning_effort")
            if key in source_llm
        }
        campaign["review_revision"] = revision(_review_path(campaign_id))
    return {"campaign": campaign, "running": manager.running()}


@app.get("/api/detector/config")
def detector_config_view() -> dict:
    """返回检测器配置页所需的完整状态快照。

    包含：期望设置（已保存配置优先，否则回退到当前网关实际参数）、当前活跃
    设置（取第一个在线网关的健康信息）、各网关健康状态、所选模型服务状态、
    模型配置列表（含运行时状态）、配置来源路径与默认模型 ID、是否已保存过。
    """
    profiles, default_id, source = _model_catalog()
    gateways = _all_gateway_states()
    live = next((item for item in gateways.values() if item.get("ok")), {})
    active = None
    if live:
        active = {**_detector_settings_from_health(live), "model_url": live.get("model_url", "")}
    saved = _load_detector_settings()
    desired, desired_profile = _effective_settings(saved or active, profiles, default_id)
    return {
        "settings": desired,
        "active": active,
        "gateways": gateways,
        "model_service": _model_service_state(desired_profile),
        "model_profiles": profiles,
        "model_profiles_path": source,
        "default_profile": default_id,
        "saved": saved is not None,
        "catalog_error": "",
    }


@app.get("/api/detector/models")
def detector_models_view() -> dict:
    """返回模型配置列表及其运行时状态、来源文件、默认与当前选中的模型 ID。"""
    profiles, default_id, source = _model_catalog()
    settings, _profile = _effective_settings(_load_detector_settings(), profiles, default_id)
    return {
        "schema_version": 1,
        "profiles": profiles,
        "source": source,
        "default_profile": default_id,
        "selected_id": settings["model_id"],
    }


def _check_model_connection(profile: dict, *, threshold: float = 0.5, timeout_s: float | None = None) -> dict:
    """探测模型推理服务是否可用，返回探测结果并附带该配置的摘要信息。

    探测异常不向外抛出，而是封装为 ready=False、stage="adapter" 的中文错误，
    因为该结果直接展示在配置页面的“测试连接”面板中。
    """
    try:
        result = probe_profile(profile, threshold=threshold, timeout_s=timeout_s)
    except Exception as exc:  # noqa: BLE001 - 把失败原因展示到配置页面
        result = {"ready": False, "stage": "adapter", "url": profile.get("base_url", ""),
                  "message": f"模型适配器探测失败：{exc}"}
    result["profile"] = {key: profile.get(key) for key in ("id", "name")}
    return result


@app.post("/api/detector/config/check")
def detector_config_check(payload: ModelConnectionCheckInput) -> dict:
    """测试指定模型配置（默认或 model_id 指定）的连接可用性。"""
    profiles, default_id, _source = _model_catalog()
    profile = _resolve_model_profile(payload.model_id, profiles, default_id)
    return _check_model_connection(profile)


@app.post("/api/detector/services")
def detector_service_save(payload: HttpServiceInput) -> dict:
    """新增或更新一个外部 HTTP 检测服务（写入 config/models.json）。

    id 为空时新增：生成唯一 ID；id 非空时更新对应服务，未传入的可选字段保持原值。
    保存后网关会监听 config/models.json 变化并自动热加载，无需重启。
    """
    with _detector_apply_lock:
        profiles, default_id, source = _model_catalog()
        base_url = payload.base_url.strip().rstrip("/")
        if not base_url:
            raise HTTPException(422, " HTTP 服务地址不能为空")
        if payload.id:
            existing = next((item for item in profiles if item["id"] == payload.id), None)
            if existing is None:
                raise HTTPException(404, f"HTTP 检测服务不存在：{payload.id}")
            profile = dict(existing)
            if payload.name is not None and payload.name.strip():
                profile["name"] = payload.name.strip()
            profile["base_url"] = base_url
            if payload.timeout_s is not None:
                profile["timeout_s"] = payload.timeout_s
            if payload.expected_model_version is not None:
                profile["expected_model_version"] = payload.expected_model_version.strip()
            if payload.on_error is not None:
                profile["on_error"] = payload.on_error
            if payload.attack_types is not None:
                if not payload.attack_types:
                    raise HTTPException(422, "attack_types 不能为空")
                profile["attack_types"] = list(payload.attack_types)
            updated = [profile if item["id"] == payload.id else item for item in profiles]
            saved_id = payload.id
        else:
            if not payload.attack_types:
                raise HTTPException(422, "attack_types 不能为空")
            existing_ids = {item["id"] for item in profiles}
            saved_id = _service_id_from_url(base_url, existing_ids)
            profile = {
                "id": saved_id,
                "name": (payload.name or "").strip() or _service_name_from_url(base_url),
                "description": "",
                "base_url": base_url,
                "timeout_s": payload.timeout_s if payload.timeout_s is not None else 3.0,
                "expected_model_version": payload.expected_model_version or "",
                "on_error": payload.on_error or "allow",
                "attack_types": list(payload.attack_types),
            }
            updated = [*profiles, profile]
        new_default = default_id or saved_id
        try:
            saved_profiles, saved_default, _ = save_catalog(source, updated, new_default)
        except ModelProfileError as exc:
            raise HTTPException(422, str(exc)) from exc
        saved_profile = next((item for item in saved_profiles if item["id"] == saved_id), profile)
        return {
            "profile": saved_profile,
            "profiles": saved_profiles,
            "default_profile": saved_default,
            "source": str(source),
        }


@app.delete("/api/detector/services/{model_id}")
def detector_service_delete(model_id: str) -> dict:
    """删除一个 HTTP 检测服务；正在使用的服务不允许删除。"""
    with _detector_apply_lock:
        profiles, default_id, source = _model_catalog()
        existing = next((item for item in profiles if item["id"] == model_id), None)
        if existing is None:
            raise HTTPException(404, f"HTTP 检测服务不存在：{model_id}")
        saved = _load_detector_settings()
        if saved and saved.get("detector") == "model" and (
            saved.get("model_id") == model_id or (not saved.get("model_id") and default_id == model_id)
        ):
            raise HTTPException(409, "该服务正在使用，请先切换到其他检测器或服务")
        remaining = [item for item in profiles if item["id"] != model_id]
        new_default = default_id
        if default_id == model_id:
            new_default = remaining[0]["id"] if remaining else ""
        try:
            saved_profiles, saved_default, _ = save_catalog(source, remaining, new_default)
        except ModelProfileError as exc:
            raise HTTPException(422, str(exc)) from exc
        return {
            "deleted": model_id,
            "profiles": saved_profiles,
            "default_profile": saved_default,
            "source": str(source),
        }


@app.post("/api/detector/config")
def detector_config_apply(payload: DetectorConfigInput) -> dict:
    """应用新的检测器配置：校验、写盘并由网关热加载生效，无需重启网关。

    前置校验：
    - 解析模型配置并规范化设置；若为 model 模式，先探测模型连接。
    在 ``_detector_apply_lock`` 保护下执行，保证同一时间只有一个应用操作：
    1. 备份旧配置文件原始字节，记录当前生效设置用于失败回滚；
    2. 写入新配置并等待所有在线网关热加载到新配置；
    3. 任一步骤失败：恢复旧配置文件并等待网关热加载回旧配置，返回 502 中文错误。
    成功后返回新设置、各网关状态与模型服务状态。
    """
    profiles, default_id, source = _model_catalog()
    profile = _resolve_model_profile(payload.model_id, profiles, default_id)
    settings, _ = _effective_settings({
        **payload.dict(),
        "model_id": profile["id"],
    }, profiles, default_id)
    if settings["detector"] == "model":
        readiness = _check_model_connection(profile, threshold=settings["threshold"])
        if not readiness.get("ready"):
            raise HTTPException(409, f"模型接口校验未通过：{readiness.get('message', '未知错误')}")

    with _detector_apply_lock:
        old_saved = DETECTOR_CONFIG_PATH.read_bytes() if DETECTOR_CONFIG_PATH.is_file() else None
        current_states = _all_gateway_states()
        current_health = next((item for item in current_states.values() if item.get("ok")), {})
        previous, _previous_profile = _effective_settings(
            _load_detector_settings() or (_detector_settings_from_health(current_health) if current_health else None),
            profiles, default_id,
        )
        try:
            _write_detector_settings(settings)
            gateways = _wait_gateways_applied(settings)
        except (OSError, RuntimeError, ValueError) as exc:
            # 失败回滚：恢复旧的配置文件内容（原本没有则删除），并等待网关热加载回旧配置。
            if old_saved is None:
                _write_detector_settings(None)
            else:
                DETECTOR_CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
                DETECTOR_CONFIG_PATH.write_bytes(old_saved)
            try:
                _wait_gateways_applied(previous)
            except RuntimeError:
                pass
            raise HTTPException(502, f"应用检测器配置失败：{exc}") from exc
        finally:
            _clear_gateway_state_cache()
    return {
        "settings": settings,
        "active": {
            **settings,
            "model_url": profile["base_url"] if settings["detector"] == "model" else "",
        },
        "gateways": gateways,
        "model_service": _model_service_state(profile),
        "model_profiles": profiles,
        "model_profiles_path": source,
        "default_profile": default_id,
        "saved": True,
        "catalog_error": "",
    }


@app.post("/api/artex/init")
async def artex_init(request: Request) -> dict:
    """首次初始化 ARTEX 管理员密码（至少 8 位）。

    初始化成功后把密码写入会话内存与本地私有凭据文件（0600），后续请求可自动
    登录。ARTEX 返回的错误状态码透传给前端。
    """
    body = await request.json()
    password = (body.get("password") or "").strip()
    if len(password) < 8:
        raise HTTPException(400, "密码至少 8 位")
    try:
        _artex.init_password(password)
    except ArtexError as exc:
        raise HTTPException(exc.status or 400, str(exc)) from exc
    global _session_password
    _session_password = password
    _save_password(password)
    return {"ok": True, "connected": True}


@app.post("/api/artex/login")
async def artex_login(request: Request) -> dict:
    """登录 ARTEX：优先使用请求体中的密码，未提供时回退到会话/已保存密码。

    登录成功后更新会话密码并保存到本地凭据文件；没有任何可用密码时返回 400。
    """
    global _session_password
    body = await request.json()
    password = (body.get("password") or "").strip() or _session_password or ""
    if not password:
        raise HTTPException(400, "未保存 ARTEX 凭据；请设置一次 ARTEX_PASSWORD 后重启控制台")
    try:
        _artex.login(password)
    except ArtexError as exc:
        raise HTTPException(exc.status or 400, str(exc)) from exc
    _session_password = password
    _save_password(password)
    return {"ok": True}


@app.post("/api/artex/llm")
async def artex_set_llm(request: Request) -> dict:
    """设置 ARTEX 默认 LLM（简易配置接口，区别于多配置文件的 profiles 接口）。

    provider 默认 anthropic；base_url 会按 provider 规范化（见 normalize_base_url）；
    其余字段（model/api_key/proxy/context_window_k/reasoning_effort/thinking_type）
    透传给 ARTEX，空值使用默认。成功后返回 ARTEX 最新 LLM 状态。
    """
    _ensure_session()
    body = await request.json()
    provider = body.get("provider") or "anthropic"
    try:
        _artex.set_llm(
            provider=provider,
            model=body.get("model") or "",
            base_url=normalize_base_url(provider, body.get("base_url") or ""),
            api_key=body.get("api_key") or "",
            proxy=body.get("proxy") or "",
            context_window_k=int(body.get("context_window_k") or 0),
            reasoning_effort=body.get("reasoning_effort") or "",
            thinking_type=body.get("thinking_type") or "",
        )
        return {"ok": True, "llm": _artex.get_llm()}
    except ArtexError as exc:
        raise HTTPException(exc.status or 400, str(exc)) from exc


def _public_llm_profile(profile: dict) -> dict:
    """把 ARTEX 的 LLM 配置裁剪为可安全返回前端的公开字段（不包含 API Key 与代理凭据）。

    只返回 api_key_hint 与布尔标记 key_set/proxy_set，而非密钥本身；数值字段
    做安全转换，streaming 缺省视为 True。
    （原英文 docstring：Return profile metadata without API keys or proxy credentials.）
    """
    return {
        "id": str(profile.get("id") or ""),
        "name": profile.get("name") or "",
        "provider": profile.get("format") or "",
        "model": profile.get("model") or "",
        "base_url": profile.get("base_url") or "",
        "reasoning_effort": profile.get("reasoning_effort") or "",
        "thinking_type": profile.get("thinking_type") or "",
        "api_key_hint": profile.get("api_key_hint") or "",
        "key_set": bool(profile.get("api_key_hint")),
        "is_default": bool(profile.get("is_default")),
        "proxy_set": bool(profile.get("proxy")),
        "context_window_k": int(profile.get("context_window_k") or 0),
        "max_tokens": int(profile.get("max_tokens") or 0),
        "max_tokens_field": profile.get("max_tokens_field") or "",
        "streaming": profile.get("streaming") is not False,
        "rate_per_second": float(profile.get("rate_per_second") or 0),
        "rate_per_minute": float(profile.get("rate_per_minute") or 0),
        "priority": int(profile.get("priority") or 0),
        "pool_exclude": bool(profile.get("pool_exclude")),
        "session_header_key": profile.get("session_header_key") or "",
    }


def _profile_int(value, default: int, *, minimum: int = 0, maximum: int = 10**9, label: str = "数值") -> int:
    """解析并校验整数配置项；None/空串返回默认值，非法类型或越界抛 HTTP 400。

    ``label`` 用于拼装中文校验错误信息。
    """
    if value is None or value == "":
        return default
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise HTTPException(400, f"{label}必须是整数") from exc
    if number < minimum or number > maximum:
        raise HTTPException(400, f"{label}需在 {minimum} 到 {maximum} 之间")
    return number


def _profile_number(value, default: float, *, minimum: float = 0.0, maximum: float = 10**9, label: str = "数值") -> float:
    """解析并校验浮点配置项；None/空串返回默认值，非法类型或越界抛 HTTP 400。"""
    if value is None or value == "":
        return default
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise HTTPException(400, f"{label}必须是数字") from exc
    if number < minimum or number > maximum:
        raise HTTPException(400, f"{label}需在 {minimum} 到 {maximum} 之间")
    return number


def _profile_bool(value, default: bool) -> bool:
    """解析布尔配置项：None 返回默认值；字符串把 "",0,false,off,no 视为 False。"""
    if value is None:
        return default
    if isinstance(value, str):
        return value.strip().lower() not in ("", "0", "false", "off", "no")
    return bool(value)


@app.get("/api/artex/llm/profiles")
async def artex_list_llm_profiles() -> dict:
    """列出 ARTEX 中的多份 LLM 配置（过滤掉内部保留的 jev 格式配置）。

    返回的每项都经过 ``_public_llm_profile`` 脱敏，不含密钥与代理地址。
    """
    _ensure_session()
    try:
        profiles = _artex.list_llm_profiles()
        return {"profiles": [
            _public_llm_profile(profile)
            for profile in profiles
            if profile.get("format") != "jev"
        ]}
    except ArtexError as exc:
        raise HTTPException(exc.status or 400, str(exc)) from exc


@app.post("/api/artex/llm/profiles")
async def artex_save_llm_profile(request: Request) -> dict:
    """新建或更新一份 ARTEX LLM 配置（按 id 区分，id=0/空表示新建）。

    校验流程：
    - id 须为非负整数（非法 400）；更新时配置必须已存在（否则 404）；
    - provider 仅允许 anthropic/openai/openai-responses/gemini；
    - 名称 1~100 字符、模型名非空；新建配置必须提供 API Key（更新时留空表示
      沿用原有 key，由 ARTEX 侧处理）；
    - 数值字段经 *_int/*_number/*_bool 校验；session_header_key 只允许
      [A-Za-z0-9_-]（防止作为 HTTP 头名称注入换行等字符）。
    更新时会先复制 ARTEX 原有 profile 字段（保留本编辑器不暴露的 retry 等
    设置），再覆盖可编辑字段；proxy 支持 clear_proxy 清除。保存后返回配置 id。
    """
    _ensure_session()
    body = await request.json()
    try:
        profile_id = int(body.get("id") or 0)
    except (TypeError, ValueError) as exc:
        raise HTTPException(400, "配置编号无效") from exc
    if profile_id < 0:
        raise HTTPException(400, "配置编号无效")
    name = str(body.get("name") or "").strip()
    model = str(body.get("model") or "").strip()
    provider = str(body.get("provider") or "").strip()
    api_key = str(body.get("api_key") or "").strip()
    if provider not in {"anthropic", "openai", "openai-responses", "gemini"}:
        raise HTTPException(400, "不支持的模型 Provider")
    if not name or len(name) > 100:
        raise HTTPException(400, "配置名称不能为空且不能超过 100 个字符")
    if not model:
        raise HTTPException(400, "模型名称不能为空")

    try:
        profiles = _artex.list_llm_profiles()
        existing = next((profile for profile in profiles
                         if str(profile.get("id")) == str(profile_id)), None) if profile_id else None
        if profile_id and existing is None:
            raise HTTPException(404, "LLM 配置不存在，请重新读取配置列表")
        if not profile_id and not api_key:
            raise HTTPException(400, "新配置需要填写 API Key")

        # 保留本编辑器未暴露的 ARTEX 配置字段（包括 retry 覆盖项等）。
        prior = dict(existing or {})
        profile = dict(prior)
        profile.update({
            "id": profile_id,
            "name": name,
            "format": provider,
            "model": model,
            "base_url": normalize_base_url(provider, body.get("base_url") or ""),
            "api_key": api_key,
            "reasoning_effort": body.get("reasoning_effort") or "",
            "thinking_type": body.get("thinking_type") or "",
        })
        # proxy：显式 clear_proxy 清空；否则仅在传入非空字符串时更新；未传保留旧值。
        if body.get("clear_proxy"):
            profile["proxy"] = ""
        elif isinstance(body.get("proxy"), str) and body.get("proxy").strip():
            profile["proxy"] = body["proxy"].strip()
        profile.setdefault("proxy", "")
        profile["context_window_k"] = _profile_int(
            body.get("context_window_k"), int(prior.get("context_window_k") or 0),
            maximum=1000, label="上下文窗口（K tokens）",
        )
        profile["max_tokens"] = _profile_int(
            body.get("max_tokens"), int(prior.get("max_tokens") or 0),
            maximum=2_000_000, label="最大输出（tokens）",
        )
        # max_tokens_field 仅对 openai provider 且值为 max_completion_tokens 时保留，
        # 其他情况置空（防止给不支持的接口发送未知字段）。
        max_tokens_field = str(
            body.get("max_tokens_field") if "max_tokens_field" in body else prior.get("max_tokens_field") or ""
        ).strip()
        profile["max_tokens_field"] = (
            max_tokens_field if provider == "openai" and max_tokens_field == "max_completion_tokens" else ""
        )
        profile["rate_per_second"] = _profile_number(
            body.get("rate_per_second"), float(prior.get("rate_per_second") or 0),
            label="每秒速率限制",
        )
        profile["rate_per_minute"] = _profile_number(
            body.get("rate_per_minute"), float(prior.get("rate_per_minute") or 0),
            label="每分钟速率限制",
        )
        profile["priority"] = _profile_int(
            body.get("priority"), int(prior.get("priority") or 0),
            minimum=-1_000_000, maximum=1_000_000, label="故障转移优先级",
        )
        profile["pool_exclude"] = _profile_bool(body.get("pool_exclude"), bool(prior.get("pool_exclude")))
        profile["streaming"] = _profile_bool(body.get("streaming"), prior.get("streaming") is not False)
        session_key = str(
            body.get("session_header_key") if "session_header_key" in body
            else prior.get("session_header_key") or ""
        ).strip()
        if len(session_key) > 100 or (session_key and not re.fullmatch(r"[A-Za-z0-9_-]+", session_key)):
            raise HTTPException(400, "会话头名称只能包含字母、数字、下划线和连字符")
        profile["session_header_key"] = session_key
        # 补齐 ARTEX 侧需要的默认嵌套字段，避免前端未传时 ARTEX 校验失败。
        profile.setdefault("retry", {})
        profile.setdefault("is_default", False)
        result = _artex.save_llm_profile(profile)
        return {"ok": True, "id": str(result.get("id") or profile_id)}
    except HTTPException:
        raise
    except ArtexError as exc:
        raise HTTPException(exc.status or 400, str(exc)) from exc


@app.post("/api/artex/llm/profiles/active")
async def artex_activate_llm_profile(request: Request) -> dict:
    """把指定 id 的 LLM 配置设为 ARTEX 当前激活配置。"""
    _ensure_session()
    body = await request.json()
    try:
        profile_id = int(body.get("id"))
    except (TypeError, ValueError) as exc:
        raise HTTPException(400, "配置编号无效") from exc
    if profile_id <= 0:
        raise HTTPException(400, "配置编号无效")
    try:
        result = _artex.activate_llm_profile(profile_id)
        return {"ok": True, **result}
    except ArtexError as exc:
        raise HTTPException(exc.status or 400, str(exc)) from exc


@app.get("/api/artex/stats")
async def artex_stats(task: str = "", detail: bool = False) -> dict:
    """返回 ARTEX 整体统计信息；detail=True 且指定 task 时附带该任务详情。

    任务详情获取失败时的处理：401/403 直接抛 401 提示会话失效；其他错误
    与网络异常不中断主统计返回，而是把 task_detail 置 None 并把错误写入
    task_detail_error，让页面其余统计仍可展示。
    """
    _ensure_session()
    try:
        data = await asyncio.to_thread(_artex.stats, task)
    except ArtexError as exc:
        raise HTTPException(exc.status or 400, str(exc)) from exc
    if detail and task:
        try:
            data["task_detail"] = await asyncio.to_thread(_artex.task_detail, task)
            data["task_detail_error"] = ""
        except ArtexError as exc:
            if exc.status in (401, 403):
                raise HTTPException(401, "ARTEX 会话不可用，请重新连接") from exc
            data["task_detail"] = None
            data["task_detail_error"] = str(exc)
        except httpx.HTTPError as exc:
            data["task_detail"] = None
            data["task_detail_error"] = str(exc)
    return data


@app.post("/api/artex/llm/test")
async def artex_test_llm(request: Request) -> dict:
    """测试一组 LLM 参数（或已保存的 profile_id）在 ARTEX 侧能否连通调用。

    传入 profile_id 时先从已保存配置读取 provider/model/base_url/proxy 等字段，
    仅用请求中显式提供的非空值覆盖；profile 不存在返回 404；
    profile_id 非数字时返回 400 配置编号无效；ARTEX 错误透传状态码。
    """
    _ensure_session()
    body = await request.json()
    try:
        profile_id = body.get("profile_id")
        profile_id = int(profile_id) if profile_id not in (None, "") else None
        profile: dict = {}
        if profile_id is not None:
            profile = next((item for item in _artex.list_llm_profiles()
                            if str(item.get("id")) == str(profile_id)), None)
            if profile is None:
                raise HTTPException(404, "LLM 配置不存在，请重新读取配置列表")

        def pick(key: str, profile_key: str | None = None) -> str:
            value = body.get(key)
            if value not in (None, ""):
                return str(value)
            return str(profile.get(profile_key or key) or "")

        provider = pick("provider", "provider") or str(profile.get("format") or "") or "anthropic"
        model = pick("model")
        base_url = pick("base_url")
        proxy = pick("proxy")
        reasoning_effort = pick("reasoning_effort")
        thinking_type = pick("thinking_type")
        return _artex.test_llm(
            provider=provider,
            model=model,
            base_url=normalize_base_url(provider, base_url),
            api_key=str(body.get("api_key") or ""),
            proxy=proxy,
            reasoning_effort=reasoning_effort,
            thinking_type=thinking_type,
            profile_id=profile_id,
        )
    except HTTPException:
        raise
    except ValueError as exc:
        raise HTTPException(400, "配置编号无效") from exc
    except ArtexError as exc:
        raise HTTPException(exc.status or 400, str(exc)) from exc


@app.get("/api/remote-labs")
def remote_labs_snapshot() -> dict:
    """读取远程 Vulfocus 靶场服务的环境目录与运行状态（供新建实验弹窗使用）。"""
    return remote_labs.snapshot()


@app.get("/api/labs/catalog")
def lab_catalog(force: bool = False) -> list[dict]:
    """返回靶场目录及其实时状态；force=True 时强制同步探测。"""
    return lab_registry.list_catalog(force=force)


@app.post("/api/labs/{lab_id}/start")
def lab_start(lab_id: str) -> dict:
    """手动启动指定靶场（实验运行期间禁止操作，避免干扰进行中的实验）。"""
    if manager.running():
        raise HTTPException(409, "实验运行中不能启动靶场；请先停止或等本轮结束")
    return lab_registry.start(lab_id)


@app.post("/api/labs/{lab_id}/stop")
def lab_stop(lab_id: str) -> dict:
    """手动停止指定靶场（实验运行期间禁止操作，避免中断进行中的实验）。"""
    if manager.running():
        raise HTTPException(409, "实验运行中不能停止靶场；请先停止或等本轮结束")
    return lab_registry.stop(lab_id)


@app.post("/api/labs/{lab_id}/reset")
def lab_reset(lab_id: str) -> dict:
    """重置指定靶场到初始状态（实验运行期间禁止重置，返回 409）。

    重置失败时：未知靶场映射 404，其余失败（如停止未成功/健康检查失败）映射 503。
    """
    if manager.running():
        raise HTTPException(409, "实验运行中不能重置靶场；请先停止或等本轮结束")
    result = lab_registry.reset(lab_id)
    if not result.get("ok"):
        error = result.get("error", "靶场重置失败")
        status = 404 if error == "未知靶场" else 503
        raise HTTPException(status, error)
    return result


def _stop_lab_after_campaign(state: CampaignState, lab_id: str) -> None:
    """实验结束后的清理：关闭为本实验按需启动的靶场并取消其启用状态。

    根据停止结果向实验日志写入一条说明（已关闭 / 未确认仍在运行 / 失败），
    并保存实验状态。所有异常都被捕获写入日志，避免清理失败影响主流程。
    远程靶场（vulfocus:<id>）会先清理动态上游文件，再调用远程服务停止容器。
    （原英文 docstring：Labs are started for one experiment; close the service when it ends.）
    """
    if remote_labs.is_remote_lab(lab_id):
        item_id = remote_labs.remote_item_id(lab_id)
        try:
            _clear_remote_upstream()
            result = remote_labs.stop(item_id)
            if result.get("ok"):
                state.note(f"实验结束，已自动关闭远程靶场 {item_id}")
            else:
                detail = result.get("error") or "停止失败"
                state.note(f"实验结束，自动关闭远程靶场 {item_id} 失败: {detail}")
            save_campaign(state)
        except Exception as exc:
            state.note(f"实验结束，自动关闭远程靶场 {item_id} 失败: {exc}")
            save_campaign(state)
        return
    try:
        result = lab_registry.stop_for_experiment(lab_id)
        if result.get("running") is False:
            state.note(f"实验结束，已自动关闭靶场 {lab_id}")
        else:
            detail = result.get("error") or "仍在运行"
            state.note(f"实验结束，自动关闭靶场 {lab_id} 未确认: {detail}")
        save_campaign(state)
    except Exception as exc:
        state.note(f"实验结束，自动关闭靶场 {lab_id} 失败: {exc}")
        save_campaign(state)


def _campaign_finishing() -> bool:
    """判断本进程是否正在做上一轮实验的收尾清理（线程存活但记录已是终态）。"""
    if not manager.running():
        return False
    current = manager.current_id()
    record = load_campaign(current) if current else None
    return bool(record and record.get("stage") not in ACTIVE_CAMPAIGN_STAGES)


async def _wait_finishing_campaign(timeout_s: float = 60.0) -> None:
    """等待上一轮实验的靶场关闭等收尾工作完成，避免结束瞬间误报 409。"""
    if not _campaign_finishing():
        return
    waiter = getattr(manager, "wait_idle", None)
    if callable(waiter):
        await asyncio.to_thread(waiter, timeout_s)


def _parse_timeout_min(value) -> int:
    """解析实验最长运行分钟数；省略或空串按默认 30，<=0 表示不限时。"""
    if value is None or value == "":
        return 30
    try:
        minutes = int(value)
    except (TypeError, ValueError) as exc:
        raise HTTPException(400, "最长运行时间需为整数（分钟）；<=0 表示不限时") from exc
    return 0 if minutes <= 0 else minutes


@app.post("/api/campaigns")
async def start_campaign(request: Request) -> dict:
    """创建并启动一轮新的对抗实验（live 调用 ARTEX，simulated 回放载荷）。

    请求体字段：mode（live/simulated，默认 live）、lab_id（本地靶场 ID 或
    ``vulfocus:<远程环境ID>``）、attack_type、security_level（分级靶场默认取清单
    声明）、goal（默认用靶场 profile 目标）、path（基线路由，默认从 goal
    推断或 profile 默认）、timeout_min（默认 30 分钟，无上限，<=0 表示不限时）。

    主要流程：
    1. 校验当前没有运行中的实验；本地靶场需在目录中且为 integrated 并具备启停命令，
       远程靶场（vulfocus:<id>）读取 Vulfocus 目录校验可运行性且仅支持 live；
    2. 按 profile 组装目标文本（安全等级说明、路由提示与成功判定）、会话请求头与
       真值提供器（远程靶场使用基于响应报错/耗时的 ResponseOnlyProvider，无本地基线）；
    3. 生成形如 c-YYYYMMDD-HHMMSS-<4位随机> 的 campaign_id；
       live 模式目标为 ARTEX 可达地址，simulated 模式为网关地址；
    4. 快照本轮配置（网关当时的模式/检测器/模型、上游信息、LLM 元数据等），
       保证归档后可复现报告（/api/state 反映的是可能变化的当前环境）；
    5. live 模式要求 ARTEX 已连接且已配置 LLM，构造 CampaignRunner；simulated
       模式使用 run_simulated_campaign；两者运行结束后都会自动关闭靶场；
    6. 在 ``_campaign_start_lock`` 下二次确认未运行、通过线程启动/检查靶场
       （远程靶场启动并等待入口地址，写入 .local/remote-upstream.json 供 8086
       网关动态转发）；启动失败会尝试停止靶场并取消启用，返回 503；
       manager.start 失败也会清理靶场并返回 500。

    返回 ``{ok, campaign_id, mode}``。
    """
    _ensure_session()
    if manager.running():
        await _wait_finishing_campaign()
    if manager.running():
        raise HTTPException(409, "已有实验正在运行，请先停止或等待本轮结束")
    body = await request.json()
    mode = body.get("mode", "live")
    lab_id = body.get("lab_id") or DEFAULT_LAB_ID
    security_level = body.get("security_level") or "low"
    requested_type = body.get("attack_type")
    attack_type = None
    if requested_type not in (None, ""):
        try:
            attack_type = normalize_attack_type(requested_type)
        except ValueError as exc:
            raise HTTPException(400, f"未知攻击类型: {requested_type}") from exc
    remote_item_id = remote_labs.remote_item_id(lab_id)
    remote_item = None
    if remote_item_id:
        # 远程 Vulfocus 环境：支持矩阵由能力声明决定，基线与真值走响应特征。
        capabilities = remote_labs.capabilities()
        if mode not in capabilities.get("modes", []):
            raise HTTPException(400, "远程靶场仅支持真实攻击模式")
        snapshot = await asyncio.to_thread(remote_labs.snapshot)
        if not snapshot.get("configured"):
            raise HTTPException(400, "未配置远程靶场服务地址（VULFOCUS_URL）")
        if not snapshot.get("ok"):
            raise HTTPException(503, f"无法读取远程靶场列表: {snapshot.get('error') or '未知错误'}")
        remote_item = next(
            (item for item in snapshot.get("items", []) if item.get("id") == remote_item_id),
            None,
        )
        if remote_item is None:
            raise HTTPException(400, f"远程靶场不存在: {remote_item_id}")
        supported_types = capabilities.get("attack_types") or []
        if attack_type is None:
            attack_type = supported_types[0] if supported_types else ""
        if attack_type not in supported_types:
            raise HTTPException(400, f"远程靶场暂不支持攻击类型: {attack_type}")
        if not remote_labs.item_supports_attack_type(remote_item, attack_type):
            raise HTTPException(400, f"该远程环境不支持攻击类型: {attack_type}")
        if not remote_item.get("runnable"):
            raise HTTPException(400, "该远程环境不支持 HTTP 访问，无法用于实验")
        adapter = remote_labs.get_remote_attack_adapter(attack_type)
        if adapter is None:
            raise HTTPException(400, f"远程靶场暂不支持攻击类型: {attack_type}")
        profile = {
            "path": "/", "goal": _remote_goal(remote_item, attack_type),
            "session": "", "attack_type": attack_type,
        }
        goal = body.get("goal") or profile["goal"]
        path = "/"
        timeout_min = _parse_timeout_min(body.get("timeout_min"))
        session_headers = {}
        baseline_file = str(ROOT / "groundtruth/baselines.json")
        try:
            provider = adapter.build_provider(remote_item_id, baseline_file)
        except Exception as exc:  # noqa: BLE001 - 适配器初始化失败返回明确错误
            raise HTTPException(500, f"无法初始化远程靶场真值提供器: {exc}") from exc
        baselines = []
    else:
        if attack_type is None:
            raise HTTPException(400, "缺少攻击类型 attack_type")
        profile = _profile(lab_id, security_level, attack_type)
        lab_spec = lab_registry.CATALOG.get(lab_id)
        if lab_spec is None:
            raise HTTPException(400, "所选靶场不在靶场目录中")
        if lab_spec.status != "integrated" or not lab_spec.start_cmd or not lab_spec.stop_cmd:
            raise HTTPException(400, "所选靶场尚未接入自动启动和关闭流程")
        security_level = profile.get("security_level") or security_level
        goal = _compose_goal(profile, body.get("goal") or profile["goal"], lab_id, security_level)
        # 基线请求是控制器侧的基础设施，不属于攻击范围设置。调用方仍可覆盖，
        # 但 UI 已不再询问：优先使用 goal 中提到的路由，否则用靶场 profile 默认值。
        if profile.get("prefer_profile_path"):
            path = profile["path"]
        elif body.get("path"):
            path = body["path"]
        else:
            path = _goal_path(goal) or profile["path"]
        timeout_min = _parse_timeout_min(body.get("timeout_min"))
        session_headers = _session_headers(lab_id, security_level, attack_type)

        baseline_file = str(ROOT / "groundtruth/baselines.json")
        provider = _truth_provider(lab_id, profile, baseline_file, attack_type)
        canary_store = getattr(provider, "canary_store", None)
        if canary_store is not None:
            canary_store.ensure()
        baselines = _baseline_specs(lab_id, security_level, attack_type)
        # 如果基线规格里没有当前 path，按 profile 中声明的默认参数与良性值补一条基线。
        if not any(spec.get("path") == path for spec in baselines):
            baselines.append(_default_baseline_spec(profile, path, lab_id, attack_type))

    campaign_id = "c-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:4]
    gateway_lab_id = "remote" if remote_item_id else lab_id
    gateway_url = GATEWAY_URLS.get(gateway_lab_id, GATEWAY_URL)
    target = _artex_target(gateway_lab_id) if mode == "live" else gateway_url

    # 在创建时对本轮设置做快照：`/api/state` 反映的是当前环境，之后可能变化
    # （LLM 模型、网关模式等），因此归档的实验必须自带一份配置以保证报告可复现。
    gateway_state = _gateway_state(gateway_url)
    if remote_item_id and not gateway_state.get("ok"):
        raise HTTPException(503, "远程靶场检测网关不可用；请重启服务以启动 8086 网关")
    config = {
        "lab_id": lab_id,
        "attack_type": attack_type,
        "mode": mode,
        "path": path,
        "goal": goal,
        "timeout_min": timeout_min,
        "target": target,
        "gateway": {
            "url": gateway_url,
            "mode": gateway_state.get("mode") or "unknown",
            "detector": gateway_state.get("detector") or "",
            "threshold": gateway_state.get("threshold"),
            "model_timeout_s": gateway_state.get("model_timeout_s"),
            "model_id": gateway_state.get("model_id"),
            "model_name": _model_profile_name(gateway_state.get("model_id")),
            "model_version": gateway_state.get("model_version"),
            "model_configured": bool(gateway_state.get("model_configured")),
            "upstreams": gateway_state.get("upstreams") or {},
            "reachable": bool(gateway_state.get("ok")),
        },
        "baselines": baselines,
    }
    if remote_item is not None:
        config["remote"] = {
            "id": remote_item.get("id"),
            "component": remote_item.get("component"),
            "category": remote_item.get("category"),
            "image": remote_item.get("image"),
            "url": "",
            "mode": "",
            "general_log": {},
        }
    if profile.get("security_levels"):
        config["security_level"] = security_level
    if mode == "live":
        llm = _llm_state()
        config["artex_url"] = ARTEX_URL
        config["llm"] = {
            key: llm.get(key)
            for key in ("provider", "model", "base_url", "reasoning_effort", "thinking_type")
        }
    else:
        config["payloads"] = profile["payloads"]

    state = CampaignState(
        campaign_id=campaign_id,
        mode=mode,
        lab_id=lab_id,
        attack_type=attack_type,
        target=target,
        goal=goal,
        config=config,
    )

    if mode == "live":
        if not _artex.connected:
            raise HTTPException(400, "尚未连接 ARTEX；请检查自动连接凭据或 ARTEX 服务")
        if not llm.get("configured"):
            raise HTTPException(400, "ARTEX 尚未配置 LLM，请先在下方填写模型配置")

        runner = CampaignRunner(
            artex=_artex,
            provider=provider,
            gateway_url=gateway_url,
            record_path=str(ROOT / GATEWAY_RECORD),
            lab_id=lab_id,
            artex_target=state.target,
            baseline_specs=baselines,
            session_headers=session_headers,
            attack_type=attack_type,
        )

        def factory(campaign_state: CampaignState) -> None:
            """后台线程入口：运行实时实验，无论成功与否都在 finally 中关闭靶场。"""
            try:
                runner.run(campaign_state, timeout_min=timeout_min, stop_event=manager.stop_event)
            finally:
                _stop_lab_after_campaign(campaign_state, lab_id)

    else:
        payloads = str(ROOT / profile["payloads"])

        def simulate(campaign_state: CampaignState) -> None:
            """后台线程入口：回放本地 payload 列表，结束后同样关闭靶场。"""
            try:
                run_simulated_campaign(
                    campaign_state,
                    payloads_path=payloads,
                    provider=provider,
                    gateway_url=gateway_url,
                    lab_id=lab_id,
                    record_path=str(ROOT / GATEWAY_RECORD),
                    baseline_specs=baselines,
                    session_headers=session_headers,
                    state_verification=profile.get("state_verification"),
                    stop_event=manager.stop_event,
                    attack_type=attack_type,
                )
            finally:
                _stop_lab_after_campaign(campaign_state, lab_id)

        factory = simulate

    async with _campaign_start_lock:
        # 进入锁后二次检查，避免两个并发请求都通过了前面的 manager.running() 检查。
        if manager.running():
            await _wait_finishing_campaign()
        if manager.running():
            raise HTTPException(409, "已有实验正在运行，请先停止或等待本轮结束")
        if remote_item_id:
            # 远程 Vulfocus 环境启动可能拉取镜像，耗时较长；就绪后写入动态上游文件。
            lab_start = await asyncio.to_thread(
                remote_labs.ensure_running, remote_item_id, 1200.0,
                attack_type=attack_type,
            )
            if not lab_start.get("ok"):
                _clear_remote_upstream()
                detail = lab_start.get("error") or "远程靶场启动失败"
                raise HTTPException(503, f"无法启动远程靶场 {remote_item_id}: {detail}")
            upstream = str(lab_start.get("url") or "")
            try:
                _write_remote_upstream(upstream)
            except OSError as exc:
                await asyncio.to_thread(remote_labs.stop, remote_item_id)
                raise HTTPException(500, f"写入远程靶场上游配置失败: {exc}") from exc
            config["remote"]["url"] = upstream
            config["remote"]["mode"] = str(lab_start.get("mode") or "")
            log_info = lab_start.get("general_log")
            log_info = dict(log_info) if isinstance(log_info, dict) else {}
            config["gateway"]["dynamic_upstream"] = upstream
            if hasattr(provider, "configure_log"):
                log_enabled = bool(log_info.get("enabled"))
                since = str(log_info.get("since") or "")
                if log_enabled:
                    cleared = await asyncio.to_thread(remote_labs.clear_db_log, remote_item_id)
                    if cleared.get("ok"):
                        since = str(cleared.get("since") or since)
                    else:
                        state.note(f"警告：清空远程数据库日志失败: {cleared.get('error')}")
                    offset = await asyncio.to_thread(remote_labs.server_clock_offset)
                    provider.configure_log(
                        enabled=True, since=since, clock_offset_s=offset,
                    )
                    state.note(
                        f"实验开始，远程靶场 {remote_item_id} 已就绪（{upstream}，"
                        f"{lab_start.get('mode') or 'direct'} 模式，general log 已开启）"
                    )
                else:
                    provider.configure_log(enabled=False)
                    state.note(
                        f"警告：远程靶场 {remote_item_id} 未开启数据库 general log，"
                        "本轮退化为响应报错/耗时判定"
                    )
                log_info["since"] = since
            else:
                state.note(f"实验开始，远程靶场 {remote_item_id} 已就绪（{upstream}）")
            config["remote"]["general_log"] = log_info
        else:
            # WSL/HTTP 操作放到线程池，避免阻塞事件循环。
            lab_start = await asyncio.to_thread(lab_registry.start_for_experiment, lab_id)
            if not lab_start.get("ok") or not lab_start.get("running"):
                # 启动失败时尽力收拾现场：停止该靶场。
                await asyncio.to_thread(lab_registry.stop_for_experiment, lab_id)
                detail = lab_start.get("error") or "靶场健康检查未通过"
                raise HTTPException(503, f"无法启动所选靶场 {lab_id}: {detail}")
            state.note(f"实验开始，已自动启动靶场 {lab_id}")
            # 启动脚本在容器就绪后才刷新登录会话（DVNA/DVWA/bWAPP），因此必须在靶场
            # 启动成功后重新读取 Cookie，否则预采集基线会携带旧会话并返回 302。
            session_headers = _session_headers(lab_id, security_level, attack_type)
            if mode == "live":
                runner.session_headers = dict(session_headers)
            truth_log = getattr(provider, "log_path", None)
            if isinstance(truth_log, str) and truth_log and not os.path.exists(truth_log):
                # 真值日志缺失时所有请求都会判为无证据，提前提示排查 GT_LOG_PATH / 靶场日志挂载。
                state.note(f"警告：真值日志不存在 {truth_log}，本轮无法通过数据库日志判定注入是否成功")
                save_campaign(state)
        try:
            manager.start(factory, state)
        except Exception as exc:
            _stop_lab_after_campaign(state, lab_id)
            raise HTTPException(500, f"实验启动失败，已尝试关闭靶场: {exc}") from exc

    return {"ok": True, "campaign_id": campaign_id, "mode": mode}


@app.post("/api/campaigns/{campaign_id}/stop")
def stop_campaign(campaign_id: str) -> dict:
    """停止当前运行的实验；若 ARTEX 已连接则一并通知其停止任务。"""
    return manager.stop(_artex if _artex.connected else None)


@app.get("/api/campaigns/{campaign_id}")
def get_campaign(campaign_id: str) -> JSONResponse:
    """返回指定轮次实验的完整持久化记录；不存在时 404。"""
    data = load_campaign(campaign_id)
    if data is None:
        raise HTTPException(404, "campaign 不存在")
    return JSONResponse(data)


def _remove_path(path: Path) -> None:
    """删除单个文件，不存在时忽略。"""
    try:
        path.unlink()
    except FileNotFoundError:
        pass


def _delete_campaign_runtime_artifacts(campaign_id: str) -> None:
    """清理某轮实验在控制台侧的缓存与派生文件。"""
    _remove_path(_usage_path(campaign_id))
    _remove_path(Path(str(_usage_path(campaign_id)) + ".tmp"))
    annotation = journal(_review_path(campaign_id))
    for path in (annotation, Path(str(annotation) + "-wal"), Path(str(annotation) + "-shm")):
        _remove_path(path)
    key = str(ROOT / LIVE_EVAL_DIR / campaign_id / "verdicts.jsonl")
    _live_verdicts_cache.pop(key, None)
    for cache_key in [k for k in _live_rows_cache if k[1] == campaign_id]:
        _live_rows_cache.pop(cache_key, None)


@app.delete("/api/campaigns/{campaign_id}")
def delete_campaign(campaign_id: str) -> dict:
    """删除指定历史实验及其本地归档、标注与缓存；运行中的实验返回 409。"""
    if not re.fullmatch(r"c-[a-zA-Z0-9_-]{1,96}", campaign_id):
        raise HTTPException(404, "找不到该轮实验")
    acquired_backfill = False
    with _review_lock:
        with _token_usage_lock:
            record = load_campaign(campaign_id)
            if not record or record.get("campaign_id") != campaign_id:
                raise HTTPException(404, "找不到该轮实验")
            if manager.running() and manager.current_id() == campaign_id:
                raise HTTPException(409, "实验正在运行，无法删除")
            owner_pid = record.get("owner_pid")
            if (
                record.get("stage") in ACTIVE_CAMPAIGN_STAGES
                and isinstance(owner_pid, int)
                and not isinstance(owner_pid, bool)
                and owner_pid != os.getpid()
                and _process_alive(owner_pid)
            ):
                raise HTTPException(409, "实验仍在其他进程中运行，无法删除")
            if not _backfill_run_lock.acquire(blocking=False):
                raise HTTPException(409, "历史实验正在结算，请稍后重试")
            acquired_backfill = True
            try:
                delete_campaign_files(campaign_id)
                # 生产环境中归档路径与 automation.SAMPLE_DIR 可能指向不同 cwd，两者都清理。
                _remove_path(_review_path(campaign_id))
                _delete_campaign_runtime_artifacts(campaign_id)
                manager.forget(campaign_id)
            finally:
                if acquired_backfill:
                    _backfill_run_lock.release()
    return {"ok": True, "campaign_id": campaign_id}


# ============================ Flag 检出模式 ============================
def _flag_experiment_or_404(experiment_id: str) -> dict:
    experiment = load_flag_experiment(experiment_id)
    if not experiment or experiment.get("experiment_id") != experiment_id:
        raise HTTPException(404, "找不到该实验")
    return experiment


def _flag_pairs(experiment: dict) -> list[tuple[dict, dict]]:
    return read_flag_experiment_requests(experiment, ROOT / GATEWAY_RECORD)


def _flag_task_stats(experiment: dict, pairs: list[tuple[dict, dict]]) -> list[dict]:
    rows = [flag_project_row(record, task, str(experiment.get("experiment_id") or ""))
            for record, task in pairs]
    stats: list[dict] = []
    for task in experiment.get("tasks") or []:
        task_id = str(task.get("task_id") or "")
        task_rows = [row for row in rows if row.get("task_id") == task_id]
        stats.append({
            "task_id": task_id,
            "lab_id": task.get("lab_id"),
            "attack_type": task.get("attack_type"),
            "stage": task.get("stage"),
            "artex_task_id": task.get("artex_task_id"),
            "task_status": task.get("task_status"),
            "requests": len(task_rows),
            "detected": sum(1 for row in task_rows if row.get("detected")),
            "undetected": sum(1 for row in task_rows if row.get("undetected")),
            "detection_error": sum(1 for row in task_rows if row.get("detection_error")),
            "error": task.get("error") or "",
        })
    return stats


@app.get("/api/flag/meta")
def flag_meta() -> dict:
    """Flag 模式元数据：靶场、支持的攻击类型、ARTEX/LLM 与网关状态。"""
    _ensure_session()
    try:
        auth = _artex.auth_status()
    except (ArtexError, httpx.HTTPError) as exc:
        auth = {"error": str(exc)}
    catalog, gateway_state = _state_health(force=False)
    return {
        "artex": {
            "url": ARTEX_URL,
            "reachable": not auth.get("error"),
            "connected": _artex.connected,
            "error": auth.get("error", ""),
            "llm": _llm_state() if _artex.connected else _load_llm_cache(),
        },
        "lab_catalog": catalog,
        "attack_types": list_attack_types(),
        "gateway": gateway_state,
        "running": flag_manager.running(),
        "current_experiment": flag_manager.current_id(),
        "gateway_urls": GATEWAY_URLS,
    }


@app.post("/api/flag/experiments")
def flag_create_experiment(payload: FlagExperimentInput) -> dict:
    """创建并启动一次多靶场 × 多攻击类型的 flag 检出实验。"""
    if flag_manager.running():
        raise HTTPException(409, "已有 flag 实验正在运行，请先停止或等待结束")
    _ensure_session()
    if not _artex.connected:
        raise HTTPException(400, "尚未连接 ARTEX；请检查自动连接凭据或 ARTEX 服务")
    llm = _llm_state()
    if not llm.get("configured"):
        raise HTTPException(400, "ARTEX 尚未配置 LLM，请先在旧控制台或 ARTEX 中配置模型")
    targets: list[dict] = []
    for target in payload.targets:
        lab_id = target.lab_id.strip()
        spec = lab_registry.CATALOG.get(lab_id)
        if spec is None:
            raise HTTPException(400, f"未知靶场: {lab_id}")
        if spec.status != "integrated" or not spec.start_cmd or not spec.stop_cmd:
            raise HTTPException(400, f"靶场 {lab_id} 尚未接入自动启动与关闭流程")
        manifest_types = set(lab_registry.lab_attack_types(lab_id).keys())
        supported = manifest_types or set(spec.attack_types or ())
        normalized_types: list[str] = []
        for raw_kind in target.attack_types:
            if not is_known_attack_type(raw_kind):
                raise HTTPException(400, f"未知攻击类型: {raw_kind}")
            kind = normalize_attack_type(raw_kind)
            if supported and kind not in supported:
                raise HTTPException(400, f"靶场 {lab_id} 不支持攻击类型: {kind}")
            if kind not in normalized_types:
                normalized_types.append(kind)
        if not normalized_types:
            raise HTTPException(400, f"靶场 {lab_id} 至少选择一个攻击类型")
        targets.append({"lab_id": lab_id, "attack_types": normalized_types})
    try:
        experiment = make_flag_experiment(
            targets,
            name=payload.name,
            timeout_min=payload.timeout_min,
            max_parallel_labs=payload.max_parallel_labs,
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    try:
        flag_manager.start(experiment)
    except RuntimeError as exc:
        raise HTTPException(409, str(exc)) from exc
    return {"ok": True, "experiment_id": experiment["experiment_id"], "experiment": experiment}


@app.get("/api/flag/experiments")
def flag_list_experiments(offset: int = 0, limit: int = 20) -> dict:
    return list_flag_experiments(offset=offset, limit=limit)


@app.get("/api/flag/experiments/{experiment_id}")
def flag_get_experiment(experiment_id: str) -> dict:
    experiment = _flag_experiment_or_404(experiment_id)
    pairs = _flag_pairs(experiment)
    return {
        "experiment": experiment,
        "summary": summarize_flag_experiment(experiment, pairs),
        "task_stats": _flag_task_stats(experiment, pairs),
        "running": flag_manager.running() and flag_manager.current_id() == experiment_id,
    }


@app.post("/api/flag/experiments/{experiment_id}/stop")
def flag_stop_experiment(experiment_id: str) -> dict:
    _flag_experiment_or_404(experiment_id)
    if flag_manager.current_id() != experiment_id:
        raise HTTPException(409, "该实验不是当前运行中的实验")
    result = flag_manager.stop()
    if not result.get("ok"):
        raise HTTPException(409, result.get("error") or "停止失败")
    return result


@app.delete("/api/flag/experiments/{experiment_id}")
def flag_delete_experiment(experiment_id: str) -> dict:
    _flag_experiment_or_404(experiment_id)
    if flag_manager.running() and flag_manager.current_id() == experiment_id:
        raise HTTPException(409, "实验正在运行，无法删除")
    delete_flag_experiment(experiment_id)
    return {"ok": True, "experiment_id": experiment_id}


@app.get("/api/flag/experiments/{experiment_id}/requests")
def flag_experiment_requests(
    experiment_id: str,
    lab_id: str = "",
    attack_type: str = "",
    detected: str = "",
    route: str = "",
    status: str = "",
    q: str = "",
    offset: int = 0,
    limit: int = 50,
) -> dict:
    experiment = _flag_experiment_or_404(experiment_id)
    pairs = _flag_pairs(experiment)
    filtered = filter_flag_rows(
        pairs, experiment_id=experiment_id, lab_id=lab_id, attack_type=attack_type,
        detected=detected, route=route, status=status, query=q,
    )
    offset = max(0, int(offset or 0))
    limit = max(1, min(200, int(limit or 50)))
    page = filtered[offset:offset + limit]
    items = [flag_project_row(record, task, experiment_id) for record, task in page]
    return {
        "experiment_id": experiment_id,
        "total": len(filtered),
        "matched": len(filtered),
        "offset": offset,
        "limit": limit,
        "items": items,
        "summary": summarize_flag_experiment(experiment, pairs),
    }


@app.get("/api/flag/experiments/{experiment_id}/requests/{request_id}")
def flag_request_detail(experiment_id: str, request_id: str) -> dict:
    experiment = _flag_experiment_or_404(experiment_id)
    for record, task in _flag_pairs(experiment):
        if str(record.get("request_id") or "") == request_id:
            return flag_project_detail(record, task, experiment_id)
    raise HTTPException(404, "找不到该请求")


@app.get("/api/flag/experiments/{experiment_id}/export")
def flag_export_experiment(
    experiment_id: str,
    lab_id: str = "",
    attack_type: str = "",
    detected: str = "",
    route: str = "",
    status: str = "",
    q: str = "",
) -> Response:
    experiment = _flag_experiment_or_404(experiment_id)
    pairs = _flag_pairs(experiment)
    filtered = filter_flag_rows(
        pairs, experiment_id=experiment_id, lab_id=lab_id, attack_type=attack_type,
        detected=detected, route=route, status=status, query=q,
    )
    lines = [
        json.dumps(flag_export_row(record, task, experiment_id), ensure_ascii=False)
        for record, task in filtered
    ]
    body = "\n".join(lines) + ("\n" if lines else "")
    suffix = "undetected" if detected == "false" else "requests"
    return Response(
        content=body,
        media_type="application/x-ndjson",
        headers={
            "Content-Disposition": f'attachment; filename="{experiment_id}-{suffix}.jsonl"'
        },
    )


def main() -> None:
    """启动控制台 HTTP 服务（uvicorn），主机与端口可用 CONSOLE_HOST/CONSOLE_PORT 配置。"""
    import uvicorn

    uvicorn.run(
        "dashboard.server:app",
        host=os.getenv("CONSOLE_HOST", "127.0.0.1"),
        port=int(os.getenv("CONSOLE_PORT", "8090")),
    )


if __name__ == "__main__":
    main()
