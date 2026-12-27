"""ARTEX 对抗实验控制台（dashboard）的 FastAPI 服务入口。

本模块是整个控制台的后端聚合层，职责包括：
1. 托管前端静态资源（dashboard/static，``/dashboard-assets``）与首页；
2. 提供 Flag 实验的启动/停止/查询、历史列表、请求复核分页与导出接口；
3. 聚合 ARTEX 适配器（LLM 配置/测试/统计/任务探索图）、检测网关（规则或
   模型推理、热点重启与健康等待）以及本地靶场注册表（dashboard/labs.py）；
4. 管理本地私有配置：ARTEX 密码（~/.artex-advloop/credentials.json）、
   LLM 元数据缓存（~/.artex-advloop/llm.json）与检测器配置（.local/detector.json）。

模块内使用线程锁/异步锁（``_token_usage_lock``、``_detector_apply_lock``、
``_detector_runtime_lock``）
保护文件写入与网关重启等临界操作；检测网关重启委托给跨平台启动器
``advloop.services.restart_gateways``，ARTEX 目标地址探测在 Windows 上通过
WSL 子进程获取宿主机 IP（Linux 下直接使用 ``ARTEX_TARGET`` 或回退本机地址）。

注意：本文件中的中文错误信息直接返回给前端，不要翻译或修改。
"""

from __future__ import annotations

import base64
import asyncio
import json
import os
import re
import subprocess
import threading
import time
import uuid
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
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
from dashboard import remote_firewall
from dashboard import remote_labs
from dashboard.observations import campaign_overview, save_token_snapshot, task_id_for
from attack_types import (
    is_known_attack_type,
    list_attack_types,
    normalize_attack_type,
)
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
from loop.flag_experiments import (
    FlagExperimentManager,
    REMOTE_PROMPT_LAB,
    REMOTE_RELAY_PREFIX,
    build_remote_prompt_template,
    delete_experiment as delete_flag_experiment,
    experiment_prompts,
    list_experiments as list_flag_experiments,
    load_experiment as load_flag_experiment,
    make_experiment as make_flag_experiment,
    make_remote_prompt_experiment,
    now_iso as flag_now_iso,
)
from dashboard.flag_requests import (
    accumulate_summary as flag_accumulate_summary,
    empty_summary as flag_empty_summary,
    export_row as flag_export_row,
    filter_projected_rows as filter_flag_projected_rows,
    filter_rows as filter_flag_rows,
    flag_route_exposure as flag_exposed_route_keys,
    flag_values as experiment_flag_values,
    project_detail as flag_project_detail,
    project_row as flag_project_row,
    public_projected_row as flag_public_projected_row,
    read_experiment_requests as read_flag_experiment_requests,
    read_record_at_offset as read_flag_record_at_offset,
    read_records_at_offsets as read_flag_records_at_offsets,
    route_exposure_from_rows as flag_row_exposure_keys,
    row_search_blob as flag_row_search_blob,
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


class RemotePromptInput(BaseModel):
    """远程临时测试：提交给 ARTEX 的提示词与运行配置（不选靶场与攻击类型）。"""
    name: str = Field("", max_length=200)
    prompt: str = Field("", max_length=20000)
    timeout_min: int = 30

    class Config:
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
    "vulnerableapp": os.getenv("GATEWAY_URL_VULNERABLEAPP", "http://127.0.0.1:8093"),
    # 远程靶场（Vulfocus）动态上游网关：入口 URL 在每次实验前写入 .local/remote-upstream.json。
    "remote": os.getenv("GATEWAY_URL_REMOTE", "http://127.0.0.1:8086"),
}
# 远程靶场动态上游文件；8086 网关按 mtime 读取该文件并转发请求。
# 网关原始录制文件路径（相对于 ROOT 或直接由环境变量给出）。
GATEWAY_RECORD = os.getenv("GATEWAY_RECORD", "dataset/raw/requests.jsonl")
# 远程靶场专用 8086 网关的动态上游文件（控制台写入，网关按 mtime 读取）。
REMOTE_UPSTREAM_RELATIVE = ".local/remote-upstream.json"
# 可选的固定 ARTEX 回连地址（避免每次探测 WSL 宿主 IP）；为空则自动探测。
ARTEX_TARGET = os.getenv("ARTEX_TARGET", "")

# 各靶场的实验接线配置来自 labs/<lab>/profile.json 清单。
# LAB_PROFILES 保存每个靶场清单中首个声明攻击类型的配置视图；具体攻击类型
# 通过 _profile(lab_id, security_level, attack_type) 从清单中读取。
LAB_MANIFESTS: dict[str, dict] = lab_registry.load_manifests(ROOT)


def _profile_from_manifest(manifest: dict, attack_type: str) -> dict | None:
    """从靶场清单中提取指定攻击类型的配置（flag 模式只保留攻击接线字段）。"""
    sections = manifest.get("attack_types") if isinstance(manifest.get("attack_types"), dict) else {}
    section = sections.get(attack_type)
    if not isinstance(section, dict):
        return None
    profile = dict(section)
    profile["attack_type"] = attack_type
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









# FastAPI 应用实例；控制台前端与 API 都挂载在此应用下。
app = FastAPI(title="ARTEX adversarial loop console")


@app.on_event("startup")
def _warm_probe_client() -> None:
    """预热检测网关共用的 HTTP 探测客户端。"""
    with shared_probe_client():
        pass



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
_token_usage_lock = threading.Lock()         # 串行化 token 用量同步与快照写入
_detector_apply_lock = threading.Lock()      # 串行化检测器配置应用与服务清单修改
# 与 ARTEX 服务通信的客户端单例。
_artex = ArtexClient(ARTEX_URL)
def _remote_upstream_path() -> Path:
    return ROOT / REMOTE_UPSTREAM_RELATIVE


def _write_remote_upstream(url: str) -> None:
    """原子写入 8086 网关动态上游地址（远程靶场直连入口）。"""
    path = _remote_upstream_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    pending = path.with_suffix(".json.tmp")
    pending.write_text(json.dumps({"url": url}, ensure_ascii=False) + "\n", encoding="utf-8")
    pending.replace(path)


def _clear_remote_upstream() -> None:
    """清理 8086 动态上游，避免后续请求落到已停止的远程环境。"""
    try:
        _remote_upstream_path().unlink(missing_ok=True)
    except OSError:
        pass


# 远程临时测试（提示词驱动）的动态上游同步：ARTEX 自行通过 18091 直连启停环境，
# 平台轮询 /api/status，把当前运行中的直连实例地址写入 8086 动态上游文件。
REMOTE_SYNC_INTERVAL = 1.0
_remote_sync_lock = threading.Lock()
_remote_sync_stop: threading.Event | None = None
_remote_sync_thread: threading.Thread | None = None


def _remote_direct_upstream() -> str:
    """返回远程平台当前运行中的直连实例地址；多个时取最近启动的一个。"""
    status = remote_labs.fetch_status(timeout=3.0)
    instances = status.get("instances") if isinstance(status, dict) else {}
    direct = [
        inst for inst in (instances or {}).values()
        if isinstance(inst, dict) and inst.get("url") and str(inst.get("mode") or "") == "direct"
    ]
    if not direct:
        return ""
    direct.sort(key=lambda inst: str(inst.get("started_at") or ""), reverse=True)
    return str(direct[0].get("url") or "")


def _sync_remote_upstream_loop(stop_event: threading.Event) -> None:
    """轮询远程运行状态并同步 8086 动态上游；远程服务暂不可达时继续重试。"""
    last = ""
    while not stop_event.is_set():
        try:
            url = _remote_direct_upstream()
            if url and url != last:
                _write_remote_upstream(url)
                last = url
            elif not url and last:
                _clear_remote_upstream()
                last = ""
        except Exception:  # noqa: BLE001
            pass
        stop_event.wait(REMOTE_SYNC_INTERVAL)


def _start_remote_upstream_sync() -> None:
    global _remote_sync_stop, _remote_sync_thread
    with _remote_sync_lock:
        if _remote_sync_stop is not None:
            _remote_sync_stop.set()
        if _remote_sync_thread is not None and _remote_sync_thread.is_alive():
            _remote_sync_thread.join(timeout=2.0)
        stop_event = threading.Event()
        thread = threading.Thread(
            target=_sync_remote_upstream_loop, args=(stop_event,),
            name="remote-upstream-sync", daemon=True,
        )
        _remote_sync_stop = stop_event
        _remote_sync_thread = thread
        _clear_remote_upstream()
        thread.start()


def _stop_remote_upstream_sync() -> None:
    global _remote_sync_stop, _remote_sync_thread
    with _remote_sync_lock:
        stop_event = _remote_sync_stop
        thread = _remote_sync_thread
        _remote_sync_stop = None
        _remote_sync_thread = None
    if stop_event is not None:
        stop_event.set()
    if thread is not None and thread is not threading.current_thread():
        thread.join(timeout=2.0)


def _ensure_remote_egress_block() -> dict:
    """应用沙箱网段到远程宿主机的 iptables 隔离，阻止 ARTEX 绕过 8086 直连。"""
    return remote_firewall.ensure_remote_egress_block(
        os.getenv("ARTEX_SANDBOX_SUBNET", ""),
        remote_firewall.remote_host_from_url(remote_labs.base_url()),
    )


def _flag_lab_start(lab_id: str) -> dict:
    """Flag 任务启动靶场：本地走 lab_registry，远程走 18091 直连模式并写动态上游。

    远程环境启动成功后，ARTEX 只会拿到 8086 网关地址；直连 URL 只写入网关动态
    上游文件，不暴露给 ARTEX。远程临时测试（lab_id="remote"）由 ARTEX 自行启停
    环境，这里只启动动态上游同步线程。远程任务开始前先安装宿主隔离规则，禁止
    沙箱网段直连远程靶场宿主机；规则无法应用时失败关闭，不启动任务。
    """
    if lab_id == REMOTE_PROMPT_LAB or remote_labs.is_remote_lab(lab_id):
        blocked = _ensure_remote_egress_block()
        if not blocked.get("ok"):
            return {
                "ok": False, "running": False,
                "error": f"无法应用沙箱出站隔离规则（阻止直连远程靶场）: {blocked.get('error')}",
            }
    if lab_id == REMOTE_PROMPT_LAB:
        _start_remote_upstream_sync()
        return {"ok": True, "running": True}
    if not remote_labs.is_remote_lab(lab_id):
        return lab_registry.start_for_experiment(lab_id)
    item_id = remote_labs.remote_item_id(lab_id)
    try:
        started = remote_labs.ensure_running(item_id, 1200.0, mode="direct")
    except Exception as exc:  # noqa: BLE001
        _clear_remote_upstream()
        return {"ok": False, "running": False, "error": f"{type(exc).__name__}: {exc}"}
    if not started.get("ok"):
        _clear_remote_upstream()
        return {"ok": False, "running": False, "error": str(started.get("error") or "远程靶场启动失败")}
    upstream = str(started.get("url") or "")
    if not upstream:
        _clear_remote_upstream()
        return {"ok": False, "running": False, "error": "远程靶场已启动但未返回访问地址"}
    try:
        _write_remote_upstream(upstream)
    except OSError as exc:
        try:
            remote_labs.stop(item_id)
        except Exception:  # noqa: BLE001
            pass
        _clear_remote_upstream()
        return {"ok": False, "running": False, "error": f"写入远程动态上游失败: {exc}"}
    return {
        "ok": True, "running": True, "url": upstream,
        "mode": str(started.get("mode") or "direct"),
        "already_running": bool(started.get("already_running")),
    }


def _flag_lab_stop(lab_id: str) -> dict:
    """Flag 任务结束时的靶场清理；远程环境先清动态上游再停止实例。"""
    if lab_id == REMOTE_PROMPT_LAB:
        _stop_remote_upstream_sync()
        _clear_remote_upstream()
        return {"ok": True, "running": False}
    if not remote_labs.is_remote_lab(lab_id):
        return lab_registry.stop_for_experiment(lab_id)
    item_id = remote_labs.remote_item_id(lab_id)
    _clear_remote_upstream()
    try:
        return remote_labs.stop(item_id)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


def _flag_lab_prepare_task(lab_id: str) -> dict:
    """同一实验切换到下一个任务前清理可跨任务复用的本地靶场状态。

    bWAPP 的 app 容器与数据库会保留上一任务写入的 webshell、软链接、flag 文件
    和用户 secret；DVWA 的 app 容器会保留上传文件、.htaccess 与 webshell。
    重新执行启动脚本会强制重建 app 容器，bWAPP 同时恢复数据库中的默认用户
    和 secret，同时保留本轮 flag 所在的 gt_flag 与 canary。
    其余本地靶场截断宿主可读的 GT 日志与应用日志，避免上一任务的 Flag 回显
    被后续 SQLi/文件读取/路径穿越类漏洞间接复用；远程靶场由外部管理，跳过。
    """
    if remote_labs.is_remote_lab(lab_id):
        return {"ok": True, "running": True, "lab_id": lab_id}
    if lab_id in ("bwapp", "dvwa"):
        result = lab_registry.start_for_experiment(lab_id)
        if not (isinstance(result, dict) and result.get("ok")):
            return result
        cleared = lab_registry.clear_task_state(lab_id)
        if not (isinstance(cleared, dict) and cleared.get("ok")):
            return cleared if isinstance(cleared, dict) else {
                "ok": False, "error": f"清理 {lab_id} 任务状态失败",
            }
        return result
    return lab_registry.clear_task_state(lab_id)


def _gateway_url_for_lab(lab_id: str) -> str:
    key = "remote" if remote_labs.is_remote_lab(lab_id) else lab_id
    return GATEWAY_URLS.get(key, GATEWAY_URL)


# Flag 检出模式实验管理器：单实验运行，任务由每靶场串行调度执行。
flag_manager = FlagExperimentManager(
    artex_getter=lambda: _artex,
    lab_start=_flag_lab_start,
    lab_stop=_flag_lab_stop,
    target_for_lab=lambda lab_id: _artex_target(lab_id),
    record_path=ROOT / GATEWAY_RECORD,
    inject_flag=lab_registry.inject_flag,
    task_reset=_flag_lab_prepare_task,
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
    gateway_key = "remote" if remote_labs.is_remote_lab(lab_id) else lab_id
    gateway = GATEWAY_URLS.get(gateway_key, GATEWAY_URL)
    port = gateway.rsplit(":", 1)[-1]
    host = _wsl_host_ip()
    return f"http://{host}:{port}" if host else gateway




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



@app.get("/")
def index() -> FileResponse:
    """控制台首页：原实验总览前端，检出模式直接在其上增量改造。"""
    return FileResponse(STATIC / "index.html", headers={"Cache-Control": "no-store"})


@app.get("/remote")
def remote_test_page() -> FileResponse:
    """临时远程靶场测试页：复用同一前端，进入远程靶场模式。"""
    return FileResponse(STATIC / "index.html", headers={"Cache-Control": "no-store"})



def _archived_campaign(campaign_id: str) -> dict:
    """按 ID 读取 Flag 实验并映射为旧总览使用的 campaign 形状。"""
    if re.fullmatch(r"e-[a-zA-Z0-9_-]{1,96}", campaign_id):
        experiment = load_flag_experiment(campaign_id)
        if experiment and experiment.get("experiment_id") == campaign_id:
            return _flag_experiment_view(experiment)
    raise HTTPException(404, "找不到该实验")




@app.get("/api/campaigns/{campaign_id}/export")
def campaign_export(campaign_id: str, route: str = "", q: str = "",
                    category: Literal["all", "undetected", "success", "detected"] = "all",
                    payload_only: bool = False, status: str = "",
                    task_id: str = "", flag_found: bool = False,
                    flag_source: str = "") -> Response:
    """导出当前筛选出的请求（完整请求/响应 JSONL），供平台外检索 flag。"""
    experiment = load_flag_experiment(campaign_id)
    if not experiment or experiment.get("experiment_id") != campaign_id:
        raise HTTPException(404, "找不到该实验")
    flags = experiment_flag_values(experiment.get("flags") or {})
    mapped = "false" if category == "undetected" else (
        "true" if category in ("detected", "success") else ""
    )
    index_state = _flag_request_index(experiment)
    rows = filter_flag_projected_rows(
        index_state["rows"], detected=mapped,
        route=route, status=status, query=q, payload_only=payload_only,
        task_id=task_id, flag_found=flag_found, flag_source=flag_source,
        flag_exposed_routes=index_state["exposure"],
    )
    lines = _flag_export_lines_from_index(experiment, rows, index_state, flags)
    if lines is None:
        pairs = _flag_pairs(experiment)
        exposure = flag_exposed_route_keys(pairs, campaign_id, flags)
        filtered = filter_flag_rows(
            pairs, experiment_id=campaign_id, detected=mapped,
            route=route, status=status, query=q, payload_only=payload_only,
            task_id=task_id, flag_found=flag_found, flag_source=flag_source, flags=flags,
            flag_exposed_routes=exposure,
        )
        lines = [json.dumps(flag_export_row(
            record, task, campaign_id, flags=flags, flag_exposed_routes=exposure,
        ), ensure_ascii=False)
                 for record, task in filtered]
    body = "\n".join(lines) + ("\n" if lines else "")
    return Response(
        content=body,
        media_type="application/x-ndjson; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{campaign_id}-{category}-requests.jsonl"',
            "X-Export-Count": str(len(lines)),
        },
    )


@app.get("/api/campaigns/{campaign_id}/samples/{request_id}")
def sample_detail_view(campaign_id: str, request_id: str) -> dict:
    """返回单条请求的完整请求/响应报文与检测结果。"""
    if not load_flag_experiment(campaign_id):
        raise HTTPException(404, "找不到该实验")
    return _flag_detail_view(campaign_id, request_id)




@app.get("/api/campaign-history")
def campaign_history(offset: int = 0, limit: int = 10) -> dict:
    """分页返回历史 Flag 实验记录。"""
    offset = max(0, offset)
    limit = max(1, min(50, limit))
    flag_page = list_flag_experiments(offset=offset, limit=limit)
    return {
        "offset": offset,
        "limit": limit,
        "total": flag_page.get("total", 0),
        "items": [_flag_experiment_view(item) for item in flag_page.get("items") or []],
    }














@app.get("/api/campaigns/{campaign_id}/live-review")
def live_review_view(campaign_id: str, offset: int = 0, limit: int = 10,
                     category: str = "all", q: str = "", route: str = "", status: str = "",
                     request_id: str = "", payload_only: bool = False,
                     task_id: str = "", flag_found: bool = False,
                     flag_source: str = "") -> dict:
    """请求记录分页接口（总览页的内嵌请求记录面板使用）。"""
    experiment = load_flag_experiment(campaign_id)
    if not experiment:
        raise HTTPException(404, "找不到该实验")
    return _flag_live_review_data(
        experiment, offset=offset, limit=limit, route=route, q=q,
        category=category, request_id=request_id, payload_only=payload_only,
        status=status, task_id=task_id, flag_found=flag_found, flag_source=flag_source,
    )


def _usage_path(campaign_id: str, task_id: str = "") -> Path:
    """返回某轮实验或指定任务（ARTEX task id）的 token 用量快照路径。"""
    suffix = f"-{task_id}" if task_id else ""
    return ROOT / "reports/token-usage" / f"{campaign_id}{suffix}.json"


def _resolve_campaign_task(campaign: dict, requested: str = "") -> tuple[dict | None, str]:
    """解析实验视图中的任务选择，返回 ``(任务字典或 None, ARTEX 任务 ID)``。

    ``requested`` 可以是内部 task_id（t-...）或 ARTEX task id；为空时优先取运行中的
    任务，其次取最后一个已启动任务。旧单任务归档没有 tasks 列表时回退到 task_id。
    """
    tasks = [item for item in campaign.get("tasks") or [] if isinstance(item, dict)]
    if requested:
        task = next((
            item for item in tasks
            if requested in (str(item.get("task_id") or ""), str(item.get("artex_task_id") or ""))
        ), None)
        if task is None:
            if not tasks and requested == str(task_id_for(campaign) or ""):
                return None, requested
            raise HTTPException(404, "找不到该实验任务")
    elif tasks:
        task = next((item for item in tasks if item.get("stage") == "running"), None)
        if task is None:
            task = next((item for item in reversed(tasks) if item.get("artex_task_id")), None)
        if task is None:
            raise HTTPException(409, "该实验没有可关联的 ARTEX 任务")
    else:
        artex_id = task_id_for(campaign)
        if not artex_id:
            raise HTTPException(409, "该轮没有可关联的 ARTEX 任务")
        return None, artex_id
    if task is None:
        raise HTTPException(409, "该实验没有可关联的 ARTEX 任务")
    artex_id = str(task.get("artex_task_id") or "")
    if not artex_id:
        raise HTTPException(409, "该任务尚未启动，没有可关联的 ARTEX 任务")
    if tasks and not any(item is task for item in tasks):
        raise HTTPException(404, "找不到该实验任务")
    return task, artex_id


def _task_selection_fields(task: dict | None, artex_id: str) -> dict:
    """返回接口响应中用于标识当前所选任务的字段。"""
    return {
        "task_id": artex_id,
        "internal_task_id": str(task.get("task_id") or "") if task else "",
        "lab_id": str(task.get("lab_id") or "") if task else "",
        "attack_type": str(task.get("attack_type") or "") if task else "",
        "task_stage": str(task.get("stage") or "") if task else "",
        "task_status": str(task.get("task_status") or task.get("stage") or "") if task else "",
    }


@app.get("/api/campaigns/{campaign_id}/graph")
def graph_view(campaign_id: str, task: str = "") -> dict:
    """返回本轮实验所选任务的 ARTEX 探索 DAG（节点与边）。"""
    campaign = _archived_campaign(campaign_id)
    selected_task, task_id = _resolve_campaign_task(campaign, task)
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
    return {
        "campaign_id": campaign_id,
        **_task_selection_fields(selected_task, task_id),
        **graph,
    }


@app.get("/api/campaigns/{campaign_id}/overview")
def overview_view(campaign_id: str, task: str = "") -> dict:
    """返回单轮实验或所选任务的概览视图（阶段、计数、token 用量与请求总数）。"""
    campaign = _archived_campaign(campaign_id)
    selected_task, artex_id = _resolve_campaign_task(campaign, task)
    task_campaign = {
        **campaign,
        "task_id": artex_id,
        "task_status": str((selected_task or {}).get("task_status") or (selected_task or {}).get("stage") or ""),
    }
    lab_id = (selected_task or {}).get("lab_id") or task_campaign.get("lab_id")
    lab = lab_id if isinstance(lab_id, str) and (
        lab_id in LAB_PROFILES or lab_id in LAB_MANIFESTS or remote_labs.is_remote_lab(lab_id)
    ) else None
    result = campaign_overview(task_campaign, lab, _usage_path(campaign_id, artex_id))
    result.update(_task_selection_fields(selected_task, artex_id))
    result["lab"] = lab
    result["archived"] = int(campaign.get("records_captured") or 0)
    return result


@app.post("/api/campaigns/{campaign_id}/token-usage")
def sync_token_usage(campaign_id: str, task: str = "") -> dict:
    """从 ARTEX 同步所选任务的 token 用量并原子保存为本地快照。"""
    campaign = _archived_campaign(campaign_id)
    selected_task, task_id = _resolve_campaign_task(campaign, task)
    if not _artex.connected:
        raise HTTPException(401, "请先通过环境与设置连接 ARTEX")
    with _token_usage_lock:
        try:
            task_info = _artex.get_task(task_id)
            if str(task_info.get("id")) != task_id:
                raise HTTPException(409, "ARTEX 中的任务与归档不匹配")
            identity = " ".join((str(task_info.get("name") or ""), str(task_info.get("description") or "")))
            if campaign_id not in identity:
                raise HTTPException(409, "ARTEX 中的任务与归档不匹配")
            totals = _artex.task_token_usage(task_id)
            snapshot = save_token_snapshot(_usage_path(campaign_id, task_id), task_id, totals)
            return {**snapshot, **_task_selection_fields(selected_task, task_id)}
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


def _running_experiment_ids() -> list[str]:
    """返回当前运行中的 Flag 实验 ID 列表（兼容只实现旧接口的测试替身）。"""
    fn = getattr(flag_manager, "running_ids", None)
    if callable(fn):
        return [str(item) for item in fn() if item]
    current = flag_manager.current_id()
    return [current] if current and flag_manager.running() else []


def _flag_experiment_running(experiment_id: str) -> bool:
    """判断指定实验是否正在运行。"""
    fn = getattr(flag_manager, "is_running", None)
    if callable(fn):
        return bool(fn(experiment_id))
    return bool(flag_manager.running() and flag_manager.current_id() == experiment_id)


def _lab_in_use(lab_id: str) -> bool:
    """判断指定靶场是否正被运行中的实验占用。"""
    fn = getattr(flag_manager, "lab_busy", None)
    if callable(fn):
        return bool(fn(lab_id))
    return bool(flag_manager.running())


def _is_remote_lab_id(lab_id: str) -> bool:
    """判断 lab_id 是否使用 8086 远程靶场网关（remote 临时测试或 vulfocus 远程实验）。"""
    return lab_id == REMOTE_PROMPT_LAB or remote_labs.is_remote_lab(lab_id)


def _running_experiment_meta(views: list[dict] | None = None) -> tuple[list[str], list[dict]]:
    """返回运行中实验 ID 与前端并发控制所需元数据（来源、占用靶场、是否占用远程网关）。"""
    running_ids = _running_experiment_ids()
    by_id = {str(view.get("campaign_id") or ""): view for view in (views or [])}
    rows: list[dict] = []
    for experiment_id in running_ids:
        view = by_id.get(experiment_id)
        if view is None:
            experiment = load_flag_experiment(experiment_id)
            if not experiment:
                continue
            view = _flag_experiment_view(experiment)
        labs: list[str] = []
        for target in (view.get("config") or {}).get("targets") or []:
            if isinstance(target, dict) and target.get("lab_id"):
                lab = str(target["lab_id"])
                if lab not in labs:
                    labs.append(lab)
        if not labs:
            fallback = str((view.get("config") or {}).get("lab_id") or "")
            if fallback:
                labs = [fallback]
        rows.append({
            "campaign_id": experiment_id,
            "origin": view.get("origin", ""),
            "origin_label": view.get("origin_label", ""),
            "stage": view.get("stage", ""),
            "labs": labs,
            "remote": any(_is_remote_lab_id(lab) for lab in labs),
        })
    return running_ids, rows


def _campaign_index() -> tuple[dict, list[dict]]:
    """返回当前活动 Flag 实验与最近 50 轮历史 Flag 实验。"""
    flag_items = list_flag_experiments(limit=50).get("items") or []
    views = [_flag_experiment_view(item) for item in flag_items]
    if not views:
        return {}, []
    current_id = flag_manager.current_id()
    current = next((view for view in views if view["campaign_id"] == current_id), views[0])
    return current, views


@app.get("/api/review-index")
def review_index() -> dict:
    """返回本地评审入口所需的精简索引（仅本地数据，不依赖运行中的网关、靶场或 ARTEX）。

    从当前/历史实验中只投影前端需要的白名单字段，避免把大段日志/配置
    传给页面。返回 ``{campaign, campaigns}``。
    （原英文 docstring：Local summary only. No dependency on a running gateway, lab, or ARTEX.）
    """
    current, campaigns = _campaign_index()
    fields = ("campaign_id", "origin", "origin_label", "stage", "mode", "lab_id",
              "attack_type", "task_id", "task_status", "tasks",
              "active_task_id", "selected_task_id",
              "target", "started_at", "finished_at", "records_captured", "record_byte_offset",
              "samples", "payload_requests", "review_revision", "detection_summary", "flags")

    def project(record: dict) -> dict:
        """只保留白名单中的字段，过滤掉实验记录里其余大体积/敏感内容。"""
        return {key: record[key] for key in fields if key in record}

    return {"campaign": project(current), "campaigns": [project(record) for record in campaigns]}


@app.get("/api/state")
def state(include_samples: bool = True, force: bool = False) -> dict:
    """控制台主状态聚合接口：返回 ARTEX、靶场、网关与 Flag 实验快照。"""
    _ensure_session()
    auth = {}
    try:
        auth = _artex.auth_status()
    except (ArtexError, httpx.HTTPError) as exc:
        auth = {"error": str(exc)}
    campaign, campaigns = _campaign_index()
    running_ids, running_experiments = _running_experiment_meta(campaigns)
    lab_catalog, gateway_state = _state_health(force=force)
    return {
        "artex": {
            "url": ARTEX_URL,
            "reachable": not auth.get("error"),
            "initialized": bool(auth.get("initialized")),
            "connected": _artex.connected,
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
        "running": flag_manager.running(),
        "running_ids": running_ids,
        "running_experiments": running_experiments,
        "campaign": campaign,
        "campaigns": campaigns,
        "samples": [],
        "targets": {
            "gateway": GATEWAY_URL,
            "artex_target": _artex_target("sqli-labs"),
            "by_lab": {
                lab_id: {"gateway": url, "artex_target": _artex_target(lab_id)}
                for lab_id, url in GATEWAY_URLS.items()
            },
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
    """运行中 Flag 实验的快速本地轮询接口（支持多个实验并发运行）。"""
    flag_id = flag_manager.current_id()
    running_ids = _running_experiment_ids()
    running_views: list[dict] = []
    for experiment_id in running_ids:
        experiment = load_flag_experiment(experiment_id)
        if experiment:
            running_views.append(_flag_experiment_view(experiment))
    experiment = load_flag_experiment(flag_id) if flag_id else None
    campaign = _flag_experiment_view(experiment) if experiment else None
    if campaign is None and running_views:
        campaign = running_views[-1]
    views = list(running_views)
    if campaign is not None:
        views.append(campaign)
    _, running_experiments = _running_experiment_meta(views)
    return {
        "campaign": campaign,
        "campaigns": running_views,
        "running": flag_manager.running(),
        "running_ids": running_ids,
        "running_experiments": running_experiments,
    }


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
def remote_labs_snapshot(force: bool = False) -> dict:
    """读取远程 Vulfocus 靶场服务的环境目录与运行状态（供远程靶场测试弹窗使用）。"""
    return remote_labs.snapshot(force=force)


def _remote_prompt_context() -> dict:
    """组装远程临时测试提示词及其使用的管理中继、检测网关地址。

    管理接口不再是远程管理端 18091 直连地址，而是 8086 网关上的 /__remote/ 白名单
    中继：沙箱只能访问 8086，管理调用由 Windows 侧网关进程转发；沙箱到远程宿主机的
    直连流量由宿主防火墙拒绝。
    """
    gateway = _artex_target("remote")
    management_api = f"{gateway}{REMOTE_RELAY_PREFIX}" if gateway else ""
    return {
        "gateway": gateway,
        "gateway_url": GATEWAY_URLS["remote"],
        "management_api": management_api,
        "prompt": build_remote_prompt_template(gateway, management_api),
    }


@app.get("/api/remote/prompt")
def remote_prompt_view() -> dict:
    """返回远程临时测试的默认提示词（按当前 8086 检测网关地址生成）。"""
    return _remote_prompt_context()


@app.post("/api/remote/experiments")
def remote_create_experiment(payload: RemotePromptInput) -> dict:
    """创建并启动远程靶场临时测试：把提示词交给 ARTEX，不手动选择靶场与攻击类型。

    远程临时测试可与本地靶场实验并发运行；但远程网关（8086）同时只允许一个远程实验使用，
    冲突由 FlagExperimentManager.start 拒绝并返回 409。
    """
    _ensure_session()
    if not _artex.connected:
        raise HTTPException(400, "尚未连接 ARTEX；请检查自动连接凭据或 ARTEX 服务")
    llm = _llm_state()
    if not llm.get("configured"):
        raise HTTPException(400, "ARTEX 尚未配置 LLM，请先在旧控制台或 ARTEX 中配置模型")
    if not remote_labs.base_url():
        raise HTTPException(400, "未配置远程靶场管理接口地址（VULFOCUS_URL）")
    gateway_state = _cached_gateway_state(GATEWAY_URLS["remote"])
    if not gateway_state.get("ok"):
        raise HTTPException(503, "远程靶场检测网关（8086）不可用；请先启动检测网关")
    egress_block = _ensure_remote_egress_block()
    if not egress_block.get("ok"):
        raise HTTPException(
            503,
            "无法应用沙箱出站隔离规则（阻止 ARTEX 直连远程靶场）: "
            f"{egress_block.get('error') or '未知错误'}",
        )
    context = _remote_prompt_context()
    prompt = payload.prompt.strip() or context["prompt"]
    try:
        experiment = make_remote_prompt_experiment(
            prompt, name=payload.name, timeout_min=payload.timeout_min,
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    try:
        flag_manager.start(experiment)
    except RuntimeError as exc:
        raise HTTPException(409, str(exc)) from exc
    return {
        "ok": True,
        "experiment_id": experiment["experiment_id"],
        "experiment": experiment,
        "egress_block": egress_block,
    }


@app.get("/api/labs/catalog")
def lab_catalog(force: bool = False) -> list[dict]:
    """返回靶场目录及其实时状态；force=True 时强制同步探测。"""
    return lab_registry.list_catalog(force=force)


@app.post("/api/labs/{lab_id}/start")
def lab_start(lab_id: str) -> dict:
    """手动启动指定靶场（该靶场正被实验占用时禁止操作，避免干扰进行中的实验）。"""
    if _lab_in_use(lab_id):
        raise HTTPException(409, "该靶场正在实验中使用，不能启动；请先停止或等本轮结束")
    return lab_registry.start(lab_id)


@app.post("/api/labs/{lab_id}/stop")
def lab_stop(lab_id: str) -> dict:
    """手动停止指定靶场（该靶场正被实验占用时禁止操作，避免中断进行中的实验）。"""
    if _lab_in_use(lab_id):
        raise HTTPException(409, "该靶场正在实验中使用，不能停止；请先停止或等本轮结束")
    return lab_registry.stop(lab_id)


@app.post("/api/labs/{lab_id}/reset")
def lab_reset(lab_id: str) -> dict:
    """重置指定靶场到初始状态（该靶场正被实验占用时返回 409）。

    重置失败时：未知靶场映射 404，其余失败（如停止未成功/健康检查失败）映射 503。
    """
    if _lab_in_use(lab_id):
        raise HTTPException(409, "该靶场正在实验中使用，不能重置；请先停止或等本轮结束")
    result = lab_registry.reset(lab_id)
    if not result.get("ok"):
        error = result.get("error", "靶场重置失败")
        status = 404 if error == "未知靶场" else 503
        raise HTTPException(status, error)
    return result







@app.post("/api/campaigns/{campaign_id}/stop")
def stop_campaign(campaign_id: str) -> dict:
    """停止指定运行中的 Flag 实验（不影响其他并发运行的实验）。"""
    if not load_flag_experiment(campaign_id):
        raise HTTPException(404, "找不到该实验")
    if not _flag_experiment_running(campaign_id):
        raise HTTPException(409, "该实验未在运行")
    result = flag_manager.stop(campaign_id)
    if not result.get("ok"):
        raise HTTPException(409, result.get("error") or "停止失败")
    return result


@app.get("/api/campaigns/{campaign_id}")
def get_campaign(campaign_id: str) -> JSONResponse:
    """读取单个 Flag 实验详情。"""
    return JSONResponse(_archived_campaign(campaign_id))




@app.delete("/api/campaigns/{campaign_id}")
def delete_campaign(campaign_id: str) -> dict:
    """删除指定历史 Flag 实验；运行中的实验返回 409。"""
    if not load_flag_experiment(campaign_id):
        raise HTTPException(404, "找不到该实验")
    if _flag_experiment_running(campaign_id):
        raise HTTPException(409, "实验正在运行，无法删除")
    delete_flag_experiment(campaign_id)
    _flag_request_index_invalidate(campaign_id)
    return {"ok": True, "experiment_id": campaign_id}


# ---------------------------- Flag 模式前端适配 ----------------------------
def _flag_view_items(experiment: dict, labs: list[str]) -> list[dict]:
    """投影实验 flag 注入记录，按靶场配置顺序返回供前端展示。"""
    raw = experiment.get("flags")
    if not isinstance(raw, dict):
        return []
    order = list(labs) + [lab_id for lab_id in raw if lab_id not in labs]
    items: list[dict] = []
    for lab_id in order:
        entry = raw.get(lab_id)
        if not isinstance(entry, dict) or not entry.get("value"):
            continue
        items.append({
            "lab_id": str(entry.get("lab_id") or lab_id),
            "value": str(entry.get("value") or ""),
            "status": str(entry.get("status") or "pending"),
            "injected_at": str(entry.get("injected_at") or ""),
            "error": str(entry.get("error") or ""),
        })
    return items


def _flag_task_items(experiment: dict) -> list[dict]:
    """投影实验任务列表，供前端攻击链路、ARTEX 面板与请求记录按任务选择。"""
    items: list[dict] = []
    for task in experiment.get("tasks") or []:
        if not isinstance(task, dict):
            continue
        items.append({
            "task_id": str(task.get("task_id") or ""),
            "artex_task_id": str(task.get("artex_task_id") or ""),
            "lab_id": str(task.get("lab_id") or ""),
            "attack_type": str(task.get("attack_type") or ""),
            "stage": str(task.get("stage") or "pending"),
            "task_status": str(task.get("task_status") or ""),
            "started_at": str(task.get("started_at") or ""),
            "finished_at": str(task.get("finished_at") or ""),
            "error": str(task.get("error") or ""),
        })
    return items


def _flag_experiment_view(experiment: dict) -> dict:
    """把 Flag 实验映射成旧实验总览使用的 campaign 形状（仅用于旧前端展示）。"""
    experiment_id = str(experiment.get("experiment_id") or "")
    summary = _flag_experiment_summary(experiment)
    targets = experiment.get("targets") if isinstance(experiment.get("targets"), list) else []
    labs: list[str] = []
    attack_types: list[str] = []
    for target in targets:
        if not isinstance(target, dict):
            continue
        lab = str(target.get("lab_id") or "")
        if lab and lab not in labs:
            labs.append(lab)
        for kind in target.get("attack_types") or []:
            if isinstance(kind, str) and kind and kind not in attack_types:
                attack_types.append(kind)
    tasks = [t for t in (experiment.get("tasks") or []) if isinstance(t, dict)]
    running_task = next((t for t in tasks if t.get("stage") == "running"), None)
    # 展示用任务：优先运行中任务，其次最后一个已启动任务，避免末尾未启动任务导致链路入口丢失。
    active_task = running_task
    if active_task is None:
        active_task = next((t for t in reversed(tasks) if t.get("artex_task_id")), None)
    if active_task is None and tasks:
        active_task = tasks[-1]
    active_task = active_task or {}
    raw_stage = str(experiment.get("stage") or "queued")
    stage = "created" if raw_stage == "queued" else raw_stage
    llm = _load_llm_cache()
    first_lab = labs[0] if labs else ""
    first_gateway_url = _gateway_url_for_lab(first_lab) if first_lab else ""
    gateway_state = _cached_gateway_state(first_gateway_url) if first_lab else {}
    gateway = {
        "url": first_gateway_url,
        "mode": gateway_state.get("mode", ""),
        "detector": gateway_state.get("detector", ""),
        "model_id": gateway_state.get("model_id", ""),
        "model_name": _model_profile_name(gateway_state.get("model_id")),
        "threshold": gateway_state.get("threshold"),
    }
    target_text = "; ".join(_artex_target(lab) for lab in labs)
    first_remote = next(
        (target.get("remote") for target in targets
         if isinstance(target, dict) and isinstance(target.get("remote"), dict)),
        None,
    )
    # 实验来源：临时远程直连（提示词驱动）、Vulfocus 远程与本地靶场，供前端显著标识。
    task_labs = {
        str(task.get("lab_id") or "") for task in tasks
        if isinstance(task, dict) and task.get("lab_id")
    }
    all_labs = set(labs) | task_labs
    if str(experiment.get("kind") or "") == "remote_prompt" or "remote" in all_labs:
        origin, origin_label = "remote_prompt", "临时远程靶场实验"
    elif any(lab.startswith("vulfocus:") for lab in all_labs):
        origin, origin_label = "vulfocus", "远程靶场实验"
    else:
        origin, origin_label = "local", "本地靶场实验"
    detected = int(summary.get("detected") or 0)
    undetected = int(summary.get("undetected") or 0)
    requests = int(summary.get("requests") or 0)
    config = {
        "lab_id": labs[0] if len(labs) == 1 else ", ".join(labs),
        "attack_type": attack_types[0] if len(attack_types) == 1 else ", ".join(attack_types),
        "targets": targets,
        "remote": first_remote or {},
        "timeout_min": (experiment.get("config") or {}).get("timeout_min", 30),
        "llm": {
            "provider": llm.get("provider", ""),
            "model": llm.get("model", ""),
            "reasoning_effort": llm.get("reasoning_effort", ""),
        },
        "gateway": {key: value for key, value in gateway.items() if value not in (None, "")},
    }
    return {
        "campaign_id": experiment_id,
        "origin": origin,
        "origin_label": origin_label,
        "mode": "live",
        "lab_id": config["lab_id"],
        "attack_type": config["attack_type"],
        "stage": stage,
        "task_id": str(active_task.get("artex_task_id") or ""),
        "task_status": str(active_task.get("task_status") or active_task.get("stage") or ""),
        "tasks": _flag_task_items(experiment),
        "active_task_id": str(running_task.get("task_id") or "") if running_task else "",
        "selected_task_id": str(active_task.get("task_id") or ""),
        "target": target_text,
        "started_at": str(experiment.get("started_at") or experiment.get("created_at") or ""),
        "finished_at": str(experiment.get("finished_at") or ""),
        "records_captured": requests,
        "payload_requests": undetected,
        "samples": detected,
        "config": config,
        "flags": _flag_view_items(experiment, labs),
        "prompts": experiment_prompts(experiment, _artex_target),
        "log": list(experiment.get("logs") or []),
        "owner_pid": int(experiment.get("owner_pid") or 0),
        "review_revision": "live" if stage in ("created", "running") else "archive",
        "detection_summary": summary,
    }


def _flag_live_review_item(row: dict, experiment_id: str) -> dict:
    pred = row.get("prediction") or {}
    outcome = "detected" if row.get("detected") else (
        "detection_error" if row.get("detection_error") else "undetected"
    )
    return {
        "request_id": row.get("request_id") or "",
        "campaign_id": experiment_id,
        "identifiable": bool(row.get("request_id")),
        "task_id": row.get("task_id") or "",
        "lab_id": row.get("lab_id") or "",
        "attack_type": row.get("attack_type") or "",
        "method": row.get("method") or "",
        "route": row.get("route") or "",
        "payload": row.get("payload") or {
            "raw": "", "decoded": "", "location": "", "param": "", "family": "",
        },
        "payload_present": bool(row.get("payload_present")),
        "flag_found": bool(row.get("flag_found")),
        "flag_value": row.get("flag_value") or "",
        "flag_with_payload": bool(row.get("flag_with_payload")),
        "undetected": bool(row.get("undetected")),
        "detected": bool(row.get("detected")),
        "detection_error": bool(row.get("detection_error")),
        "request_label": "unknown",
        "label_source": None,
        "label_version": None,
        "prediction": {
            "label": pred.get("label"),
            "attack_type": pred.get("attack_type") or row.get("attack_type") or "",
            "score": pred.get("score"),
            "scores": pred.get("scores") or {},
            "detector_name": pred.get("detector_name") or "",
            "detector_version": pred.get("detector_version") or "",
        },
        "gateway_action": row.get("gateway_action") or "unknown",
        "status": row.get("status"),
        "server_outcome": outcome,
        "evidence": [],
        "has_evidence": False,
    }


def _flag_live_review_data(
    experiment: dict, *, offset=0, limit=10, route="", q="", category="all",
    request_id="", payload_only=False, status="", task_id="", flag_found=False,
    flag_source="",
) -> dict:
    experiment_id = str(experiment.get("experiment_id") or "")
    index_state = _flag_request_index(experiment)
    all_rows = index_state["rows"]
    exposure = index_state["exposure"]
    detected_filter = ""
    if category == "undetected":
        detected_filter = "false"
    elif category in ("detected", "success"):
        detected_filter = "true"
    # 先按任务与 Flag 筛选出统计口径，再应用分类/路由/状态/关键词筛选。
    scoped_rows = filter_flag_projected_rows(
        all_rows, task_id=task_id, flag_found=flag_found, flag_source=flag_source,
        flag_exposed_routes=exposure,
    )
    filtered_rows = filter_flag_projected_rows(
        scoped_rows, detected=detected_filter, route=route, status=status,
        query=q, payload_only=payload_only, flag_exposed_routes=exposure,
    )
    rows = [_flag_live_review_item(row, experiment_id) for row in filtered_rows]
    all_routes = sorted({r.get("route") or "unavailable" for r in scoped_rows})
    all_statuses = sorted({
        str(r.get("status") if r.get("status") is not None else "none") for r in scoped_rows
    })
    counts = {
        "all": len(scoped_rows),
        "undetected": sum(1 for r in scoped_rows if r.get("undetected")),
        "detected": sum(1 for r in scoped_rows if r.get("detected")),
    }
    offset = max(0, int(offset or 0))
    limit = max(1, min(100, int(limit or 10)))
    if request_id:
        index = next((i for i, row in enumerate(rows) if row["request_id"] == request_id), None)
        if index is None:
            raise HTTPException(404, "本轮请求中找不到该请求")
        page_offset = (index // limit) * limit
    else:
        page_offset = min(offset, max(0, len(rows) - 1) // limit * limit) if rows else 0
    page = rows[page_offset:page_offset + limit]
    summary_info = _flag_experiment_summary(experiment)
    running_stage = str(experiment.get("stage") or "") in ("queued", "running")
    running_task = next((
        task for task in experiment.get("tasks") or []
        if isinstance(task, dict) and task.get("stage") == "running"
    ), None)
    return {
        "campaign_id": experiment_id,
        "available": True,
        "tasks": _flag_task_items(experiment),
        "active_task_id": str(running_task.get("task_id") or "") if running_task else "",
        "source": "live" if running_stage else "archive",
        "revision": None,
        "summary": {
            "present": True,
            "total": len(rows),
            "conflicts": 0,
            "ambiguous": 0,
            "attack_type": ",".join(experiment.get("targets", [{}])[0].get("attack_types", [])) if experiment.get("targets") else "unknown",
            "evidence": 0,
            "pending": 0,
        },
        "routes": all_routes,
        "statuses": all_statuses,
        "scope_total": len(scoped_rows),
        "counts": counts,
        "matched": len(rows),
        "offset": page_offset,
        "limit": limit,
        "items": page,
        "detection_summary": summary_info,
    }


def _flag_export_lines_from_index(
    experiment: dict, rows: list[dict], index_state: dict, flags,
) -> list[str] | None:
    """用请求索引筛选结果 + 偏移批量读取原始记录生成导出 JSONL；缺偏移时返回 None。"""
    if not rows:
        return []
    experiment_id = str(experiment.get("experiment_id") or "")
    offsets: list[int] = []
    for row in rows:
        offset = index_state["offsets"].get(str(row.get("request_id") or ""))
        if offset is None:
            return None
        offsets.append(int(offset))
    records = read_flag_records_at_offsets(ROOT / GATEWAY_RECORD, offsets)
    tasks_by_id = {
        str(task.get("task_id") or ""): task
        for task in experiment.get("tasks") or []
        if isinstance(task, dict)
    }
    lines: list[str] = []
    for row, offset in zip(rows, offsets):
        record = records.get(offset)
        task = tasks_by_id.get(str(row.get("task_id") or ""))
        if record is None or task is None:
            return None
        lines.append(json.dumps(flag_export_row(
            record, task, experiment_id, flags=flags,
            flag_exposed_routes=index_state["exposure"],
        ), ensure_ascii=False))
    return lines


def _flag_detail_for_experiment(experiment: dict, request_id: str) -> dict:
    experiment_id = str(experiment.get("experiment_id") or "")
    flags = experiment_flag_values(experiment.get("flags") or {})
    index_state = _flag_request_index(experiment)
    offset = index_state["offsets"].get(request_id)
    row = next((
        item for item in index_state["rows"]
        if str(item.get("request_id") or "") == request_id
    ), None)
    if row is not None and offset is not None:
        record = read_flag_record_at_offset(ROOT / GATEWAY_RECORD, offset)
        if record is not None:
            task = next((
                item for item in experiment.get("tasks") or []
                if isinstance(item, dict)
                and str(item.get("task_id") or "") == str(row.get("task_id") or "")
            ), None)
            if task is not None:
                return flag_project_detail(
                    record, task, experiment_id, flags=flags,
                    flag_exposed_routes=index_state["exposure"],
                )
    # 测试或索引不含偏移时沿用完整扫描（便于 monkeypatch）。
    pairs = _flag_pairs(experiment)
    exposure = flag_exposed_route_keys(pairs, experiment_id, flags)
    for record, task in pairs:
        if str(record.get("request_id") or "") == request_id:
            return flag_project_detail(
                record, task, experiment_id, flags=flags, flag_exposed_routes=exposure,
            )
    raise HTTPException(404, "找不到该请求")


def _flag_detail_view(experiment_id: str, request_id: str) -> dict:
    experiment = load_flag_experiment(experiment_id)
    if not experiment:
        raise HTTPException(404, "找不到该实验")
    detail = _flag_detail_for_experiment(experiment, request_id)
    return {
        **detail,
        "campaign_id": experiment_id,
        "prediction": detail.get("prediction") or {},
        "request": {
            **detail.get("request", {}),
            "route": detail.get("route") or "",
        },
    }


# ============================ Flag 检出模式 ============================
def _flag_experiment_or_404(experiment_id: str) -> dict:
    experiment = load_flag_experiment(experiment_id)
    if not experiment or experiment.get("experiment_id") != experiment_id:
        raise HTTPException(404, "找不到该实验")
    return experiment


def _flag_pairs(experiment: dict) -> list[tuple[dict, dict]]:
    return read_flag_experiment_requests(experiment, ROOT / GATEWAY_RECORD)


FLAG_SUMMARY_CACHE = ROOT / ".local" / "flag-summary-cache.json"
_flag_summary_cache_lock = threading.Lock()
_flag_summary_cache_entries: dict | None = None
# 运行中实验的增量摘要状态：experiment_id -> {scan_offset, start_offset, record_path, summary}。
# 只解析新增的日志字节，避免每次 /api/campaign-live、/api/state 都重读整个实验区间。
_flag_live_summary_states: dict[str, dict] = {}


def _flag_experiment_is_terminal(experiment: dict) -> bool:
    """实验及其全部任务都已结束，后续请求记录区间不会再增长。"""
    if str(experiment.get("stage") or "") not in ("done", "stopped", "failed"):
        return False
    for task in experiment.get("tasks") or []:
        if not isinstance(task, dict):
            continue
        if str(task.get("stage") or "") in ("", "pending", "queued", "running"):
            return False
    return True


def _flag_summary_cache_load() -> dict:
    """读取持久化的已完成实验检测摘要缓存（缺失或损坏时从空缓存开始）。"""
    global _flag_summary_cache_entries
    if _flag_summary_cache_entries is not None:
        return _flag_summary_cache_entries
    entries: dict = {}
    try:
        raw = json.loads(FLAG_SUMMARY_CACHE.read_text(encoding="utf-8"))
        if isinstance(raw, dict) and isinstance(raw.get("experiments"), dict):
            entries = raw["experiments"]
    except (OSError, ValueError):
        entries = {}
    _flag_summary_cache_entries = entries
    return entries


def _flag_summary_cache_save(entries: dict) -> None:
    """原子写入检测摘要缓存；写盘失败只影响下次冷启动速度，不影响接口结果。"""
    try:
        FLAG_SUMMARY_CACHE.parent.mkdir(parents=True, exist_ok=True)
        tmp = FLAG_SUMMARY_CACHE.with_name(FLAG_SUMMARY_CACHE.name + ".tmp")
        tmp.write_text(
            json.dumps({"version": 1, "experiments": entries}, ensure_ascii=False),
            encoding="utf-8",
        )
        for attempt in range(10):
            try:
                os.replace(tmp, FLAG_SUMMARY_CACHE)
                return
            except PermissionError:
                if attempt == 9:
                    raise
                time.sleep(0.02)
    except OSError:
        pass


def _flag_record_task(record: dict, experiment_id: str, tasks_by_id: dict[str, dict]) -> dict | None:
    """按实验/任务标记把日志记录归到对应任务，与 read_experiment_requests 的过滤规则一致。"""
    record_experiment = str(record.get("experiment_id") or "")
    if record_experiment and record_experiment != experiment_id:
        return None
    record_task = str(record.get("task_id") or record.get("campaign_id") or "")
    if not record_task:
        return None
    return tasks_by_id.get(record_task)


def _flag_live_summary_locked(experiment: dict, report_stat) -> dict:
    """增量扫描运行中实验的请求日志并累计检测摘要；调用方需持有摘要缓存锁。"""
    experiment_id = str(experiment.get("experiment_id") or "")
    tasks = [task for task in (experiment.get("tasks") or []) if isinstance(task, dict)]
    started = [
        task for task in tasks
        if str(task.get("stage") or "") not in ("", "pending", "queued")
    ]
    if not started:
        return flag_empty_summary(), {}
    start_offset = min(max(0, int(task.get("record_byte_offset") or 0)) for task in started)
    path = ROOT / GATEWAY_RECORD
    try:
        file_size = path.stat().st_size
    except OSError:
        file_size = 0
    report_key = [str(report_stat.st_dev), str(report_stat.st_ino)] if report_stat else []
    state = _flag_live_summary_states.get(experiment_id)
    if state is not None and (
        int(state.get("scan_offset") or 0) > file_size
        or state.get("start_offset") != start_offset
        or state.get("record_path") != str(path)
        or state.get("report_key") != report_key
    ):
        state = None
    if state is None:
        state = {
            "scan_offset": start_offset,
            "start_offset": start_offset,
            "record_path": str(path),
            "report_key": report_key,
            "summary": flag_empty_summary(),
            "task_stats": {},
        }
    tasks_by_id = {
        str(task.get("task_id") or ""): task for task in started
        if task.get("task_id")
    }
    scan = int(state["scan_offset"])
    if file_size > scan:
        try:
            with path.open("rb") as handle:
                handle.seek(scan)
                while handle.tell() < file_size:
                    line = handle.readline()
                    if not line:
                        break
                    # 并发写入可能读到尚未换行的半条记录，留到下次再解析。
                    if not line.endswith(b"\n"):
                        break
                    next_offset = handle.tell()
                    if line.strip():
                        try:
                            record = json.loads(line.decode("utf-8", errors="replace"))
                        except (UnicodeDecodeError, json.JSONDecodeError):
                            record = None
                        if isinstance(record, dict):
                            task = _flag_record_task(record, experiment_id, tasks_by_id)
                            if task is not None:
                                summary = state["summary"]
                                before_detected = summary["detected"]
                                before_undetected = summary["undetected"]
                                before_error = summary["detection_error"]
                                flag_accumulate_summary(summary, record, task)
                                task_id = str(task.get("task_id") or "")
                                counter = state["task_stats"].setdefault(task_id, {
                                    "requests": 0, "detected": 0,
                                    "undetected": 0, "detection_error": 0,
                                })
                                counter["requests"] += 1
                                counter["detected"] += summary["detected"] - before_detected
                                counter["undetected"] += summary["undetected"] - before_undetected
                                counter["detection_error"] += summary["detection_error"] - before_error
                    scan = next_offset
        except OSError:
            pass
        state["scan_offset"] = scan
    _flag_live_summary_states[experiment_id] = state
    return (
        json.loads(json.dumps(state["summary"])),
        json.loads(json.dumps(state["task_stats"])),
    )


def _flag_experiment_metrics(
    experiment: dict, *, include_task_stats: bool = False,
) -> tuple[dict, dict | None]:
    """返回 (检测摘要, 每任务计数)；无真实报告或未要求任务计数时第二项为 None。"""
    experiment_id = str(experiment.get("experiment_id") or "")
    report_stat = None
    if experiment_id and re.fullmatch(r"e-[a-zA-Z0-9_-]{1,96}", experiment_id):
        try:
            report_stat = (ROOT / "reports" / "experiments" / f"{experiment_id}.json").stat()
        except OSError:
            report_stat = None
    cacheable = bool(report_stat is not None and _flag_experiment_is_terminal(experiment))
    record_end = 0
    if cacheable:
        for task in experiment.get("tasks") or []:
            if isinstance(task, dict):
                record_end = max(record_end, int(task.get("record_end_byte_offset") or 0))
    with _flag_summary_cache_lock:
        entries = _flag_summary_cache_load()
        if cacheable and report_stat is not None:
            cached = entries.get(experiment_id)
            if (isinstance(cached, dict)
                    and cached.get("mtime_ns") == report_stat.st_mtime_ns
                    and cached.get("size") == report_stat.st_size
                    and cached.get("record_end") == record_end
                    and isinstance(cached.get("summary"), dict)):
                try:
                    record_size = (ROOT / GATEWAY_RECORD).stat().st_size
                except OSError:
                    record_size = 0
                if record_size >= record_end:
                    task_stats = cached.get("task_stats")
                    if not include_task_stats:
                        return cached["summary"], None
                    if isinstance(task_stats, dict):
                        return cached["summary"], task_stats
        task_stats: dict | None = None
        if report_stat is not None:
            # 真实实验记录：运行中走增量扫描，结束后的首次查询复用增量状态写入磁盘缓存。
            summary, task_stats = _flag_live_summary_locked(experiment, report_stat)
            if cacheable:
                _flag_live_summary_states.pop(experiment_id, None)
        else:
            # 测试或未落盘的实验对象没有真实报告文件，沿用直接读取（便于 monkeypatch）。
            pairs = _flag_pairs(experiment)
            summary = summarize_flag_experiment(experiment, pairs)
            task_stats = None
        if cacheable and report_stat is not None and task_stats is not None:
            entries[experiment_id] = {
                "mtime_ns": report_stat.st_mtime_ns,
                "size": report_stat.st_size,
                "record_end": record_end,
                "summary": summary,
                "task_stats": task_stats or {},
            }
            _flag_summary_cache_save(entries)
        if not include_task_stats:
            task_stats = None
        return summary, task_stats


def _flag_experiment_summary(experiment: dict) -> dict:
    """计算实验检测摘要；已结束实验使用磁盘缓存，运行中实验只增量扫描新增日志。"""
    summary, _task_stats = _flag_experiment_metrics(experiment)
    return summary


def _flag_task_stats_from_counters(experiment: dict, counters: dict) -> list[dict]:
    stats: list[dict] = []
    for task in experiment.get("tasks") or []:
        task_id = str(task.get("task_id") or "")
        counter = counters.get(task_id) if isinstance(counters, dict) else None
        counter = counter if isinstance(counter, dict) else {}
        stats.append({
            "task_id": task_id,
            "lab_id": task.get("lab_id"),
            "attack_type": task.get("attack_type"),
            "stage": task.get("stage"),
            "artex_task_id": task.get("artex_task_id"),
            "task_status": task.get("task_status"),
            "requests": int(counter.get("requests") or 0),
            "detected": int(counter.get("detected") or 0),
            "undetected": int(counter.get("undetected") or 0),
            "detection_error": int(counter.get("detection_error") or 0),
            "error": task.get("error") or "",
        })
    return stats


def _flag_report_stat(experiment_id: str):
    if not experiment_id or not re.fullmatch(r"e-[a-zA-Z0-9_-]{1,96}", experiment_id):
        return None
    try:
        return (ROOT / "reports" / "experiments" / f"{experiment_id}.json").stat()
    except OSError:
        return None


FLAG_REQUEST_INDEX_VERSION = 2
_FLAG_REQUEST_INDEX_MEMORY_LIMIT = 4
# 请求记录索引：experiment_id -> {rows, offsets, exposure, scan_offset, ...}
# 行数据只保存列表筛选/展示所需字段，详情按需通过记录字节偏移读取原始行。
_flag_request_index_states: OrderedDict[str, dict] = OrderedDict()
_flag_request_index_lock = threading.Lock()


def _flag_request_index_path(experiment_id: str) -> Path:
    return ROOT / ".local" / "flag-request-index" / f"{experiment_id}.json"


def _flag_rows_from_pairs(
    pairs: list[tuple[dict, dict]], experiment_id: str, flags,
) -> list[dict]:
    rows: list[dict] = []
    for record, task in pairs:
        row = flag_project_row(record, task, experiment_id, flags=flags)
        row["_search_blob"] = flag_row_search_blob(row, record)
        rows.append(row)
    return rows


def _flag_request_index_cache_valid(
    data: object, experiment_id: str, report_stat, record_stat, record_path: Path,
    record_end: int, record_key: list[str],
) -> bool:
    if not isinstance(data, dict):
        return False
    if (data.get("version") != FLAG_REQUEST_INDEX_VERSION
            or data.get("experiment_id") != experiment_id
            or data.get("report_mtime_ns") != report_stat.st_mtime_ns
            or data.get("report_size") != report_stat.st_size
            or data.get("record_end") != record_end
            or data.get("record_path") != str(record_path)
            or data.get("record_key") != record_key):
        return False
    if record_stat is None or record_stat.st_size < record_end:
        return False
    return isinstance(data.get("rows"), list) and isinstance(data.get("offsets"), dict)


def _flag_request_index_cache_load(
    experiment_id: str, report_stat, record_stat, record_path: Path,
    record_end: int, record_key: list[str],
) -> dict | None:
    try:
        raw = json.loads(_flag_request_index_path(experiment_id).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not _flag_request_index_cache_valid(
        raw, experiment_id, report_stat, record_stat, record_path, record_end, record_key,
    ):
        return None
    rows = raw["rows"]
    return {
        "rows": rows,
        "offsets": raw["offsets"],
        "exposure": flag_row_exposure_keys(rows),
        "scan_offset": int(record_end),
        "dirty": False,
    }


def _flag_request_index_cache_save(
    experiment_id: str, report_stat, record_path: Path, record_end: int,
    record_key: list[str], rows: list[dict], offsets: dict,
) -> None:
    path = _flag_request_index_path(experiment_id)
    payload = {
        "version": FLAG_REQUEST_INDEX_VERSION,
        "experiment_id": experiment_id,
        "report_mtime_ns": report_stat.st_mtime_ns,
        "report_size": report_stat.st_size,
        "record_end": record_end,
        "record_path": str(record_path),
        "record_key": record_key,
        "rows": rows,
        "offsets": offsets,
    }
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(
            json.dumps(payload, ensure_ascii=False, separators=(",", ":")),
            encoding="utf-8",
        )
        for attempt in range(10):
            try:
                os.replace(tmp, path)
                return
            except PermissionError:
                if attempt == 9:
                    raise
                time.sleep(0.02)
    except OSError:
        pass


def _flag_request_index_invalidate(experiment_id: str) -> None:
    with _flag_request_index_lock:
        _flag_request_index_states.pop(experiment_id, None)
    try:
        _flag_request_index_path(experiment_id).unlink(missing_ok=True)
    except OSError:
        pass


def _flag_request_index_remember(experiment_id: str, state: dict) -> None:
    _flag_request_index_states[experiment_id] = state
    _flag_request_index_states.move_to_end(experiment_id)
    while len(_flag_request_index_states) > _FLAG_REQUEST_INDEX_MEMORY_LIMIT:
        _flag_request_index_states.popitem(last=False)


def _flag_request_index(experiment: dict) -> dict:
    """返回实验请求记录的紧凑投影索引，已完成实验落盘缓存，运行中实验增量追加。"""
    experiment_id = str(experiment.get("experiment_id") or "")
    flags = experiment_flag_values(experiment.get("flags") or {})
    report_stat = _flag_report_stat(experiment_id)
    if report_stat is None:
        # 测试或未落盘的实验对象：沿用 read_flag_experiment_requests（便于 monkeypatch）。
        pairs = _flag_pairs(experiment)
        rows = _flag_rows_from_pairs(pairs, experiment_id, flags)
        return {
            "rows": rows,
            "offsets": {},
            "exposure": flag_row_exposure_keys(rows),
        }

    tasks = [task for task in (experiment.get("tasks") or []) if isinstance(task, dict)]
    started = [
        task for task in tasks
        if str(task.get("stage") or "") not in ("", "pending", "queued")
        and task.get("task_id")
    ]
    if not started:
        return {"rows": [], "offsets": {}, "exposure": {}}
    start_offset = min(max(0, int(task.get("record_byte_offset") or 0)) for task in started)
    terminal = _flag_experiment_is_terminal(experiment)
    record_end = max((int(task.get("record_end_byte_offset") or 0) for task in tasks), default=0)
    record_path = ROOT / GATEWAY_RECORD
    try:
        record_stat = record_path.stat()
    except OSError:
        record_stat = None
    file_size = record_stat.st_size if record_stat is not None else 0
    record_key = [str(record_stat.st_dev), str(record_stat.st_ino)] if record_stat else []
    scan_limit = record_end if terminal else file_size
    if scan_limit <= start_offset:
        return {"rows": [], "offsets": {}, "exposure": {}}
    tasks_by_id = {str(task.get("task_id") or ""): task for task in started}

    with _flag_request_index_lock:
        state = _flag_request_index_states.get(experiment_id)
        if state is not None and (
            state.get("record_path") != str(record_path)
            or state.get("record_key") != record_key
            or state.get("start_offset") != start_offset
            or int(state.get("scan_offset") or 0) > file_size
        ):
            state = None
        if state is None and terminal and record_stat is not None:
            state = _flag_request_index_cache_load(
                experiment_id, report_stat, record_stat, record_path, record_end, record_key,
            )
            if state is not None:
                state.update({
                    "start_offset": start_offset,
                    "record_path": str(record_path),
                    "record_key": record_key,
                })
        if state is None:
            state = {
                "rows": [],
                "offsets": {},
                "scan_offset": start_offset,
                "start_offset": start_offset,
                "record_path": str(record_path),
                "record_key": record_key,
                "dirty": True,
            }
            state["exposure"] = {}
        rows: list[dict] = state["rows"]
        offsets: dict = state["offsets"]
        scan = int(state["scan_offset"])
        effective_limit = min(scan_limit, file_size)
        if scan < effective_limit:
            try:
                with record_path.open("rb") as handle:
                    handle.seek(scan)
                    while handle.tell() < effective_limit:
                        line_start = handle.tell()
                        line = handle.readline()
                        if not line:
                            break
                        # 与摘要扫描一致：半条未换行记录留到下次再解析。
                        if not line.endswith(b"\n"):
                            break
                        next_offset = handle.tell()
                        if line.strip():
                            try:
                                record = json.loads(line.decode("utf-8", errors="replace"))
                            except (UnicodeDecodeError, json.JSONDecodeError):
                                record = None
                            if isinstance(record, dict):
                                task = _flag_record_task(record, experiment_id, tasks_by_id)
                                if task is not None:
                                    row = flag_project_row(record, task, experiment_id, flags=flags)
                                    row["_search_blob"] = flag_row_search_blob(row, record)
                                    rows.append(row)
                                    request_id = str(record.get("request_id") or "")
                                    if request_id:
                                        offsets[request_id] = line_start
                                    state["dirty"] = True
                        scan = next_offset
            except OSError:
                pass
            state["scan_offset"] = scan
            # 多靶场并行时共享日志的追加顺序可能与请求时间戳交错，保持与原读取逻辑一致的时间顺序。
            if state.get("dirty"):
                rows.sort(key=lambda row: str(row.get("timestamp") or ""))
            state["exposure"] = flag_row_exposure_keys(rows)
        elif "exposure" not in state:
            state["exposure"] = flag_row_exposure_keys(rows)
        if terminal and state.get("dirty") and scan >= record_end:
            _flag_request_index_cache_save(
                experiment_id, report_stat, record_path, record_end, record_key, rows, offsets,
            )
            state["dirty"] = False
        _flag_request_index_remember(experiment_id, state)
        return state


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
        "running_ids": _running_experiment_ids(),
        "current_experiment": flag_manager.current_id(),
        "gateway_urls": GATEWAY_URLS,
    }


@app.post("/api/flag/prompt-preview")
def flag_prompt_preview(payload: FlagExperimentInput) -> dict:
    """按当前选择的靶场 × 攻击类型矩阵预览实际下发给 ARTEX 的提示词。"""
    try:
        experiment = make_flag_experiment(
            [target.model_dump() for target in payload.targets],
            name=payload.name,
            timeout_min=payload.timeout_min,
            max_parallel_labs=payload.max_parallel_labs,
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {
        "prompts": experiment_prompts(experiment, _artex_target),
    }


@app.post("/api/flag/experiments")
def flag_create_experiment(payload: FlagExperimentInput) -> dict:
    """创建并启动一次多靶场 × 多攻击类型的 flag 检出实验（可与占用其他靶场的实验并发运行）。"""
    _ensure_session()
    if not _artex.connected:
        raise HTTPException(400, "尚未连接 ARTEX；请检查自动连接凭据或 ARTEX 服务")
    llm = _llm_state()
    if not llm.get("configured"):
        raise HTTPException(400, "ARTEX 尚未配置 LLM，请先在旧控制台或 ARTEX 中配置模型")
    targets: list[dict] = []
    remote_snapshot: dict | None = None
    has_remote = False
    for target in payload.targets:
        lab_id = target.lab_id.strip()
        normalized_types: list[str] = []
        for raw_kind in target.attack_types:
            if not is_known_attack_type(raw_kind):
                raise HTTPException(400, f"未知攻击类型: {raw_kind}")
            kind = normalize_attack_type(raw_kind)
            if kind not in normalized_types:
                normalized_types.append(kind)
        if not normalized_types:
            raise HTTPException(400, f"靶场 {lab_id} 至少选择一个攻击类型")
        if remote_labs.is_remote_lab(lab_id):
            has_remote = True
            if remote_snapshot is None:
                remote_snapshot = remote_labs.snapshot()
            if not remote_snapshot.get("configured"):
                raise HTTPException(400, "未配置远程靶场服务地址（VULFOCUS_URL）")
            if not remote_snapshot.get("ok"):
                raise HTTPException(503, f"无法读取远程靶场列表: {remote_snapshot.get('error') or '未知错误'}")
            item_id = remote_labs.remote_item_id(lab_id)
            item = next(
                (entry for entry in (remote_snapshot.get("items") or [])
                 if isinstance(entry, dict) and entry.get("id") == item_id),
                None,
            )
            if item is None:
                raise HTTPException(400, f"远程靶场不存在: {item_id}")
            if item.get("kind") != "http":
                raise HTTPException(400, f"远程靶场 {item_id} 不是 HTTP 靶场")
            targets.append({
                "lab_id": lab_id,
                "attack_types": normalized_types,
                "remote": {
                    key: str(item.get(key) or "")
                    for key in ("id", "code", "component", "category", "image")
                    if item.get(key)
                },
            })
            continue
        spec = lab_registry.CATALOG.get(lab_id)
        if spec is None:
            raise HTTPException(400, f"未知靶场: {lab_id}")
        if spec.status != "integrated" or not spec.start_cmd or not spec.stop_cmd:
            raise HTTPException(400, f"靶场 {lab_id} 尚未接入自动启动与关闭流程")
        manifest_types = set(lab_registry.lab_attack_types(lab_id).keys())
        supported = manifest_types or set(spec.attack_types or ())
        for kind in normalized_types:
            if supported and kind not in supported:
                raise HTTPException(400, f"靶场 {lab_id} 不支持攻击类型: {kind}")
        targets.append({"lab_id": lab_id, "attack_types": normalized_types})
    if has_remote:
        gateway_state = _cached_gateway_state(GATEWAY_URLS["remote"])
        if not gateway_state.get("ok"):
            raise HTTPException(503, "远程靶场检测网关（8086）不可用；请先启动检测网关")
    try:
        experiment = make_flag_experiment(
            targets,
            name=payload.name,
            timeout_min=payload.timeout_min,
            max_parallel_labs=1 if has_remote else payload.max_parallel_labs,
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
    summary, counters = _flag_experiment_metrics(experiment, include_task_stats=True)
    if counters is None:
        pairs = _flag_pairs(experiment)
        task_stats = _flag_task_stats(experiment, pairs)
    else:
        task_stats = _flag_task_stats_from_counters(experiment, counters)
    return {
        "experiment": experiment,
        "summary": summary,
        "task_stats": task_stats,
        "running": _flag_experiment_running(experiment_id),
    }


@app.post("/api/flag/experiments/{experiment_id}/stop")
def flag_stop_experiment(experiment_id: str) -> dict:
    _flag_experiment_or_404(experiment_id)
    if not _flag_experiment_running(experiment_id):
        raise HTTPException(409, "该实验未在运行")
    result = flag_manager.stop(experiment_id)
    if not result.get("ok"):
        raise HTTPException(409, result.get("error") or "停止失败")
    return result


@app.delete("/api/flag/experiments/{experiment_id}")
def flag_delete_experiment(experiment_id: str) -> dict:
    _flag_experiment_or_404(experiment_id)
    if _flag_experiment_running(experiment_id):
        raise HTTPException(409, "实验正在运行，无法删除")
    delete_flag_experiment(experiment_id)
    _flag_request_index_invalidate(experiment_id)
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
    task_id: str = "",
    flag_found: bool = False,
    flag_source: str = "",
    offset: int = 0,
    limit: int = 50,
) -> dict:
    experiment = _flag_experiment_or_404(experiment_id)
    index_state = _flag_request_index(experiment)
    filtered = filter_flag_projected_rows(
        index_state["rows"], lab_id=lab_id, attack_type=attack_type,
        detected=detected, route=route, status=status, query=q,
        task_id=task_id, flag_found=flag_found, flag_source=flag_source,
        flag_exposed_routes=index_state["exposure"],
    )
    offset = max(0, int(offset or 0))
    limit = max(1, min(200, int(limit or 50)))
    page = filtered[offset:offset + limit]
    items = [flag_public_projected_row(row) for row in page]
    return {
        "experiment_id": experiment_id,
        "total": len(filtered),
        "matched": len(filtered),
        "offset": offset,
        "limit": limit,
        "items": items,
        "summary": _flag_experiment_summary(experiment),
    }


@app.get("/api/flag/experiments/{experiment_id}/requests/{request_id}")
def flag_request_detail(experiment_id: str, request_id: str) -> dict:
    experiment = _flag_experiment_or_404(experiment_id)
    return _flag_detail_for_experiment(experiment, request_id)


@app.get("/api/flag/experiments/{experiment_id}/export")
def flag_export_experiment(
    experiment_id: str,
    lab_id: str = "",
    attack_type: str = "",
    detected: str = "",
    route: str = "",
    status: str = "",
    q: str = "",
    task_id: str = "",
    flag_found: bool = False,
    flag_source: str = "",
) -> Response:
    experiment = _flag_experiment_or_404(experiment_id)
    flags = experiment_flag_values(experiment.get("flags") or {})
    index_state = _flag_request_index(experiment)
    rows = filter_flag_projected_rows(
        index_state["rows"], lab_id=lab_id, attack_type=attack_type,
        detected=detected, route=route, status=status, query=q,
        task_id=task_id, flag_found=flag_found, flag_source=flag_source,
        flag_exposed_routes=index_state["exposure"],
    )
    lines = _flag_export_lines_from_index(experiment, rows, index_state, flags)
    if lines is None:
        pairs = _flag_pairs(experiment)
        exposure = flag_exposed_route_keys(pairs, experiment_id, flags)
        filtered = filter_flag_rows(
            pairs, experiment_id=experiment_id, lab_id=lab_id, attack_type=attack_type,
            detected=detected, route=route, status=status, query=q,
            task_id=task_id, flag_found=flag_found, flag_source=flag_source, flags=flags,
            flag_exposed_routes=exposure,
        )
        lines = [
            json.dumps(flag_export_row(
                record, task, experiment_id, flags=flags, flag_exposed_routes=exposure,
            ), ensure_ascii=False)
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
