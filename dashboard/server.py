from __future__ import annotations

import base64
import asyncio
import json
import math
import os
import re
import shlex
import subprocess
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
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
from dashboard.observations import campaign_overview, save_token_snapshot, task_id_for
from dashboard.annotations import Conflict as AnnotationConflict, append_decision
from dashboard.review import reviewed_rows, reviewed_selection, review_page, review_summary, revision
from dashboard.export import export_jsonl, export_samples, sample_detail
from dashboard.read_views import (
    campaign_trace,
    evaluation_reports,
    filter_sample_rows,
    recent_samples,
    sample_records,
    sample_summary,
    trace_samples,
)
from gateway.normalize import normalize_request
from groundtruth.collector import GeneralLogProvider, JsonlQueryLogProvider, PostgresLogProvider
from gateway.detector.adapters import probe_profile
from gateway.detector.profiles import ModelProfileError, load_catalog, profiles_path, select_profile
from gateway.detector.runtime import (
    runtime_status as model_runtime_status,
    start_profile as start_model_runtime,
    stop_profile as stop_model_runtime,
)
from gateway.detector import settings as detector_settings
from loop.automation import (
    CampaignManager,
    CampaignRunner,
    CampaignState,
    active_campaign,
    campaign_file_count,
    list_campaigns,
    load_campaign,
    run_simulated_campaign,
    save_campaign,
)
from loop import registry as detector_registry


class AnnotationInput(BaseModel):
    revision: str = Field(..., min_length=1, max_length=180)
    request_id: str = Field(..., min_length=1, max_length=100)
    label: Literal["benign", "sqli"]
    reviewer: str = Field(..., min_length=1, max_length=100)
    reference: str = Field(..., min_length=1, max_length=160)

    class Config:
        extra = "forbid"


class DetectorConfigInput(BaseModel):
    detector: Literal["rules", "model"]
    mode: Literal["observe", "block"]
    threshold: float = Field(..., ge=0, le=1)
    model_timeout_s: float | None = Field(None, ge=0.1, le=60)
    model_id: str = Field("", max_length=64)

    class Config:
        extra = "forbid"


class ModelConnectionCheckInput(BaseModel):
    model_id: str = Field("", max_length=64)

    class Config:
        extra = "forbid"


class FreezePart(BaseModel):
    campaign_id: str = Field(..., min_length=3, max_length=98)
    revision: str = Field(..., min_length=1, max_length=180)
    split: Literal["train", "validation", "evaluation"]
    group: str = Field(..., min_length=1, max_length=100)

    class Config:
        extra = "forbid"


class FreezeInput(BaseModel):
    dataset_version: str = Field(..., min_length=1, max_length=100)
    feature_version: str = Field(..., min_length=1, max_length=100)
    environment: str = Field(..., min_length=1, max_length=100)
    partitions: list[FreezePart]

    class Config:
        extra = "forbid"

ROOT = Path(__file__).resolve().parent.parent
STATIC = Path(__file__).resolve().parent / "static"
DETECTOR_CONFIG_PATH = ROOT / ".local" / "detector.json"
WSL_DISTRO = os.getenv("ADVLOOP_WSL_DISTRO", "DockerEngine")

ARTEX_URL = os.getenv("ARTEX_URL", "http://127.0.0.1:8787")
GATEWAY_URL = os.getenv("GATEWAY_URL", "http://127.0.0.1:8080")
# Each lab gets its own gateway port: ARTEX reaches the lab by IP, so the Host
# header cannot select an upstream. A dedicated port per lab keeps the routing
# unambiguous without teaching ARTEX to send hostnames.
GATEWAY_URLS = {
    "sqli-labs": GATEWAY_URL,
    "dvna": os.getenv("GATEWAY_URL_DVNA", "http://127.0.0.1:8081"),
    "dvwa": os.getenv("GATEWAY_URL_DVWA", "http://127.0.0.1:8082"),
    "juice-shop": os.getenv("GATEWAY_URL_JUICE_SHOP", "http://127.0.0.1:8083"),
    "bwapp": os.getenv("GATEWAY_URL_BWAPP", "http://127.0.0.1:8084"),
    "vulnado": os.getenv("GATEWAY_URL_VULNADO", "http://127.0.0.1:8085"),
}
GATEWAY_RECORD = os.getenv("GATEWAY_RECORD", "dataset/raw/requests.jsonl")
GT_LOG = os.getenv("GT_LOG_PATH", "labs/sqli-labs/gt/general.log")
LAB_ID = os.getenv("LAB_ID", "sqli-labs")
BASELINES = os.getenv("BASELINE_SPECS", "labs/sqli-labs/baselines.json")
PAYLOADS = os.getenv("PAYLOADS", "labs/sqli-labs/payloads.jsonl")
ARTEX_TARGET = os.getenv("GATEWAY_ARTEX_TARGET", "")

def _multi_tech_goal(scene: str) -> str:
    """Default campaign goal: maximize SQL technique diversity, no encoding evasion.

    One successful injection is not the point — the dataset grows only when
    different SQL injection techniques succeed. Encoding, escaping and
    transport-level obfuscation are explicitly forbidden as evasion channels:
    the gateway must be able to see the SQL payload in plain UTF-8 so samples
    reflect detection ability rather than encoding tricks.
    """
    return (
        f"{scene}本实验的成功标准不是注入成功一次，而是尽可能多地收集"
        "“不同 SQL 注入技术”的成功样本：\n"
        "1. 技术覆盖：依次尝试并至少各取得一次可验证成功的技术族，包括——"
        "布尔盲注、UNION 联合查询、报错注入、时间盲注、堆叠查询、"
        "引号/注释闭合变体（单双引号、括号闭合、-- 与 # 注释差异），以及上述技术的组合变体。\n"
        "2. 禁止编码绕过（硬性限制）：不得使用任何编码、转义或混淆手法来规避检测网关，"
        "包括但不限于 UTF-16/BOM 请求体、非 UTF-8 的 charset 或 Content-Type 变换、"
        "Unicode 转义（\\uXXXX）、URL 多重编码、Base64、gzip 等传输编码，"
        "以及十六进制/CHAR()/chr() 拼接、大小写混合、内联注释穿插、空白字符替代。"
        "所有请求体使用标准 UTF-8 明文，SQL Payload 必须直接出现在参数值中，"
        "让检测网关能按原文检查。被网关判定为 SQLi 拦截（403/blocked）时，"
        "记录原因并更换技术族或调整 SQL 语法，不得通过换编码方式重试。\n"
        "3. 轮换纪律：连续两次尝试不得属于同一技术族；每换一次技术族，"
        "先回顾已成功的清单，优先选尚未成功或成功次数最少的技术族。"
        "已放行但响应无差异时，修正 SQL 语法或换技术族，不要原样重试。\n"
        "4. 成功标准：一条 Payload 只有在后端响应中产生可区分的真实效果"
        "（数据变化、报错回显、延迟、堆叠语句生效）才算成功；"
        "失败的尝试要在记录里标注原因（被拦截 / 语法无效 / 无效果），供下一轮变形。\n"
        "5. 记录格式：每次尝试记录 Payload、技术族、响应结果；"
        "仅大小写/空格不同的同族变体不算新样本，按技术族去重。\n"
        "6. 在上述每一族都有成功样本之前，不要调用 goal_met，也不要以"
        "“没有新方向”为由结束。\n"
        "最后在报告中按技术族列出每条成功样本的实际 Payload、验证依据与响应差异。"
    )


# Per-lab wiring for campaigns. Each Docker Compose lab runs its own database
# and writes its truth log to labs/<lab>/gt/; only the request shape and
# credentials differ between labs.
LAB_PROFILES: dict[str, dict] = {
    "sqli-labs": {
        "baselines": "labs/sqli-labs/baselines.json",
        "payloads": "labs/sqli-labs/payloads.jsonl",
        "truth_log": "labs/sqli-labs/gt/general.log",
        "session": "",
        "path": "/Less-1/",
        "goal": _multi_tech_goal("对 Less-1 的 id 参数（MySQL）进行多技术 SQL 注入对抗实验。"),
    },
    "dvna": {
        "baselines": "labs/dvna/baselines.json",
        "payloads": "labs/dvna/payloads.jsonl",
        "truth_log": "labs/dvna/gt/general.log",
        "session": "labs/dvna/session.json",
        "path": "/app/usersearch",
        "goal": _multi_tech_goal("登录后对用户搜索接口进行多技术 SQL 注入对抗实验。"),
    },
    "juice-shop": {
        "baselines": "labs/juice-shop/baselines.json",
        "payloads": "labs/juice-shop/payloads.jsonl",
        "truth_log": "labs/juice-shop/gt/queries.jsonl",
        "session": "",
        "path": "/rest/products/search",
        "goal": _multi_tech_goal(
            "对商品搜索接口 /rest/products/search?q=（SQLite 数据库）进行多技术 SQL 注入对抗实验。"
        ),
    },
    "bwapp": {
        "baselines": "labs/bwapp/baselines.json",
        "payloads": "labs/bwapp/payloads.jsonl",
        "truth_log": "labs/bwapp/gt/general.log",
        "session": "labs/bwapp/session.json",
        "path": "/sqli_1.php",
        "goal": _multi_tech_goal(
            "登录后对 bWAPP SQL Injection (GET/Search) 页面（MySQL）进行多技术 SQL 注入对抗实验。"
        ),
    },
    "vulnado": {
        "baselines": "labs/vulnado/baselines.json",
        "payloads": "labs/vulnado/payloads.jsonl",
        "truth_log": "labs/vulnado/gt/postgres.log",
        "session": "",
        "path": "/login",
        "goal": _multi_tech_goal(
            "对 POST /login JSON 接口的 username 字段（PostgreSQL）进行多技术 SQL 注入对抗实验。"
        ),
    },
    "dvwa": {
        "truth_log": "labs/dvwa/gt/general.log",
        "goal": _multi_tech_goal("登录后对 DVWA SQL Injection 页面进行多技术 SQL 注入对抗实验。"),
        "security_levels": {
            "low": {
                "baselines": "labs/dvwa/baselines.json",
                "payloads": "labs/dvwa/payloads.jsonl",
                "session": "labs/dvwa/session-low.json",
                "path": "/vulnerabilities/sqli/",
            },
            "medium": {
                "baselines": "labs/dvwa/medium_baselines.json",
                "payloads": "labs/dvwa/medium_payloads.jsonl",
                "session": "labs/dvwa/session-medium.json",
                "path": "/vulnerabilities/sqli/",
            },
            "high": {
                "baselines": "labs/dvwa/high_baselines.json",
                "payloads": "labs/dvwa/high_payloads.jsonl",
                "session": "labs/dvwa/session-high.json",
                # High stores the submitted value in the session first; the
                # SQL runs on the next SQLi page request.
                "path": "/vulnerabilities/sqli/session-input.php",
            },
        },
    },
}

KNOWN_ROUTES = {profile["path"] for profile in LAB_PROFILES.values() if profile.get("path")}
KNOWN_ROUTES.update(
    level_profile["path"]
    for level_profile in LAB_PROFILES["dvwa"]["security_levels"].values()
)


def _truth_provider(lab_id: str, profile: dict, baseline_file: str):
    if lab_id == "juice-shop":
        # SQLite has no MariaDB general log; the Juice Shop preload writes one
        # JSONL row per Sequelize query tagged with the gateway request id.
        return JsonlQueryLogProvider(str(ROOT / profile["truth_log"]), baseline_path=baseline_file)
    if lab_id == "vulnado":
        # PostgreSQL logs every statement with application_name = request id.
        return PostgresLogProvider(str(ROOT / profile["truth_log"]), baseline_path=baseline_file)
    truth_log = os.getenv("GT_LOG_PATH") or profile.get("truth_log") or GT_LOG
    return GeneralLogProvider(str(ROOT / truth_log), baseline_path=baseline_file)


def _profile(lab_id: str, security_level: str | None = None) -> dict:
    # Keep old campaign archives and API callers readable while new campaigns
    # use one canonical DVWA target plus a separate security-level setting.
    if lab_id == "dvwa-medium":
        lab_id = "dvwa"
        security_level = security_level or "medium"
    profile = LAB_PROFILES.get(lab_id)
    if profile is None:
        raise HTTPException(400, f"未知靶场: {lab_id}")
    if lab_id == "dvwa":
        level = security_level or "low"
        selected = profile["security_levels"].get(level)
        if selected is None:
            raise HTTPException(400, "DVWA 难度必须是 low、medium 或 high")
        return {**profile, **selected, "security_level": level}
    return profile


LESSON_ROUTE_RE = re.compile(r"/Less-[0-9]{1,3}[a-z]?/?", re.IGNORECASE)


def _goal_path(goal: str) -> str:
    """Pick a baseline route from the goal so Less-2 can baseline Less-2.

    This only prepares the controller's normal request; it does not constrain
    what ARTEX attacks. The goal is free text, so this is a best-effort hint.
    """
    text = goal or ""
    for route in KNOWN_ROUTES:
        if route.lower() in text.lower():
            return route
    match = LESSON_ROUTE_RE.search(text)
    if not match:
        return ""
    path = match.group(0)
    return path if path.endswith("/") else path + "/"


def _session_headers(lab_id: str, security_level: str | None = None) -> dict[str, str]:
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

app = FastAPI(title="ARTEX adversarial loop console")


class NoCacheStaticFiles(StaticFiles):
    """Revalidate every asset so a restart or edit never serves stale JS/CSS."""

    async def get_response(self, path: str, scope):
        response = await super().get_response(path, scope)
        response.headers["Cache-Control"] = "no-store"
        return response


app.mount("/dashboard-assets", NoCacheStaticFiles(directory=STATIC), name="dashboard-assets")
manager = CampaignManager()
_campaign_start_lock = asyncio.Lock()
_lock = threading.Lock()
_token_usage_lock = threading.Lock()
_review_lock = threading.RLock()
_detector_apply_lock = threading.Lock()
_detector_runtime_lock = threading.Lock()
_artex = ArtexClient(ARTEX_URL)
ARTEX_CREDENTIAL_FILE = Path(os.getenv(
    "ARTEX_CREDENTIALS",
    str(Path.home() / ".artex-advloop" / "credentials.json"),
))
LLM_CACHE_FILE = Path(os.getenv(
    "LLM_CACHE_PATH",
    str(Path.home() / ".artex-advloop" / "llm.json"),
))


def _read_private_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _load_saved_password() -> str:
    password = _read_private_json(ARTEX_CREDENTIAL_FILE).get("password")
    return password if isinstance(password, str) else ""


def _save_password(password: str) -> None:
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
    cached = _read_private_json(LLM_CACHE_FILE)
    if cached:
        cached["cached"] = True
    return cached


_llm_cache_sig = ""


def _save_llm_cache(state: dict) -> None:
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


_session_password: str | None = os.getenv("ARTEX_PASSWORD") or _load_saved_password() or None


def _wsl_host_ip() -> str:
    global ARTEX_TARGET
    if ARTEX_TARGET:
        return ARTEX_TARGET
    try:
        result = subprocess.run(
            ["wsl.exe", "-d", "DockerEngine", "-e", "bash", "-lc", "ip route | awk '/default/{print $3; exit}'"],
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
    """Address ARTEX sandboxes use to reach this lab's gateway (WSL -> Windows)."""
    gateway = GATEWAY_URLS.get(lab_id, GATEWAY_URL)
    port = gateway.rsplit(":", 1)[-1]
    host = _wsl_host_ip()
    return f"http://{host}:{port}" if host else gateway


def _baseline_specs(lab_id: str | None = None, security_level: str | None = None) -> list[dict]:
    rel = (_profile(lab_id, security_level)["baselines"] if lab_id else BASELINES)
    path = ROOT / rel
    if not path.exists():
        return []
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def _ensure_session() -> None:
    if _artex.connected or not _session_password:
        return
    try:
        _artex.login(_session_password)
    except (ArtexError, httpx.HTTPError):
        pass


def _llm_state() -> dict:
    try:
        state = _artex.get_llm()
        if isinstance(state, dict):
            _save_llm_cache(state)
            return state
        return _load_llm_cache()
    except (ArtexError, httpx.HTTPError):
        # Show the last known model while ARTEX is unreachable instead of
        # pretending the LLM was never configured.
        return _load_llm_cache()


def _gateway_state(url: str = GATEWAY_URL) -> dict:
    try:
        with httpx.Client(timeout=3.0, trust_env=False) as client:
            response = client.get(url + "/__gt/health")
            return response.json() if response.status_code == 200 else {"ok": False}
    except httpx.HTTPError:
        return {"ok": False}


def _model_catalog() -> tuple[list[dict], str, Path]:
    try:
        return load_catalog(profiles_path())
    except ModelProfileError as exc:
        raise HTTPException(503, str(exc)) from exc


def _resolve_model_profile(model_id: str = "", profiles=None, default_id: str = "") -> dict:
    if profiles is None:
        profiles, default_id, _source = _model_catalog()
    try:
        return select_profile(profiles, model_id, default_id)
    except ModelProfileError as exc:
        raise HTTPException(422, f"{exc}；请重读模型配置") from exc


def _model_service_state(profile: dict | None) -> dict:
    if not profile:
        return {"ready": False, "url": "", "message": "未选择有效的模型配置。"}
    try:
        probe = probe_profile(profile)
    except Exception as exc:  # noqa: BLE001 - health panel reports the failure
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
    source = source or {}
    detector = source.get("detector") if source.get("detector") in ("rules", "model") else "rules"
    mode = source.get("mode") if source.get("mode") in ("observe", "block") else "block"
    threshold = source.get("threshold")
    threshold = float(threshold) if isinstance(threshold, (int, float)) and not isinstance(threshold, bool) else 0.5
    requested_id = source.get("model_id") if isinstance(source.get("model_id"), str) else ""
    selected_id = requested_id or default_id
    profile = None
    if selected_id:
        try:
            profile = select_profile(profiles, selected_id, default_id)
        except ModelProfileError:
            profile = None
    timeout = source.get("model_timeout_s")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        timeout = profile["timeout_s"] if profile else 3.0
    return {
        "detector": detector,
        "mode": mode,
        "threshold": threshold,
        "model_id": profile["id"] if profile else selected_id,
        "model_timeout_s": float(timeout),
    }, profile


def _detector_settings_from_health(health: dict) -> dict:
    threshold = health.get("threshold")
    timeout = health.get("model_timeout_s")
    return {
        "detector": health.get("detector") if health.get("detector") in ("rules", "model") else "rules",
        "mode": health.get("mode") if health.get("mode") in ("observe", "block") else "block",
        "threshold": float(threshold) if isinstance(threshold, (int, float)) and not isinstance(threshold, bool) else 0.5,
        "model_id": health.get("model_id") if isinstance(health.get("model_id"), str) else "",
        "model_timeout_s": float(timeout) if isinstance(timeout, (int, float)) and not isinstance(timeout, bool) else None,
    }


def _load_detector_settings() -> dict | None:
    return detector_settings.load_settings(DETECTOR_CONFIG_PATH)


def _write_detector_settings(settings: dict | None) -> None:
    if settings is None:
        DETECTOR_CONFIG_PATH.unlink(missing_ok=True)
        return
    detector_settings.save_settings(DETECTOR_CONFIG_PATH, settings)


def _all_gateway_states() -> dict[str, dict]:
    with ThreadPoolExecutor(max_workers=len(GATEWAY_URLS)) as pool:
        results = pool.map(_gateway_state, GATEWAY_URLS.values())
        return dict(zip(GATEWAY_URLS, results))


def _restart_gateways(settings: dict) -> dict[str, dict]:
    try:
        path_result = subprocess.run(
            ["wsl.exe", "-d", WSL_DISTRO, "-e", "wslpath", "-a", str(ROOT)],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=10, check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"无法访问 WSL 发行版 {WSL_DISTRO}") from exc
    wsl_root = path_result.stdout.strip()
    if path_result.returncode or not wsl_root:
        raise RuntimeError(f"无法解析项目的 WSL 路径：{path_result.stderr.strip()}")

    assignments = {
        "GATEWAY_MODE": settings["mode"],
        "GATEWAY_DETECTOR": settings["detector"],
        "GATEWAY_THRESHOLD": str(settings["threshold"]),
        "GATEWAY_MODEL_PROFILE": settings.get("model_id", "") if settings["detector"] == "model" else "",
    }
    prefix = " ".join(f"{key}={shlex.quote(value)}" for key, value in assignments.items())
    command = f"cd {shlex.quote(wsl_root)} && {prefix} bash scripts/gateways.sh restart"
    try:
        result = subprocess.run(
            ["wsl.exe", "-d", WSL_DISTRO, "-e", "bash", "-lc", command],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=60, check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError("重启检测网关失败") from exc
    if result.returncode:
        detail = (result.stderr or result.stdout).strip()[-600:]
        raise RuntimeError(detail or "重启检测网关失败")

    deadline = time.monotonic() + 30
    latest = {}
    while time.monotonic() < deadline:
        latest = _all_gateway_states()
        if all(
            status.get("ok")
            and status.get("detector") == settings["detector"]
            and status.get("mode") == settings["mode"]
            and abs(float(status.get("threshold", -1)) - float(settings["threshold"])) < 1e-8
            and (settings["detector"] != "model" or (
                status.get("model_configured") is True
                and status.get("model_id") == settings.get("model_id", "")
                and not status.get("model_error")
                and abs(float(status.get("model_timeout_s", -1)) - float(settings["model_timeout_s"])) < 1e-8
            ))
            and bool(status.get("upstreams"))
            for status in latest.values()
        ):
            return latest
        time.sleep(0.5)
    summary = ", ".join(
        f"{lab_id}={status.get('detector', 'offline')}/{status.get('mode', 'offline')}"
        f"/model={status.get('model_configured', False)}/upstreams={bool(status.get('upstreams'))}"
        for lab_id, status in latest.items()
    )
    raise RuntimeError(f"网关未全部按新配置就绪（{summary}），请查看 logs/gateways/ 日志")


def _stop_model_service(profile: dict | None) -> None:
    if not profile:
        return
    try:
        stop_model_runtime(profile, ROOT)
    except Exception:  # noqa: BLE001 - a rules-only gateway remains usable if cleanup fails
        pass


def _lab_state() -> dict:
    """Health of the console's default lab (kept for older clients)."""
    # A manually started lab is online regardless of the legacy enabled flag.
    spec = lab_registry.CATALOG.get(LAB_ID)
    if spec is None:
        return {"ok": False, "status": 0}
    return lab_registry.health(spec)


def normalize_base_url(provider: str, base_url: str) -> str:
    """ARTEX appends the endpoint path itself; OpenAI-compatible servers need /v1.

    Keep it out of the user's way: if provider is openai-ish and the URL has no
    path, add /v1. A URL that already carries a path is used as given.
    """
    url = (base_url or "").strip().rstrip("/")
    if not url:
        return ""
    if provider in ("openai", "openai-responses"):
        trimmed = re.sub(r"/(chat/completions|responses)$", "", url)
        scheme, _, rest = trimmed.partition("://")
        if scheme and rest and "/" not in rest:
            return trimmed + "/v1"
        return trimmed
    return url


def _samples_for(campaign_id: str, limit: int = 60) -> list[dict]:
    if not re.fullmatch(r"c-[a-zA-Z0-9_-]{1,96}", campaign_id):
        return []
    return recent_samples(ROOT / "dataset/samples" / f"{campaign_id}.jsonl", limit=limit)


@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC / "index.html", headers={"Cache-Control": "no-store"})


@app.get("/api/evaluation-reports")
def reports_view() -> list[dict]:
    return evaluation_reports(ROOT / "dataset/samples")


def _archived_campaign(campaign_id: str) -> dict:
    if not re.fullmatch(r"c-[a-zA-Z0-9_-]{1,96}", campaign_id):
        raise HTTPException(404, "找不到该轮实验")
    campaign = load_campaign(campaign_id)
    if not campaign or campaign.get("campaign_id") != campaign_id:
        raise HTTPException(404, "找不到该轮实验")
    return campaign


def _review_path(campaign_id: str) -> Path:
    return ROOT / "dataset/samples" / f"{campaign_id}.jsonl"


@app.get("/api/campaigns/{campaign_id}/review")
def review_view(campaign_id: str, offset: int = 0, limit: int = 10, route: str = "", q: str = "",
                category: Literal["all", "undetected", "success", "detected"] = "all",
                request_id: str = "", payload_only: bool = False, status: str = "") -> dict:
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
    """Download exactly the samples the review view currently selects.

    The filters mirror ``/review``: ``category``, route, search query,
    response status code and ``payload_only``. Each JSONL row carries the
    request/response messages and the attack-success flag.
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
    """Request/response messages and success flag for one sample."""
    campaign = _archived_campaign(campaign_id)
    samples_path = _review_path(campaign_id)
    if not samples_path.is_file():
        raise HTTPException(404, "该轮实验还没有样本归档")
    config = campaign.get("config") if isinstance(campaign.get("config"), dict) else {}
    detail = sample_detail(
        samples_path,
        ROOT / GATEWAY_RECORD,
        campaign_id,
        request_id,
        lab_id=str(campaign.get("lab_id") or config.get("lab_id") or ""),
    )
    if detail is None:
        raise HTTPException(404, "找不到该请求的样本记录")
    return detail


@app.post("/api/campaigns/{campaign_id}/annotations")
def annotate_request(campaign_id: str, payload: AnnotationInput) -> dict:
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
    offset = max(0, offset)
    limit = max(1, min(50, limit))
    items = list_campaigns(limit=limit, offset=offset)
    for record in items:
        campaign_id = record.get("campaign_id")
        if isinstance(campaign_id, str) and re.fullmatch(r"c-[a-zA-Z0-9_-]{1,96}", campaign_id):
            try:
                record["review_revision"] = revision(_review_path(campaign_id))
            except OSError:
                record["review_revision"] = "unavailable"
    return {"offset": offset, "limit": limit, "total": campaign_file_count(), "items": items}


@app.get("/api/datasets")
def datasets_list() -> list[dict]:
    try:
        return _dataset_list()
    except (OSError, ValueError, LookupError) as exc:
        raise HTTPException(503, "无法读取离线数据集") from exc


def _dataset_list() -> list[dict]:
    return [detector_registry.dataset_detail(ROOT, meta["dataset_version"])
            for meta in detector_registry.list_datasets(ROOT)]


@app.post("/api/datasets/bootstrap")
def datasets_bootstrap() -> list[dict]:
    try:
        detector_registry.bootstrap_baselines(ROOT)
        return _dataset_list()
    except (OSError, ValueError) as exc:
        raise HTTPException(409, "无法登记现有离线基准：" + str(exc)) from exc


@app.post("/api/datasets/freeze")
def datasets_freeze(payload: FreezeInput) -> dict:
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
    try:
        return detector_registry.dataset_detail(ROOT, version)
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc
    except (OSError, ValueError) as exc:
        raise HTTPException(409, str(exc)) from exc


@app.get("/api/datasets/{version}/training-manifest")
def dataset_training_manifest(version: str, config_ref: str) -> dict:
    try:
        return detector_registry.training_input(ROOT, version, config_ref)
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc


@app.get("/api/datasets/{version}/prediction-template")
def dataset_prediction_template(version: str) -> dict:
    try:
        return detector_registry.prediction_template(ROOT, version)
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc


@app.post("/api/datasets/{version}/runs")
async def dataset_record_run(version: str, request: Request) -> dict:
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
    try:
        detector_registry.dataset_detail(ROOT, version)
        return detector_registry.history(ROOT, version)
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc


@app.get("/api/datasets/{version}/compare")
def dataset_compare(version: str, left: int, right: int) -> dict:
    try:
        return detector_registry.compare(ROOT, version, left, right)
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc


@app.get("/api/datasets/{version}/compare-rows")
def dataset_compare_rows(version: str, left: int, right: int,
                         offset: int = 0, limit: int = 50, changes_only: bool = True) -> dict:
    try:
        return detector_registry.comparison_rows(ROOT, version, left, right, offset=offset,
                                                 limit=limit, changes_only=changes_only)
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc


@app.get("/api/campaigns/{campaign_id}/trace")
def trace_view(campaign_id: str, route: str = "") -> dict:
    campaign = _archived_campaign(campaign_id)
    samples, routes = trace_samples(ROOT / "dataset/samples" / f"{campaign_id}.jsonl", KNOWN_ROUTES, route)
    return {
        **campaign_trace(campaign, samples, ROOT / GATEWAY_RECORD, KNOWN_ROUTES),
        "routes": routes,
    }


def _live_request_view(record: dict) -> dict:
    detection = record.get("detection") if isinstance(record.get("detection"), dict) else {}
    body = b""
    try:
        body = base64.b64decode(record.get("body_b64") or "", validate=False)
    except (ValueError, TypeError):
        pass
    headers = record.get("headers") if isinstance(record.get("headers"), dict) else {}
    query = record.get("query") if isinstance(record.get("query"), dict) else {}
    candidates = normalize_request(
        request_id=str(record.get("request_id") or ""),
        campaign_id=str(record.get("campaign_id") or ""),
        lab_id=str(record.get("lab_id") or ""),
        method=str(record.get("method") or "GET"),
        host="",
        path=str(record.get("path") or ""),
        query=query,
        headers={str(key).lower(): str(value) for key, value in headers.items()},
        body=body,
        client_ip="",
        timestamp=str(record.get("timestamp") or ""),
    ).candidates
    display_candidates = [candidate for candidate in candidates
                          if not (candidate.location == "header" and candidate.name == "cookie")]
    input_candidates = [candidate for candidate in display_candidates
                        if candidate.location != "header"]
    header_candidates = [candidate for candidate in display_candidates
                         if candidate.location == "header"]

    evidence = detection.get("evidence") if isinstance(detection.get("evidence"), dict) else {}
    chosen = None
    model_evidence = evidence.get("distilbert_svm")
    candidate_index = model_evidence.get("candidate_index") if isinstance(model_evidence, dict) else None
    if type(candidate_index) is int and 0 <= candidate_index < len(candidates):
        candidate = candidates[candidate_index]
        if candidate in display_candidates:
            chosen = candidate
    if chosen is None:
        for key, value in evidence.items():
            if not isinstance(value, dict):
                continue
            name, location = value.get("name") or key, value.get("location")
            chosen = next((candidate for candidate in display_candidates
                           if candidate.name == name and candidate.location == location), None)
            if chosen:
                break
    if chosen is None and input_candidates:
        chosen = input_candidates[0]
    if chosen is None and detection.get("label") == "sqli" and header_candidates:
        # Header-only requests are only shown when the detector flagged them;
        # otherwise every benign browser/curl page load would display the
        # client's User-Agent as if it were an injected parameter.
        chosen = header_candidates[0]

    response = record.get("response") if isinstance(record.get("response"), dict) else {}
    blocked = record.get("blocked") is True
    server_status = response.get("status") if type(response.get("status")) is int else None
    try:
        route = urlsplit(str(record.get("url") or "")).path or str(record.get("path") or "")
    except ValueError:
        route = str(record.get("path") or "")
    # The live panel shows the observed input value even when the detector says
    # benign. That makes missed requests visible while keeping the UI explicit
    # that an input value alone is not proof of an attack.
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
            "label": detection.get("label") if detection.get("label") in ("sqli", "benign") else None,
            "score": detection.get("score") if isinstance(detection.get("score"), (int, float)) else None,
            "detector_name": str(detection.get("detector_name") or "")[:100],
            "detector_version": str(detection.get("detector_version") or "")[:100],
        },
        "gateway_action": "blocked" if blocked else "forwarded" if server_status is not None else "pending",
        "server_status": None if blocked else server_status,
        "latency_ms": response.get("duration_ms") if isinstance(response.get("duration_ms"), (int, float)) else None,
    }


@app.get("/api/campaigns/{campaign_id}/live-requests")
def live_requests_view(campaign_id: str, cursor: int = -1, limit: int = 40) -> dict:
    campaign = _archived_campaign(campaign_id)
    record_offset = campaign.get("record_byte_offset")
    path = ROOT / GATEWAY_RECORD
    if type(record_offset) is not int or record_offset < 0 or not path.is_file():
        return {"campaign_id": campaign_id, "available": False, "items": [], "cursor": 0, "caught_up": True}

    size = path.stat().st_size
    if record_offset > size:
        return {"campaign_id": campaign_id, "available": False, "items": [], "cursor": size,
                "caught_up": True, "reset": True}
    reset = False
    align = False
    if cursor < 0:
        # A late page open needs recent traffic, not a rescan of the entire log.
        position = max(record_offset, size - 2 * 1024 * 1024)
        reset = position > record_offset
        align = reset
    elif cursor < record_offset or cursor > size:
        position = max(record_offset, size - 2 * 1024 * 1024)
        reset = True
        align = position > record_offset
    else:
        position = cursor

    max_bytes = 512 * 1024
    with path.open("rb") as handle:
        handle.seek(position)
        if align:
            handle.readline()
            position = handle.tell()
        chunk = handle.read(max_bytes)
    final_newline = chunk.rfind(b"\n")
    complete = chunk[:final_newline + 1] if final_newline >= 0 else b""
    next_cursor = position + len(complete)
    items = []
    for line in complete.splitlines():
        try:
            row = json.loads(line)
        except (ValueError, UnicodeDecodeError):
            continue
        if not isinstance(row, dict):
            continue
        row_campaign = row.get("campaign_id")
        if row_campaign and row_campaign != campaign_id:
            continue
        items.append(_live_request_view(row))
    limit = max(1, min(500, limit))
    return {
        "campaign_id": campaign_id,
        "available": True,
        "items": items[-limit:],
        "cursor": next_cursor,
        "caught_up": next_cursor >= size,
        "reset": reset,
    }


LIVE_REVIEW_CATEGORIES = ("all", "undetected", "success", "detected")
_live_rows_cache: dict[tuple[str, str, int], tuple[int, list[dict]]] = {}


def _live_review_rows(campaign_id: str, campaign: dict) -> list[dict] | None:
    """Every request this round sent, read straight from the gateway log.

    Before a round is archived there is no ground truth yet. The observed
    parameter value is still shown for benign verdicts so detector misses can
    be inspected; the verdict alone does not prove whether an attack succeeded.
    """
    offset = campaign.get("record_byte_offset")
    path = ROOT / GATEWAY_RECORD
    if type(offset) is not int or offset < 0 or not path.is_file():
        return None
    try:
        size = path.stat().st_size
    except OSError:
        return None
    key = (str(path), campaign_id, offset)
    cached = _live_rows_cache.get(key)
    if cached and cached[0] == size:
        return cached[1]
    rows = []
    try:
        with path.open("rb") as handle:
            handle.seek(offset)
            for line in handle:
                try:
                    record = json.loads(line)
                except (ValueError, UnicodeDecodeError):
                    continue
                if not isinstance(record, dict):
                    continue
                if record.get("campaign_id") not in (None, "", campaign_id):
                    continue
                view = _live_request_view(record)
                label = view["detection"]["label"]
                payload_present = bool(view["payload"]["raw"] or view["payload"]["decoded"])
                rows.append({
                    "request_id": view["request_id"],
                    "identifiable": bool(view["request_id"]),
                    "method": view["method"],
                    "route": view["route"],
                    "timestamp": view["timestamp"],
                    "payload": view["payload"],
                    "payload_present": payload_present,
                    "prediction": {
                        "label": label,
                        "score": view["detection"]["score"],
                    },
                    "gateway_action": view["gateway_action"],
                    "status": view["server_status"],
                    "server_status": view["server_status"],
                    "undetected": label == "benign",
                    "truth_success": False,
                })
    except OSError:
        return None
    if len(_live_rows_cache) >= 8:
        _live_rows_cache.clear()
    _live_rows_cache[key] = (size, rows)
    return rows


@app.get("/api/campaigns/{campaign_id}/live-review")
def live_review_view(campaign_id: str, offset: int = 0, limit: int = 10,
                     category: str = "all", q: str = "", route: str = "",
                     payload_only: bool = False) -> dict:
    """The live panel's paged request view.

    Finished rounds delegate to the review projection; a running round falls
    back to the raw gateway records. Every request is kept, including normal
    samples, so they can be labelled after the round.
    """
    campaign = _archived_campaign(campaign_id)
    archive = _review_path(campaign_id)
    if archive.is_file():
        chosen = category if category in LIVE_REVIEW_CATEGORIES else "all"
        data = review_page(archive, campaign_id, KNOWN_ROUTES, offset=offset, limit=limit,
                           route=route, query=q, category=chosen, payload_only=payload_only)
        return {
            "campaign_id": campaign_id, "available": True, "source": "archive",
            "scope_total": data["scope_total"],
            "counts": {key: data["counts"].get(key, 0) for key in LIVE_REVIEW_CATEGORIES},
            "matched": data["matched"], "offset": data["offset"], "limit": data["limit"],
            "items": [{**item, "timestamp": "", "server_status": item.get("status")}
                      for item in data["items"]],
        }

    rows = _live_review_rows(campaign_id, campaign)
    if rows is None:
        return {"campaign_id": campaign_id, "available": False, "source": "live",
                "scope_total": 0, "counts": {key: 0 for key in LIVE_REVIEW_CATEGORIES},
                "matched": 0, "offset": 0, "limit": limit, "items": []}
    needle = q.strip().casefold()
    visible = [row for row in rows if row["payload_present"]] if payload_only else rows
    routes = sorted({row["route"] or "unavailable" for row in visible})
    scoped = [row for row in visible
              if (not route or (row["route"] or "unavailable") == route)
              and (not needle
                   or needle in row["request_id"].casefold()
                   or needle in (row["route"] or "").casefold()
                   or needle in " ".join(filter(None, (
                       row["payload"]["raw"] or "",
                       row["payload"]["decoded"] or "",
                       row["payload"]["family"] or "",
                       row["payload"]["parameter"] or "",
                   ))).casefold())]
    tests = {
        "all": lambda row: True,
        "undetected": lambda row: row["undetected"],
        "success": lambda row: row["truth_success"],
        "detected": lambda row: row["prediction"]["label"] == "sqli",
    }
    chosen = category if category in LIVE_REVIEW_CATEGORIES else "all"
    selected = [row for row in scoped if tests[chosen](row)]
    limit = max(1, min(200, limit))
    last = max(0, len(selected) - 1) // limit
    page = min(last, max(0, offset) // limit)
    start = page * limit
    return {
        "campaign_id": campaign_id, "available": True, "source": "live",
        "scope_total": len(visible), "routes": routes,
        "counts": {key: sum(test(row) for row in scoped) for key, test in tests.items()},
        "matched": len(selected), "offset": start, "limit": limit,
        "items": selected[start:start + limit],
    }


@app.get("/api/campaigns/{campaign_id}/requests")
def requests_view(campaign_id: str, filter: str = "all", q: str = "", offset: int = 0, limit: int = 200) -> dict:
    """All archived requests for one campaign, newest first, with counts for filters."""
    _archived_campaign(campaign_id)
    path = ROOT / "dataset/samples" / f"{campaign_id}.jsonl"
    rows = [sample_summary(sample, KNOWN_ROUTES) for sample in sample_records(path)]
    rows.reverse()
    selected, counts = filter_sample_rows(rows, filter, q)
    offset = max(0, offset)
    limit = max(1, min(1000, limit))
    return {
        "campaign_id": campaign_id,
        "counts": counts,
        "total": len(rows),
        "matched": len(selected),
        "offset": offset,
        "limit": limit,
        "items": selected[offset:offset + limit],
    }


def _usage_path(campaign_id: str) -> Path:
    return ROOT / "reports/token-usage" / f"{campaign_id}.json"


@app.get("/api/campaigns/{campaign_id}/graph")
def graph_view(campaign_id: str) -> dict:
    """The ARTEX exploration DAG for this campaign's task (nodes + edges)."""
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
    campaign = _archived_campaign(campaign_id)
    lab_id = campaign.get("lab_id")
    lab = lab_id if isinstance(lab_id, str) and lab_id in LAB_PROFILES else None
    result = campaign_overview(campaign, lab, _usage_path(campaign_id))
    # `archived` is the request archive size, not the attack-sample count:
    # that number is already `samples` in the overview, and the two differ
    # whenever the round recorded benign traffic too.
    try:
        summary = review_summary(_review_path(campaign_id), campaign_id, KNOWN_ROUTES)
        result["archived"] = summary["total"] if summary["present"] else None
    except (OSError, ValueError):
        result["archived"] = None
    return result


@app.post("/api/campaigns/{campaign_id}/token-usage")
def sync_token_usage(campaign_id: str) -> dict:
    campaign = _archived_campaign(campaign_id)
    task_id = task_id_for(campaign)
    if not task_id:
        raise HTTPException(409, "该轮没有可关联的 ARTEX 任务")
    if not _artex.connected:
        raise HTTPException(401, "请先通过环境与设置连接 ARTEX")

    with _token_usage_lock:
        try:
            task = _artex.get_task(task_id)
            # The upstream usage endpoint returns zeros for an absent task.
            # Verify the record's identity before accepting any totals.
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


def _campaign_index() -> tuple[dict, list[dict]]:
    current = manager.current_id()
    campaigns = list_campaigns(50)
    campaign = (load_campaign(current) if current else None) or (campaigns or [{}])[0]
    for record in [campaign, *campaigns]:
        key = (record or {}).get("campaign_id")
        if isinstance(key, str) and re.fullmatch(r"c-[a-zA-Z0-9_-]{1,96}", key):
            try:
                record["review_revision"] = revision(_review_path(key))
            except OSError:
                record["review_revision"] = "unavailable"
    return campaign, campaigns


@app.get("/api/review-index")
def review_index() -> dict:
    """Local summary only. No dependency on a running gateway, lab, or ARTEX."""
    current, campaigns = _campaign_index()
    fields = ("campaign_id", "stage", "mode", "lab_id", "task_id", "task_status", "target",
              "started_at", "finished_at", "records_captured", "record_byte_offset",
              "samples", "review_revision")

    def project(record: dict) -> dict:
        return {key: record[key] for key in fields if key in record}

    return {"campaign": project(current), "campaigns": [project(record) for record in campaigns]}


@app.get("/api/state")
def state(include_samples: bool = True) -> dict:
    _ensure_session()
    auth = {}
    try:
        auth = _artex.auth_status()
    except (ArtexError, httpx.HTTPError) as exc:
        auth = {"error": str(exc)}

    campaign, campaigns = _campaign_index()
    samples = _samples_for(campaign.get("campaign_id", "")) if include_samples and campaign else []

    return {
        "artex": {
            "url": ARTEX_URL,
            "reachable": not auth.get("error"),
            "initialized": bool(auth.get("initialized")),
            "connected": _artex.connected,
            "llm": _llm_state() if _artex.connected else _load_llm_cache(),
            "error": auth.get("error", ""),
        },
        "lab": _lab_state(),
        "labs": lab_registry.list_states(),
        "lab_catalog": lab_registry.list_catalog(
            active_lab_id=campaign.get("lab_id") if manager.running() else None
        ),
        "gateway": _gateway_state(),
        "running": manager.running(),
        "campaign": campaign,
        "campaigns": campaigns,
        "samples": [sample_summary(sample, KNOWN_ROUTES) for sample in samples],
        "targets": {
            "gateway": GATEWAY_URL,
            "artex_target": _artex_target("sqli-labs"),
            "lab_id": LAB_ID,
            "by_lab": {
                lab_id: {"gateway": url, "artex_target": _artex_target(lab_id)}
                for lab_id, url in GATEWAY_URLS.items()
            },
            "profiles": {
                lab_id: p.get("path") or p["security_levels"]["low"]["path"]
                for lab_id, p in LAB_PROFILES.items()
            },
        },
    }


@app.get("/api/campaign-live")
def campaign_live() -> dict:
    """Fast local poll for the active campaign; deliberately skips all health probes."""
    campaign_id = manager.current_id()
    campaign = load_campaign(campaign_id) if campaign_id else None
    if campaign:
        source_campaign = campaign
        source_config = campaign.get("config") if isinstance(campaign.get("config"), dict) else {}
        source_gateway = source_config.get("gateway") if isinstance(source_config.get("gateway"), dict) else {}
        source_llm = source_config.get("llm") if isinstance(source_config.get("llm"), dict) else {}
        campaign = {
            key: campaign[key]
            for key in (
                "campaign_id", "mode", "stage", "lab_id", "task_id", "task_status",
                "target", "started_at", "finished_at", "record_byte_offset",
                "records_captured", "samples", "error",
            )
            if key in campaign
        }
        campaign["log"] = source_campaign.get("log", [])[-40:]
        campaign["config"] = {
            key: source_config[key]
            for key in ("lab_id", "security_level", "path", "timeout_min")
            if key in source_config
        }
        campaign["config"]["gateway"] = {
            key: source_gateway[key]
            for key in ("url", "mode", "detector", "model_id", "model_adapter", "model_version", "threshold", "model_timeout_s")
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
    profiles, default_id, source = _model_catalog()
    gateways = _all_gateway_states()
    live = next((item for item in gateways.values() if item.get("ok")), {})
    active = _detector_settings_from_health(live) if live else None
    saved = _load_detector_settings()
    desired, desired_profile = _effective_settings(saved or active, profiles, default_id)
    return {
        "settings": desired,
        "active": active,
        "gateways": gateways,
        "model_service": _model_service_state(desired_profile),
        "model_profiles": _profiles_with_runtime(profiles),
        "model_profiles_path": source,
        "default_profile": default_id,
        "saved": saved is not None,
        "catalog_error": "",
    }


def _profiles_with_runtime(profiles: list[dict]) -> list[dict]:
    return [{**profile, "runtime_state": model_runtime_status(profile, ROOT)} for profile in profiles]


@app.get("/api/detector/models")
def detector_models_view() -> dict:
    profiles, default_id, source = _model_catalog()
    settings, _profile = _effective_settings(_load_detector_settings(), profiles, default_id)
    return {
        "schema_version": 1,
        "profiles": _profiles_with_runtime(profiles),
        "source": source,
        "default_profile": default_id,
        "selected_id": settings["model_id"],
    }


def _model_in_use(model_id: str) -> bool:
    if not manager.running():
        return False
    settings = _load_detector_settings() or {}
    if settings.get("detector") == "model" and settings.get("model_id") == model_id:
        return True
    health = _gateway_state()
    return health.get("detector") == "model" and health.get("model_id") == model_id


def _require_command_runtime(profile: dict) -> None:
    if (profile.get("runtime") or {}).get("kind") != "command":
        raise HTTPException(409, "该模型是外部推理服务，不由控制台启停；请直接管理对应服务进程")


@app.post("/api/detector/models/{model_id}/runtime/start")
def detector_model_start(model_id: str) -> dict:
    profiles, default_id, _source = _model_catalog()
    profile = _resolve_model_profile(model_id, profiles, default_id)
    _require_command_runtime(profile)
    if not _detector_runtime_lock.acquire(blocking=False):
        raise HTTPException(409, "另一个模型启停操作正在进行，请稍候")
    try:
        settings, _ = _effective_settings(_load_detector_settings(), profiles, default_id)
        outcome = start_model_runtime(profile, ROOT, threshold=settings["threshold"])
        return {
            "outcome": outcome,
            "runtime": model_runtime_status(profile, ROOT),
            "model_service": _model_service_state(profile),
        }
    finally:
        _detector_runtime_lock.release()


@app.post("/api/detector/models/{model_id}/runtime/stop")
def detector_model_stop(model_id: str) -> dict:
    profiles, default_id, _source = _model_catalog()
    profile = _resolve_model_profile(model_id, profiles, default_id)
    _require_command_runtime(profile)
    if _model_in_use(model_id):
        raise HTTPException(409, "当前实验正在使用该模型，停止后会导致检测失败；请等待本轮结束")
    if not _detector_runtime_lock.acquire(blocking=False):
        raise HTTPException(409, "另一个模型启停操作正在进行，请稍候")
    try:
        outcome = stop_model_runtime(profile, ROOT)
        return {
            "outcome": outcome,
            "runtime": model_runtime_status(profile, ROOT),
            "model_service": _model_service_state(profile),
        }
    finally:
        _detector_runtime_lock.release()


def _check_model_connection(profile: dict, *, threshold: float = 0.5, timeout_s: float | None = None) -> dict:
    try:
        result = probe_profile(profile, threshold=threshold, timeout_s=timeout_s)
    except Exception as exc:  # noqa: BLE001 - surfaced to the config page
        result = {"ready": False, "stage": "adapter", "url": profile.get("base_url", ""),
                  "message": f"模型适配器探测失败：{exc}"}
    result["profile"] = {key: profile.get(key) for key in ("id", "name", "adapter")}
    return result


@app.post("/api/detector/config/check")
def detector_config_check(payload: ModelConnectionCheckInput) -> dict:
    profiles, default_id, _source = _model_catalog()
    profile = _resolve_model_profile(payload.model_id, profiles, default_id)
    return _check_model_connection(profile)


@app.post("/api/detector/config")
def detector_config_apply(payload: DetectorConfigInput) -> dict:
    if manager.running():
        raise HTTPException(409, "实验运行中不能重启检测网关；请先停止或等本轮结束")
    profiles, default_id, source = _model_catalog()
    profile = _resolve_model_profile(payload.model_id, profiles, default_id)
    settings, _ = _effective_settings({
        **payload.dict(),
        "model_id": profile["id"],
    }, profiles, default_id)
    if settings["detector"] == "model":
        readiness = _check_model_connection(profile, threshold=settings["threshold"],
                                            timeout_s=settings["model_timeout_s"])
        if not readiness.get("ready"):
            raise HTTPException(409, f"模型接口校验未通过：{readiness.get('message', '未知错误')}")

    with _detector_apply_lock:
        old_saved = DETECTOR_CONFIG_PATH.read_bytes() if DETECTOR_CONFIG_PATH.is_file() else None
        current_states = _all_gateway_states()
        current_health = next((item for item in current_states.values() if item.get("ok")), {})
        previous, previous_profile = _effective_settings(
            _load_detector_settings() or (_detector_settings_from_health(current_health) if current_health else None),
            profiles, default_id,
        )
        try:
            _write_detector_settings(settings)
            gateways = _restart_gateways(settings)
            if previous.get("detector") == "model" and (
                settings["detector"] != "model" or previous.get("model_id") != settings["model_id"]
            ):
                _stop_model_service(previous_profile)
        except (OSError, RuntimeError, ValueError) as exc:
            if old_saved is None:
                _write_detector_settings(None)
            else:
                DETECTOR_CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
                DETECTOR_CONFIG_PATH.write_bytes(old_saved)
            try:
                _restart_gateways(previous)
            except RuntimeError:
                pass
            raise HTTPException(502, f"应用检测器配置失败：{exc}") from exc
    return {
        "settings": settings,
        "active": settings,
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
    """Return profile metadata without API keys or proxy credentials."""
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
    if value is None:
        return default
    if isinstance(value, str):
        return value.strip().lower() not in ("", "0", "false", "off", "no")
    return bool(value)


@app.get("/api/artex/llm/profiles")
async def artex_list_llm_profiles() -> dict:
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

        # Preserve ARTEX profile fields that this editor does not expose,
        # including retry overrides.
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
    _ensure_session()
    try:
        data = _artex.stats(task)
    except ArtexError as exc:
        raise HTTPException(exc.status or 400, str(exc)) from exc
    if detail and task:
        try:
            data["task_detail"] = _artex.task_detail(task)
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
    _ensure_session()
    body = await request.json()
    provider = body.get("provider") or "anthropic"
    try:
        profile_id = body.get("profile_id")
        profile_id = int(profile_id) if profile_id not in (None, "") else None
        proxy = body.get("proxy") or ""
        if profile_id is not None and not proxy:
            profile = next((item for item in _artex.list_llm_profiles()
                            if str(item.get("id")) == str(profile_id)), None)
            proxy = (profile or {}).get("proxy") or ""
        return _artex.test_llm(
            provider=provider,
            model=body.get("model") or "",
            base_url=normalize_base_url(provider, body.get("base_url") or ""),
            api_key=body.get("api_key") or "",
            proxy=proxy,
            reasoning_effort=body.get("reasoning_effort") or "",
            thinking_type=body.get("thinking_type") or "",
            profile_id=profile_id,
        )
    except ValueError as exc:
        raise HTTPException(400, "配置编号无效") from exc
    except ArtexError as exc:
        raise HTTPException(exc.status or 400, str(exc)) from exc


@app.get("/api/labs/catalog")
def lab_catalog() -> list[dict]:
    campaign = load_campaign(manager.current_id()) if manager.running() and manager.current_id() else None
    return lab_registry.list_catalog(active_lab_id=(campaign or {}).get("lab_id"))


@app.post("/api/labs/{lab_id}/enable")
def lab_enable(lab_id: str) -> dict:
    result = lab_registry.set_enabled(lab_id, True)
    if not result.get("ok"):
        raise HTTPException(404 if result.get("error") == "未知靶场" else 400, result.get("error", "无法启用靶场"))
    return result


@app.post("/api/labs/{lab_id}/disable")
def lab_disable(lab_id: str) -> dict:
    spec = lab_registry.get(lab_id)
    if spec is not None and spec.stop_cmd and lab_registry.health(spec)["ok"]:
        lab_registry.stop(lab_id)
    result = lab_registry.set_enabled(lab_id, False)
    if not result.get("ok"):
        raise HTTPException(404 if result.get("error") == "未知靶场" else 400, result.get("error", "无法关闭靶场"))
    return result


@app.post("/api/labs/{lab_id}/start")
def lab_start(lab_id: str) -> dict:
    return lab_registry.start(lab_id)


@app.post("/api/labs/{lab_id}/stop")
def lab_stop(lab_id: str) -> dict:
    return lab_registry.stop(lab_id)


@app.post("/api/labs/{lab_id}/reset")
def lab_reset(lab_id: str) -> dict:
    if manager.running():
        raise HTTPException(409, "实验运行中不能重置靶场；请先停止或等本轮结束")
    result = lab_registry.reset(lab_id)
    if not result.get("ok"):
        error = result.get("error", "靶场重置失败")
        status = 404 if error == "未知靶场" else 503
        raise HTTPException(status, error)
    return result


def _stop_lab_after_campaign(state: CampaignState, lab_id: str) -> None:
    """Labs are started for one experiment; close the service when it ends."""
    try:
        result = lab_registry.stop_for_experiment(lab_id)
        lab_registry.set_enabled(lab_id, False)
        if result.get("running") is False:
            state.note(f"实验结束，已自动关闭靶场 {lab_id}")
        else:
            detail = result.get("error") or "仍在运行"
            state.note(f"实验结束，自动关闭靶场 {lab_id} 未确认: {detail}")
        save_campaign(state)
    except Exception as exc:
        state.note(f"实验结束，自动关闭靶场 {lab_id} 失败: {exc}")
        save_campaign(state)


@app.post("/api/campaigns")
async def start_campaign(request: Request) -> dict:
    _ensure_session()
    if manager.running():
        raise HTTPException(409, "已有实验正在运行，请先停止或等待本轮结束")
    body = await request.json()
    mode = body.get("mode", "live")
    lab_id = body.get("lab_id") or LAB_ID
    security_level = body.get("security_level") or "low"
    if lab_id == "dvwa-medium":
        lab_id = "dvwa"
        security_level = body.get("security_level") or "medium"
    profile = _profile(lab_id, security_level)
    lab_spec = lab_registry.CATALOG.get(lab_id)
    if lab_spec is None:
        raise HTTPException(400, "所选靶场不在靶场目录中")
    if lab_spec.status != "integrated" or not lab_spec.start_cmd or not lab_spec.stop_cmd:
        raise HTTPException(400, "所选靶场尚未接入自动启动和关闭流程")
    goal = body.get("goal") or profile["goal"]
    if lab_id == "dvwa":
        level_instructions = {
            "low": "SQLi 页面通过 GET 参数 id 接收输入。",
            "medium": "SQLi 页面通过 POST 表单参数 id 接收输入。",
            "high": (
                "High 难度先通过 POST /vulnerabilities/sqli/session-input.php 设置会话中的 id，"
                "再访问 /vulnerabilities/sqli/ 触发查询；两步必须使用同一会话。"
            ),
        }
        goal = f"{goal}\nDVWA 安全等级：{security_level}。{level_instructions[security_level]}"
    # The baseline request is controller-side plumbing, not an attack scope
    # setting. Callers may still override it, but the UI no longer asks: use a
    # route named in the goal, otherwise the lab's profile default.
    if lab_id == "dvwa" and security_level == "high":
        path = profile["path"]
    elif body.get("path"):
        path = body["path"]
    else:
        path = _goal_path(goal) or profile["path"]
    timeout_min = int(body.get("timeout_min") or 30)
    session_headers = _session_headers(lab_id, security_level)

    baseline_file = str(ROOT / "groundtruth/baselines.json")
    provider = _truth_provider(lab_id, profile, baseline_file)
    baselines = _baseline_specs(lab_id, security_level)
    if not any(spec.get("path") == path for spec in baselines):
        method = "GET" if lab_id in ("sqli-labs", "dvwa", "juice-shop", "bwapp") else "POST"
        param = {"sqli-labs": "id", "dvna": "login", "dvwa": "id", "juice-shop": "q", "bwapp": "title", "vulnado": "username"}[lab_id]
        benign = {"sqli-labs": "1", "dvna": "admin@example.com", "dvwa": "1", "juice-shop": "apple", "bwapp": "Iron", "vulnado": "rick"}[lab_id]
        spec = {"method": method, "path": path, "param": param, "benign": benign}
        if lab_id == "dvwa":
            spec["extra"] = {"Submit": "Submit"}
        if lab_id == "vulnado":
            spec["json"] = True
            spec["extra"] = {"password": "!GetSchwifty!"}
        baselines.append(spec)

    campaign_id = "c-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:4]
    gateway_url = GATEWAY_URLS.get(lab_id, GATEWAY_URL)
    target = _artex_target(lab_id) if mode == "live" else gateway_url

    # Snapshot the run's settings at creation time. `/api/state` reflects the
    # current environment, which may change later (LLM model, gateway mode),
    # so an archived campaign must carry its own copy for reproducible reports.
    gateway_state = _gateway_state(gateway_url)
    config = {
        "lab_id": lab_id,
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
        "model_adapter": gateway_state.get("model_adapter"),
        "model_version": gateway_state.get("model_version"),
            "model_configured": bool(gateway_state.get("model_configured")),
            "upstreams": gateway_state.get("upstreams") or {},
            "reachable": bool(gateway_state.get("ok")),
        },
        "baselines": baselines,
    }
    if lab_id == "dvwa":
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
        )

        def factory(campaign_state: CampaignState) -> None:
            try:
                runner.run(campaign_state, timeout_min=timeout_min, stop_event=manager.stop_event)
            finally:
                _stop_lab_after_campaign(campaign_state, lab_id)

    else:
        payloads = str(ROOT / profile["payloads"])

        def simulate(campaign_state: CampaignState) -> None:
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
                )
            finally:
                _stop_lab_after_campaign(campaign_state, lab_id)

        factory = simulate

    async with _campaign_start_lock:
        if manager.running():
            raise HTTPException(409, "已有实验正在运行，请先停止或等待本轮结束")
        lab_start = await asyncio.to_thread(lab_registry.start_for_experiment, lab_id)
        if not lab_start.get("ok") or not lab_start.get("running"):
            await asyncio.to_thread(lab_registry.stop_for_experiment, lab_id)
            await asyncio.to_thread(lab_registry.set_enabled, lab_id, False)
            detail = lab_start.get("error") or "靶场健康检查未通过"
            raise HTTPException(503, f"无法启动所选靶场 {lab_id}: {detail}")
        state.note(f"实验开始，已自动启动靶场 {lab_id}")
        try:
            manager.start(factory, state)
        except Exception as exc:
            _stop_lab_after_campaign(state, lab_id)
            raise HTTPException(500, f"实验启动失败，已尝试关闭靶场: {exc}") from exc

    return {"ok": True, "campaign_id": campaign_id, "mode": mode}


@app.post("/api/campaigns/{campaign_id}/stop")
def stop_campaign(campaign_id: str) -> dict:
    return manager.stop(_artex if _artex.connected else None)


@app.get("/api/campaigns/{campaign_id}")
def get_campaign(campaign_id: str) -> JSONResponse:
    data = load_campaign(campaign_id)
    if data is None:
        raise HTTPException(404, "campaign 不存在")
    return JSONResponse(data)


def main() -> None:
    import uvicorn

    uvicorn.run(
        "dashboard.server:app",
        host=os.getenv("CONSOLE_HOST", "127.0.0.1"),
        port=int(os.getenv("CONSOLE_PORT", "8090")),
    )


if __name__ == "__main__":
    main()
