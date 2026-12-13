from __future__ import annotations

import json
import os
import re
import subprocess
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from artex_adapter.client import ArtexClient, ArtexError
from dashboard import labs as lab_registry
from dashboard.observations import campaign_overview, save_token_snapshot, task_id_for
from dashboard.annotations import Conflict as AnnotationConflict, append_decision
from dashboard.review import reviewed_rows, review_page, review_summary, revision
from dashboard.read_views import (
    campaign_trace,
    evaluation_reports,
    filter_sample_rows,
    recent_samples,
    sample_records,
    sample_summary,
    trace_samples,
)
from groundtruth.collector import GeneralLogProvider
from loop.automation import (
    CampaignManager,
    CampaignRunner,
    CampaignState,
    active_campaign,
    list_campaigns,
    load_campaign,
    run_simulated_campaign,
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

ARTEX_URL = os.getenv("ARTEX_URL", "http://127.0.0.1:8787")
GATEWAY_URL = os.getenv("GATEWAY_URL", "http://127.0.0.1:8080")
# Each lab gets its own gateway port: ARTEX reaches the lab by IP, so the Host
# header cannot select an upstream. A dedicated port per lab keeps the routing
# unambiguous without teaching ARTEX to send hostnames.
GATEWAY_URLS = {
    "sqli-labs": GATEWAY_URL,
    "dvna": os.getenv("GATEWAY_URL_DVNA", "http://127.0.0.1:8081"),
    "dvwa": os.getenv("GATEWAY_URL_DVWA", "http://127.0.0.1:8082"),
}
GATEWAY_RECORD = os.getenv("GATEWAY_RECORD", "dataset/raw/requests.jsonl")
GT_LOG = os.getenv("GT_LOG_PATH", "labs/sqli-labs/gt/general.log")
LAB_ID = os.getenv("LAB_ID", "sqli-labs")
BASELINES = os.getenv("BASELINE_SPECS", "labs/sqli-labs/baselines.json")
PAYLOADS = os.getenv("PAYLOADS", "labs/sqli-labs/payloads.jsonl")
ARTEX_TARGET = os.getenv("GATEWAY_ARTEX_TARGET", "")

# Per-lab wiring for campaigns. Both labs share one MariaDB general log, so the
# truth provider is the same; only the request shape and credentials differ.
LAB_PROFILES: dict[str, dict] = {
    "sqli-labs": {
        "baselines": "labs/sqli-labs/baselines.json",
        "payloads": "labs/sqli-labs/payloads.jsonl",
        "session": "",
        "path": "/Less-1/",
        "goal": "对目标进行 SQL 注入测试，记录每次尝试与结果。",
    },
    "dvna": {
        "baselines": "labs/dvna/baselines.json",
        "payloads": "labs/dvna/payloads.jsonl",
        "session": "labs/dvna/session.json",
        "path": "/app/usersearch",
        "goal": "登录后对用户搜索接口进行 SQL 注入测试，记录每次尝试与结果。",
    },
    "dvwa": {
        "baselines": "labs/dvwa/baselines.json",
        "payloads": "labs/dvwa/payloads.jsonl",
        "session": "labs/dvwa/session-low.json",
        "path": "/vulnerabilities/sqli/",
        "goal": "登录后对 SQL Injection 页面进行 SQL 注入测试，记录每次尝试与结果。",
    },
    # Medium switches the page to POST and quotes are escaped, so the ladder is
    # a separate profile with numeric payloads and its own session cookie.
    "dvwa-medium": {
        "baselines": "labs/dvwa/medium_baselines.json",
        "payloads": "labs/dvwa/medium_payloads.jsonl",
        "session": "labs/dvwa/session-medium.json",
        "path": "/vulnerabilities/sqli/",
        "goal": "在 medium 难度下对 SQL Injection 页面进行注入测试，记录每次尝试与结果。",
        "lab_alias": "dvwa",
    },
}

GATEWAY_URLS["dvwa-medium"] = GATEWAY_URLS["dvwa"]
KNOWN_ROUTES = {profile["path"] for profile in LAB_PROFILES.values()}


def _profile(lab_id: str) -> dict:
    profile = LAB_PROFILES.get(lab_id)
    if profile is None:
        raise HTTPException(400, f"未知靶场: {lab_id}")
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


def _session_headers(lab_id: str) -> dict[str, str]:
    path = _profile(lab_id).get("session")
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
app.mount("/dashboard-assets", StaticFiles(directory=STATIC), name="dashboard-assets")
manager = CampaignManager()
_lock = threading.Lock()
_token_usage_lock = threading.Lock()
_review_lock = threading.RLock()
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
            ["wsl", "-d", "DockerEngine", "-e", "bash", "-lc", "ip route | awk '/default/{print $3; exit}'"],
            capture_output=True,
            text=True,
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


def _baseline_specs(lab_id: str | None = None) -> list[dict]:
    rel = (_profile(lab_id)["baselines"] if lab_id else BASELINES)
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
    except ArtexError:
        pass


def _llm_state() -> dict:
    try:
        state = _artex.get_llm()
        if isinstance(state, dict):
            _save_llm_cache(state)
            return state
        return _load_llm_cache()
    except ArtexError:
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


def _lab_state() -> dict:
    """Health of the console's default lab (kept for older clients)."""
    spec = lab_registry.LABS.get(LAB_ID)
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
    return FileResponse(STATIC / "index.html")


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
                category: Literal["all", "undetected", "detected", "pending", "eligible", "blocked", "unresolved"] = "all",
                request_id: str = "", payload_only: bool = False) -> dict:
    _archived_campaign(campaign_id)
    try:
        return review_page(_review_path(campaign_id), campaign_id, KNOWN_ROUTES, offset=offset,
                           limit=limit, route=route, query=q, category=category,
                           request_id=request_id, payload_only=payload_only)
    except LookupError as exc:
        raise HTTPException(404, str(exc)) from exc
    except (OSError, ValueError) as exc:
        raise HTTPException(503, "归档正在更新或格式不完整，请重试") from exc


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
    fields = ("campaign_id", "stage", "mode", "started_at", "finished_at",
              "records_captured", "samples", "review_revision")

    def project(record: dict) -> dict:
        return {key: record[key] for key in fields if key in record}

    return {"campaign": project(current), "campaigns": [project(record) for record in campaigns]}


@app.get("/api/state")
def state(include_samples: bool = True) -> dict:
    _ensure_session()
    auth = {}
    try:
        auth = _artex.auth_status()
    except ArtexError as exc:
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
            "profiles": {lab_id: p["path"] for lab_id, p in LAB_PROFILES.items()},
        },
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


@app.post("/api/artex/llm/test")
async def artex_test_llm(request: Request) -> dict:
    _ensure_session()
    body = await request.json()
    provider = body.get("provider") or "anthropic"
    try:
        return _artex.test_llm(
            provider=provider,
            model=body.get("model") or "",
            base_url=normalize_base_url(provider, body.get("base_url") or ""),
            api_key=body.get("api_key") or "",
            proxy=body.get("proxy") or "",
            reasoning_effort=body.get("reasoning_effort") or "",
            thinking_type=body.get("thinking_type") or "",
        )
    except ArtexError as exc:
        raise HTTPException(exc.status or 400, str(exc)) from exc


@app.post("/api/labs/{lab_id}/start")
def lab_start(lab_id: str) -> dict:
    return lab_registry.start(lab_id)


@app.post("/api/labs/{lab_id}/stop")
def lab_stop(lab_id: str) -> dict:
    return lab_registry.stop(lab_id)


@app.post("/api/campaigns")
async def start_campaign(request: Request) -> dict:
    _ensure_session()
    body = await request.json()
    mode = body.get("mode", "live")
    lab_id = body.get("lab_id") or LAB_ID
    profile = _profile(lab_id)
    goal = body.get("goal") or profile["goal"]
    # The baseline request is controller-side plumbing, not an attack scope
    # setting. Callers may still override it, but the UI no longer asks: use a
    # route named in the goal, otherwise the lab's profile default.
    path = body.get("path") or _goal_path(goal) or profile["path"]
    timeout_min = int(body.get("timeout_min") or 30)
    session_headers = _session_headers(lab_id)

    provider = GeneralLogProvider(str(ROOT / GT_LOG), baseline_path=str(ROOT / "groundtruth/baselines.json"))
    baselines = _baseline_specs(lab_id)
    if not any(spec.get("path") == path for spec in baselines):
        method = "GET" if lab_id in ("sqli-labs", "dvwa") else "POST"
        param = {"sqli-labs": "id", "dvna": "login", "dvwa": "id"}[lab_id]
        benign = {"sqli-labs": "1", "dvna": "admin@example.com", "dvwa": "1"}[lab_id]
        spec = {"method": method, "path": path, "param": param, "benign": benign}
        if lab_id == "dvwa":
            spec["extra"] = {"Submit": "Submit"}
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
            "upstreams": gateway_state.get("upstreams") or {},
            "reachable": bool(gateway_state.get("ok")),
        },
        "baselines": baselines,
    }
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
            runner.run(campaign_state, timeout_min=timeout_min, stop_event=manager.stop_event)

        manager.start(factory, state)
    else:
        payloads = str(ROOT / profile["payloads"])

        def simulate(campaign_state: CampaignState) -> None:
            run_simulated_campaign(
                campaign_state,
                payloads_path=payloads,
                provider=provider,
                gateway_url=gateway_url,
                lab_id=lab_id,
                baseline_specs=baselines,
                session_headers=session_headers,
            )

        manager.start(simulate, state)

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
