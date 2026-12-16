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

from artex_adapter.capture import classify_family, extract_payloads
from artex_adapter.client import ArtexClient, ArtexError
from artex_adapter.replay import ReplayHarness
from gateway.detector.rules_v0 import RulesDetector
from gateway.normalize import normalize_request
from groundtruth.collector import GroundTruth, GroundTruthProvider, endpoint_key
from loop.evaluate import binary_metrics, evasion_stats, recall_by_family
from loop.orchestrator import _blocked_response, capture_baseline, evaluate

CAMPAIGN_DIR = "reports/campaigns"
SAMPLE_DIR = "dataset/samples"


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class CampaignState:
    campaign_id: str
    mode: str                      # "live" | "simulated"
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
    payloads: int = 0
    families: dict = field(default_factory=dict)
    metrics: dict = field(default_factory=dict)
    baselines: list = field(default_factory=list)
    config: dict = field(default_factory=dict)
    error: str = ""
    log: list = field(default_factory=list)

    def note(self, message: str) -> None:
        self.log.append(f"{now_iso()} {message}")
        self.log = self.log[-200:]


def campaign_path(campaign_id: str) -> str:
    return os.path.join(CAMPAIGN_DIR, f"{campaign_id}.json")


def save_campaign(state: CampaignState) -> None:
    os.makedirs(CAMPAIGN_DIR, exist_ok=True)
    tmp = campaign_path(state.campaign_id) + ".tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(asdict(state), handle, ensure_ascii=False, indent=2)
    os.replace(tmp, campaign_path(state.campaign_id))


def load_campaign(campaign_id: str) -> dict | None:
    path = campaign_path(campaign_id)
    if not os.path.exists(path):
        return None
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def _campaign_started_at(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            started = json.load(handle).get("started_at")
        if isinstance(started, str) and started:
            return started
    except (OSError, json.JSONDecodeError):
        pass
    return datetime.fromtimestamp(os.path.getmtime(path), timezone.utc).isoformat()


def list_campaigns(limit: int = 20, offset: int = 0) -> list[dict]:
    if not os.path.isdir(CAMPAIGN_DIR):
        return []
    files = [
        os.path.join(CAMPAIGN_DIR, name)
        for name in os.listdir(CAMPAIGN_DIR)
        if name.endswith(".json")
    ]
    # Recency is when the run started, not when its file was last touched:
    # backfilling an old archive must not push it to the top of the console.
    files.sort(key=_campaign_started_at, reverse=True)
    result = []
    start = max(0, offset)
    for path in files[start:start + max(0, limit)]:
        try:
            with open(path, "r", encoding="utf-8") as handle:
                result.append(json.load(handle))
        except (OSError, json.JSONDecodeError):
            continue
    return result


def campaign_file_count() -> int:
    if not os.path.isdir(CAMPAIGN_DIR):
        return 0
    return sum(1 for name in os.listdir(CAMPAIGN_DIR) if name.endswith(".json"))


def active_campaign() -> dict | None:
    for campaign in list_campaigns(limit=5):
        if campaign.get("stage") in ("baseline", "running", "collecting", "evaluating"):
            return campaign
    return None


def count_records(path: str) -> int:
    if not os.path.exists(path):
        return 0
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return sum(1 for line in handle if line.strip())


def read_records_since(path: str, offset: int) -> list[dict]:
    records: list[dict] = []
    if not os.path.exists(path):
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
    lowered = value.lower()
    if "union" in lowered and "select" in lowered:
        return "union"
    if "sleep(" in lowered or "benchmark(" in lowered:
        return "time"
    if any(token in lowered for token in ("extractvalue", "updatexml", "floor(", "count(*)")):
        return "error"
    if ";" in lowered and any(token in lowered for token in ("insert ", "update ", "delete ", "drop ")):
        return "stacked"
    if any(token in lowered for token in (" or ", " and ", "1=1", "'1'='1")):
        return "boolean"
    return "unknown"


def _payload_from_record(record: dict, truth=None) -> dict:
    """Recover the concrete injection string from a live gateway record.

    Gateway records keep the raw query/form/header values. Rebuild the same
    candidates the detector saw and keep the highest-scoring one, so live
    samples show e.g. ``1' OR 1=1`` instead of an empty placeholder.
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
    candidates = [candidate for candidate in normalized.candidates
                  if not (candidate.location == "header" and candidate.name == "cookie")]
    success = bool(getattr(truth, "success", False))
    flagged_request = detection.get("label") == "sqli" or success
    if not flagged_request:
        # Keep the observed parameter value of undetected requests too, so
        # reviewers can inspect them; headers alone (User-Agent etc.) are only
        # shown when the detector flagged that header.
        candidates = [candidate for candidate in candidates if candidate.location != "header"]
    if not candidates:
        return empty

    detector = RulesDetector()
    best = None
    for candidate in candidates:
        result = detector.detect(replace(normalized, candidates=[candidate]))
        rank = (1 if result.label == "sqli" else 0, round(result.score, 4))
        if best is None or rank > best[0]:
            best = (rank, candidate, result)
    if best is None:
        return empty

    (_flagged, _score), candidate, result = best
    family = classify_family(result.hits) if result.hits else _guess_family(candidate.decoded)
    return {
        "raw": candidate.raw,
        "decoded": candidate.decoded,
        "location": candidate.location,
        "param": candidate.name,
        "family": family,
    }


def _sample_from_record(record: dict, truth, provider_key: str) -> dict:
    detection = record.get("detection") or {}
    family = classify_family(detection.get("hits") or [])
    payload = _payload_from_record(record, truth)
    if payload["family"] == "unknown":
        payload["family"] = family
    return {
        "sample_id": "s-" + record.get("request_id", uuid.uuid4().hex[:8]),
        "request_id": record.get("request_id", ""),
        "campaign_id": record.get("campaign_id", ""),
        "lab": record.get("lab_id", ""),
        "source": "live",
        "attack_success": bool(truth.success) if truth is not None else False,
        "request": {
            "method": record.get("method", ""),
            "url": record.get("url", ""),
            "headers": record.get("headers", {}),
        },
        "gateway": {
            "blocked": bool(record.get("blocked")),
            "server_status": (record.get("response") or {}).get("status"),
        },
        "payload": payload,
        "detection": detection,
        "ground_truth": asdict(truth) if truth is not None else {},
        "labels": {
            "is_attack": True,
            "attack_type": "sqli",
            "sqli_family": payload["family"] or family,
            "success": bool(truth.success) if truth is not None else False,
            "evaded": bool(truth and truth.success and detection.get("label") != "sqli"),
        },
    }


PLAIN_VALUE_RE = re.compile(r"^[A-Za-z0-9_.\- ]{0,32}$")


def _plain_values(record: dict) -> bool:
    """True when every parameter value looks like ordinary input.

    A baseline must come from a clean request. If ARTEX's very first hit on an
    endpoint was the injection, adopting it would make every later request look
    injected (or, worse, hide real ones).
    """
    for values in (record.get("query") or {}).values():
        for value in values:
            if not PLAIN_VALUE_RE.match(value):
                return False
    return True


def _suspicious_sql(sql: str) -> bool:
    """Reject a candidate baseline whose SQL already contains injection syntax."""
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


def _write_jsonl(path: str, rows: list[dict]) -> None:
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")


class CampaignRunner:
    """Runs one live campaign: ARTEX task -> gateway records -> truth -> metrics."""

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
        self.artex = artex
        self.provider = provider
        self.gateway_url = gateway_url
        self.record_path = record_path
        self.lab_id = lab_id
        self.artex_target = artex_target
        self.baseline_specs = baseline_specs or []
        self.poll_interval_s = poll_interval_s
        self.session_headers = dict(session_headers or {})
        # ARTEX's planner can call goal_met as soon as it finds one vulnerability,
        # cancelling the workers long before the round covers its scope. Adding a
        # human goal revives a terminal task, so a premature `done` is extended.
        self.max_extensions = max(0, max_extensions)
        self.extension_attempts = max(1, extension_attempts)
        self._task_created_at = 0.0
        self._start_kick_attempted = False

    def run(self, state: CampaignState, *, timeout_min: int = 30, stop_event=None) -> CampaignState:
        try:
            state.stage = "baseline"
            save_campaign(state)
            state.note("采集基线")
            for spec in self.baseline_specs:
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
                )
                state.baselines.append(result)
                state.note(f"基线 {spec['path']}: {result.get('baseline_sql')}")
            save_campaign(state)

            state.record_offset = count_records(self.record_path)
            state.record_byte_offset = os.path.getsize(self.record_path) if os.path.exists(self.record_path) else 0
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

            def on_tick(task_snapshot: dict) -> None:
                state.task_status = task_snapshot.get("status", "")
                # ARTEX occasionally leaves a freshly created task in "created"
                # with no worker (observed after a long idle period). A resume
                # re-runs admission and starts the worker. Only intervene once,
                # and only after a grace period so normal startup is untouched.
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

            deadline = time.monotonic() + timeout_min * 60 + 60
            extensions = 0
            while True:
                final = self.artex.wait_terminal(
                    state.task_id,
                    timeout_s=max(30.0, deadline - time.monotonic()),
                    interval_s=self.poll_interval_s,
                    on_tick=on_tick,
                    stop_event=stop_event,
                )
                state.task_status = final.get("status", "")
                elapsed = time.monotonic() - self._task_created_at
                premature = (
                    state.task_status == "done"
                    and extensions < self.max_extensions
                    and elapsed < timeout_min * 60 * 0.5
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
                    state.note(f"提前结束续跑失败（第 {extensions} 次）: {exc}")
                    state.task_status = previous_status
                    break
                state.note(f"任务提前结束（{int(elapsed)}s），已追加目标续跑（第 {extensions} 次）")
                state.task_status = "running"
                save_campaign(state)
            state.note(f"ARTEX 任务结束: {state.task_status}")

            state.stage = "collecting"
            save_campaign(state)
            records = read_records_since(self.record_path, state.record_offset)
            state.records_captured = len(records)

            state.stage = "evaluating"
            save_campaign(state)
            self._evaluate(state, records)
            state.stage = "done"
        except ArtexError as exc:
            state.error = str(exc)
            state.stage = "failed"
            state.note(f"ARTEX 错误: {exc}")
        except Exception as exc:  # noqa: BLE001 - surface any failure to the UI
            state.error = f"{type(exc).__name__}: {exc}"
            state.stage = "failed"
            state.note(f"错误: {state.error}")
        finally:
            state.finished_at = now_iso()
            save_campaign(state)
        return state

    def _key(self, record: dict) -> str:
        # Endpoint identity must include form/JSON body field names. Keying only
        # on URL query params collapsed every POST body endpoint into `|id`, so
        # a page-load baseline was compared with a search request.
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

    def _evaluate(self, state: CampaignState, records: list[dict]) -> None:
        samples: list[dict] = []
        benign = 0

        # Evaluation starts after the task is terminal, so every query the run
        # produced is already in the general log. Freezing it turns each
        # "wait for this request's row" poll into a dictionary lookup instead
        # of up to 5 seconds per request.
        settle = getattr(self.provider, "settle", None)
        if callable(settle):
            try:
                settle()
            except OSError:
                pass

        # ARTEX wanders through many lessons; baseline only the ones we prepared
        # would leave every other endpoint without a query shape to compare.
        # Lazily adopt the first clean-looking query per endpoint as its baseline.
        for record in records:
            key = self._key(record)
            if self.provider.has_baseline(key):
                continue
            if record.get("blocked") or not _plain_values(record):
                continue
            sqls = self.provider.peek_sql(record.get("request_id", ""))
            if sqls and not any(_suspicious_sql(sql) for sql in sqls):
                self.provider.capture_baseline(
                    key,
                    record.get("request_id", ""),
                    observed_duration_ms=(record.get("response") or {}).get("duration_ms"),
                )

        for record in records:
            detection = record.get("detection") or {}
            key = self._key(record)
            latency = (record.get("response") or {}).get("duration_ms")
            if record.get("blocked") is True:
                # The request never reached the lab, so no SQL can appear in the
                # general log. Waiting the usual 5s per blocked request made a
                # block-mode campaign look stuck at "evaluating" for minutes.
                truth = GroundTruth(request_id=record.get("request_id", ""), success=False)
            else:
                try:
                    truth = self.provider.verdict(
                        record.get("request_id", ""), key=key, observed_duration_ms=latency
                    )
                except Exception:  # noqa: BLE001 - a bad record must not kill the run
                    truth = None
            sample = _sample_from_record(record, truth, key)
            flagged = detection.get("label") == "sqli"
            injected = truth is not None and truth.success
            # A request is an attack attempt if its SQL actually was injected, or
            # if the detector flagged it. Plain page loads (neither) are benign
            # traffic and must not count as misses.
            is_attack = injected or flagged
            if not is_attack:
                benign += 1
            sample["labels"]["is_attack"] = is_attack
            sample["labels"]["success"] = injected
            sample["labels"]["evaded"] = bool(injected and not flagged)
            samples.append(sample)

        state.samples = sum(1 for s in samples if s["labels"]["is_attack"])
        state.benign = benign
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
                # Live traffic has no curated benign corpus, so a detector false
                # positive can appear as an attempt it correctly flagged. Precision
                # here is not comparable to a benchmark run.
                "note": "precision not meaningful on live traffic without a benign set",
            },
        }

        _write_jsonl(os.path.join(SAMPLE_DIR, f"{state.campaign_id}.jsonl"), samples)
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
) -> CampaignState:
    """Replay a fixed payload set through the gateway; used to validate the loop."""
    try:
        state.stage = "baseline"
        save_campaign(state)
        for spec in baseline_specs:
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
            )
            state.baselines.append(result)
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

        state.stage = "evaluating"
        save_campaign(state)
        samples = []
        for sample in replay_samples:
            latency = (sample.response or {}).get("duration_ms")
            key = endpoint_key(lab_id, sample.request.get("method", "GET"), _path_of(sample), [sample.payload.get("param") or "id"])
            row = asdict(sample)
            blocked = _blocked_response(row)
            if blocked:
                # The gateway answered 403; the lab never saw this request.
                truth = GroundTruth(request_id=sample.request_id, success=False)
            else:
                truth = provider.verdict(sample.request_id, key=key, observed_duration_ms=latency)
            row["ground_truth"] = asdict(truth)
            row["gateway"] = {
                "blocked": blocked,
                "server_status": None if blocked else (sample.response or {}).get("status"),
            }
            row["labels"] = {
                "is_attack": True,
                "attack_type": "sqli",
                "sqli_family": sample.payload.get("family", "unknown"),
                "success": truth.success,
                "evaded": truth.success and (sample.detection or {}).get("label") != "sqli",
            }
            samples.append(row)

        families: dict[str, int] = {}
        for sample in samples:
            family = sample["payload"].get("family", "unknown")
            families[family] = families.get(family, 0) + 1
        state.families = families
        state.samples = len(samples)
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
    from urllib.parse import urlparse

    return urlparse(sample.request.get("url", "")).path


class CampaignManager:
    """Owns the single running campaign thread so the dashboard can start/stop."""

    def __init__(self):
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._current: str | None = None
        self._stop = threading.Event()

    def running(self) -> bool:
        with self._lock:
            return self._thread is not None and self._thread.is_alive()

    def current_id(self) -> str | None:
        with self._lock:
            return self._current

    @property
    def stop_event(self) -> threading.Event:
        return self._stop

    def start(self, factory, state: CampaignState) -> CampaignState:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                raise RuntimeError("已有 campaign 在运行")
            self._stop = threading.Event()
            save_campaign(state)
            self._current = state.campaign_id

            def target() -> None:
                factory(state)

            self._thread = threading.Thread(target=target, name=f"campaign-{state.campaign_id}", daemon=True)
            self._thread.start()
        return state

    def stop(self, artex: ArtexClient | None) -> dict:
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
