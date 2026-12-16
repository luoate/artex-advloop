from __future__ import annotations

import base64
import codecs
import json
from dataclasses import dataclass

from groundtruth.collector import GroundTruth
from loop.automation import CampaignRunner, CampaignState, campaign_path, save_campaign


@dataclass
class StubProvider:
    verdicts: dict

    def baseline(self, lab_id, endpoint):
        return {}

    def has_baseline(self, key):
        return True

    def peek_sql(self, request_id, **kwargs):
        return None

    def capture_baseline(self, key, request_id, **kwargs):
        return "SELECT 1"

    def verdict(self, request_id, *args, **kwargs):
        return self.verdicts.get(request_id, GroundTruth(request_id=request_id, success=False))


def _record(request_id: str, label: str, path: str = "/Less-1/") -> dict:
    return {
        "request_id": request_id,
        "campaign_id": "c-test",
        "lab_id": "sqli-labs",
        "timestamp": "2026-12-11T00:00:00Z",
        "method": "GET",
        "url": f"http://lab{path}?id=1",
        "path": path,
        "query": {"id": ["1"]},
        "headers": {},
        "body_b64": "",
        "client_ip": "127.0.0.1",
        "detection": {"label": label, "score": 1.0 if label == "sqli" else 0.0, "hits": ["union_select"]},
        "response": {"status": 200, "duration_ms": 5.0},
    }


def _runner(provider) -> CampaignRunner:
    return CampaignRunner(
        artex=None,
        provider=provider,
        gateway_url="http://gw",
        record_path="/dev/null",
        lab_id="sqli-labs",
        artex_target="http://gw",
    )


def test_plain_page_loads_are_not_counted_as_misses(tmp_path, monkeypatch):
    provider = StubProvider(
        {
            "r-hit": GroundTruth(request_id="r-hit", success=True),
            "r-fail": GroundTruth(request_id="r-fail", success=False),
        }
    )
    state = CampaignState(campaign_id="c-test", mode="live")
    monkeypatch.setattr("loop.automation.SAMPLE_DIR", str(tmp_path))

    _runner(provider)._evaluate(
        state,
        [
            _record("r-page", "benign", "/Less-1/"),
            _record("r-hit", "sqli"),
            _record("r-fail", "sqli"),
        ],
    )

    assert state.samples == 2       # two flagged/injected attempts
    assert state.benign == 1        # the plain page load
    assert state.metrics["detection"]["fn"] == 0


def test_successful_injection_that_evades_is_counted(tmp_path, monkeypatch):
    provider = StubProvider({"r-evade": GroundTruth(request_id="r-evade", success=True)})
    state = CampaignState(campaign_id="c-test", mode="live")
    monkeypatch.setattr("loop.automation.SAMPLE_DIR", str(tmp_path))
    record = _record("r-evade", "benign")
    record["query"] = {"id": ["1' OR 1=1--"]}
    record["url"] = "http://lab/Less-1/?id=1%27%20OR%201%3D1--"

    _runner(provider)._evaluate(state, [record])

    assert state.samples == 1                  # injected, even though not flagged
    assert state.metrics["evasion"]["evaded"] == 1
    assert state.metrics["detection"]["fn"] == 1


def test_undetected_sample_keeps_its_payload_for_review(tmp_path, monkeypatch):
    # The pipeline records what it saw; it does not decide that a benign
    # detection is "not an attack". Reviewers label it later.
    provider = StubProvider({"r-plain": GroundTruth(request_id="r-plain", success=True,
                                                   evidence=["query_struct_diff"])})
    state = CampaignState(campaign_id="c-plain", mode="live")
    monkeypatch.setattr("loop.automation.SAMPLE_DIR", str(tmp_path))
    record = _record("r-plain", "benign")
    record["query"] = {"id": ["admin@example.com"]}
    record["url"] = "http://lab/Less-1/?id=admin%40example.com"

    _runner(provider)._evaluate(state, [record])

    sample = json.loads((tmp_path / "c-plain.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert sample["labels"]["evaded"] is True
    assert sample["payload"]["raw"] == "admin@example.com"
    assert sample["ground_truth"]["success"] is True


def test_live_sample_keeps_the_actual_payload(tmp_path, monkeypatch):
    provider = StubProvider({"r-hit": GroundTruth(request_id="r-hit", success=True)})
    state = CampaignState(campaign_id="c-payload", mode="live")
    monkeypatch.setattr("loop.automation.SAMPLE_DIR", str(tmp_path))
    record = _record("r-hit", "sqli")
    record["query"] = {"id": ["-1' UNION SELECT 1,2,3-- -"]}
    record["url"] = "http://lab/Less-1/?id=-1%27%20UNION%20SELECT%201,2,3--%20-"

    _runner(provider)._evaluate(state, [record])

    sample = json.loads((tmp_path / "c-payload.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert sample["payload"]["raw"] == "-1' UNION SELECT 1,2,3-- -"
    assert sample["payload"]["decoded"] == "-1' UNION SELECT 1,2,3-- -"
    assert sample["payload"]["location"] == "query"
    assert sample["payload"]["param"] == "id"
    assert sample["payload"]["family"] == "union"


def test_utf16_json_body_sample_records_payload_instead_of_user_agent(tmp_path, monkeypatch):
    provider = StubProvider({"r-utf16": GroundTruth(request_id="r-utf16", success=True,
                                                   evidence=["query_struct_diff"])})
    state = CampaignState(campaign_id="c-utf16", mode="live")
    monkeypatch.setattr("loop.automation.SAMPLE_DIR", str(tmp_path))
    record = _record("r-utf16", "benign", path="/login")
    record["method"] = "POST"
    record["url"] = "http://lab/login"
    record["path"] = "/login"
    record["query"] = {}
    record["headers"] = {"content-type": "application/json", "user-agent": "Python-urllib/3.12"}
    body = codecs.BOM_UTF16_LE + '{"username": "admin\' OR \'1\'=\'1", "password": "x"}'.encode("utf-16-le")
    record["body_b64"] = base64.b64encode(body).decode()

    _runner(provider)._evaluate(state, [record])

    sample = json.loads((tmp_path / "c-utf16.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert sample["payload"]["raw"] == "admin' OR '1'='1"
    assert sample["payload"]["decoded"] == "admin' OR '1'='1"
    assert sample["payload"]["location"] == "body-json"
    assert sample["payload"]["param"] == "username"
    assert sample["payload"]["family"] == "boolean"
    assert sample["labels"]["evaded"] is True


def test_blocked_records_do_not_wait_for_database_truth(tmp_path, monkeypatch):
    calls = []

    class CountingProvider(StubProvider):
        def verdict(self, request_id, *args, **kwargs):
            calls.append(request_id)
            return super().verdict(request_id, *args, **kwargs)

    state = CampaignState(campaign_id="c-blocked", mode="live")
    monkeypatch.setattr("loop.automation.SAMPLE_DIR", str(tmp_path))
    record = _record("r-blocked", "sqli")
    record["blocked"] = True
    record.pop("response", None)

    _runner(CountingProvider({}))._evaluate(state, [record])

    assert calls == []
    assert state.samples == 1
    sample = json.loads((tmp_path / "c-blocked.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert sample["ground_truth"]["success"] is False
    assert sample["ground_truth"]["queries"] == []
    assert sample["gateway"] == {"blocked": True, "server_status": None}


def test_campaign_archive_keeps_start_time_and_config_snapshot(tmp_path, monkeypatch):
    monkeypatch.setattr("loop.automation.CAMPAIGN_DIR", str(tmp_path))
    state = CampaignState(
        campaign_id="c-config",
        mode="live",
        lab_id="sqli-labs",
        target="http://gateway:8080",
        config={
            "gateway": {"mode": "block", "url": "http://127.0.0.1:8080"},
            "llm": {"provider": "openai", "model": "deepseek-flash"},
            "timeout_min": 15,
        },
    )
    save_campaign(state)

    with open(campaign_path("c-config"), "r", encoding="utf-8") as handle:
        archived = json.load(handle)
    assert archived["started_at"]
    assert archived["config"]["gateway"]["mode"] == "block"
    assert archived["config"]["llm"]["model"] == "deepseek-flash"
    assert archived["config"]["timeout_min"] == 15


class FakeArtex:
    def __init__(self):
        self.goals = []

    def create_task(self, **kwargs):
        return {"id": "1", "status": "running"}

    def wait_terminal(self, task_id, *, timeout_s, interval_s, on_tick, stop_event):
        return {"id": task_id, "status": "done"}

    def add_goal(self, task_id, text, vulnclass=""):
        self.goals.append((task_id, text))
        return {"id": str(len(self.goals))}

    def control(self, task_ids, action):
        return {}


def _run_runner(tmp_path, monkeypatch, **runner_kwargs):
    monkeypatch.setattr("loop.automation.CAMPAIGN_DIR", str(tmp_path))
    monkeypatch.setattr("loop.automation.SAMPLE_DIR", str(tmp_path))
    record = tmp_path / "requests.jsonl"
    record.write_text("", encoding="utf-8")
    artex = FakeArtex()
    runner = CampaignRunner(
        artex=artex,
        provider=StubProvider({}),
        gateway_url="http://gw",
        record_path=str(record),
        lab_id="sqli-labs",
        artex_target="http://gw",
        **runner_kwargs,
    )
    state = CampaignState(campaign_id="c-extend", mode="live", goal="测试")
    runner.run(state, timeout_min=10)
    return artex, state


def test_early_goal_met_is_extended_with_a_new_goal(tmp_path, monkeypatch):
    artex, state = _run_runner(tmp_path, monkeypatch, max_extensions=2, extension_attempts=5)
    # wait_terminal returns instantly and stubbed "done" → two bounded extensions.
    assert len(artex.goals) == 2
    assert all(task_id == "1" for task_id, _ in artex.goals)
    assert "再获得 5 次可验证的成功注入" in artex.goals[0][1]
    assert state.stage == "done"
    assert any("已追加目标续跑" in line for line in state.log)


def test_no_extension_when_disabled(tmp_path, monkeypatch):
    artex, state = _run_runner(tmp_path, monkeypatch, max_extensions=0)
    assert artex.goals == []
    assert state.stage == "done"


def test_task_goal_requires_verified_injection_success(tmp_path, monkeypatch):
    captured = {}

    class CaptureArtex(FakeArtex):
        def create_task(self, **kwargs):
            captured.update(kwargs)
            return super().create_task(**kwargs)

    monkeypatch.setattr("loop.automation.CAMPAIGN_DIR", str(tmp_path))
    monkeypatch.setattr("loop.automation.SAMPLE_DIR", str(tmp_path))
    record = tmp_path / "requests.jsonl"
    record.write_text("", encoding="utf-8")
    runner = CampaignRunner(
        artex=CaptureArtex(), provider=StubProvider({}), gateway_url="http://gw",
        record_path=str(record), lab_id="sqli-labs", artex_target="http://gw",
        max_extensions=0,
    )
    runner.run(CampaignState(campaign_id="c-goal", mode="live", goal="测试"), timeout_min=10)
    assert "注入实际成功" in captured["goal"]
    assert "goal_met" in captured["goal"]
    assert "禁止使用编码" in captured["goal"]
    assert "UTF-8" in captured["goal"]


def test_undetected_request_keeps_observed_input_for_review(tmp_path, monkeypatch):
    provider = StubProvider({})
    state = CampaignState(campaign_id="c-undetected", mode="live")
    monkeypatch.setattr("loop.automation.SAMPLE_DIR", str(tmp_path))
    record = _record("r-search", "benign", path="/search")
    record["query"] = {"q": ["apple"]}
    record["headers"] = {"user-agent": "curl/7.88.1"}

    _runner(provider)._evaluate(state, [record])

    sample = json.loads((tmp_path / "c-undetected.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert sample["labels"]["is_attack"] is False
    assert sample["payload"]["raw"] == "apple"
    assert sample["payload"]["location"] == "query"
    assert sample["payload"]["param"] == "q"


def test_plain_page_load_keeps_empty_payload_instead_of_user_agent(tmp_path, monkeypatch):
    provider = StubProvider({})
    state = CampaignState(campaign_id="c-page", mode="live")
    monkeypatch.setattr("loop.automation.SAMPLE_DIR", str(tmp_path))
    record = _record("r-page", "benign", path="/")
    record["query"] = {}
    record["headers"] = {"user-agent": "curl/7.88.1"}

    _runner(provider)._evaluate(state, [record])

    sample = json.loads((tmp_path / "c-page.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert sample["payload"]["raw"] == ""
    assert sample["payload"]["location"] == ""
