from __future__ import annotations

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

    _runner(provider)._evaluate(state, [_record("r-evade", "benign")])

    assert state.samples == 1                  # injected, even though not flagged
    assert state.metrics["evasion"]["evaded"] == 1
    assert state.metrics["detection"]["fn"] == 1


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
