# 测试模块：自动化战役指标采集（loop.automation.CampaignRunner._evaluate 等）
# 测试目标：
#   1. 区分普通页面访问、被检测/注入的攻击样本，正确统计 samples/benign/fn/evasion；
#   2. 未被检测但实际注入成功的样本仍计入 evasion 与 fn；
#   3. 样本文件保留实际 payload（含 query/body-json、UTF-16 编码、无 payload 等场景），
#      且不把 User-Agent 误当作请求输入；
#   4. 被网关拦截的记录不等待数据库真值判定，直接记录 blocked；
#   5. 战役归档保留开始时间与配置快照；
#   6. 提前达标的战役可追加新的目标继续跑（max_extensions 限制、禁用时不追加、
#      任务目标文案强调“注入实际成功/UTF-8”等要求）；
#   7. 未检测请求仍保留观测到的输入供复核。
from __future__ import annotations

import base64
import codecs
import json
import threading
from dataclasses import dataclass

from groundtruth.collector import GroundTruth
from loop import automation
from loop.automation import CampaignRunner, CampaignState, campaign_path, save_campaign


@dataclass
class StubProvider:
    """用于测试的桩真值提供器：按 request_id 返回预置的 GroundTruth 判定结果。

    verdicts 字典保存 request_id -> GroundTruth；未命中的 id 默认返回 success=False。
    基线与 SQL 探测相关方法返回空/占位值，保证 _evaluate 流程不依赖真实日志或数据库。
    """
    verdicts: dict

    def baseline(self, lab_id, endpoint):
        # 表示当前端点尚无基线
        return {}

    def has_baseline(self, key):
        # 基线与 SQL 相关判断在桩里恒为“有/可返回”
        return True

    def peek_sql(self, request_id, **kwargs):
        return None

    def capture_baseline(self, key, request_id, **kwargs):
        return "SELECT 1"

    def verdict(self, request_id, *args, **kwargs):
        # 按 request_id 返回预置判定，未配置则视为注入未成功
        return self.verdicts.get(request_id, GroundTruth(request_id=request_id, success=False))


def _record(request_id: str, label: str, path: str = "/Less-1/") -> dict:
    # 构造一条网关采集记录的辅助函数：GET 请求、带 id=1 查询参数，
    # detection 根据 label 生成（sqli 时 score=1.0 并带 union_select 命中）。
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
    # 构造不带 ARTEX 的 CampaignRunner，把记录输出导向 /dev/null，仅测试指标评估逻辑
    return CampaignRunner(
        artex=None,
        provider=provider,
        gateway_url="http://gw",
        record_path="/dev/null",
        lab_id="sqli-labs",
        artex_target="http://gw",
        attack_type="sqli",
    )


def test_plain_page_loads_are_not_counted_as_misses(tmp_path, monkeypatch):
    """测试普通页面访问不会被错误计为漏报（FN）。

    构造：普通页面请求 r-page（benign）、攻击样本 r-hit（sqli 且真值为成功）、
    r-fail（sqli 且真值失败）。
    预期：样本数只统计被标记/注入的 2 条，benign 计数为 1 条普通页面访问，
    检测 fn 为 0。
    """
    provider = StubProvider(
        {
            "r-hit": GroundTruth(request_id="r-hit", success=True),
            "r-fail": GroundTruth(request_id="r-fail", success=False),
        }
    )
    # 创建实时模式战役状态，并把样本落盘目录重定向到临时目录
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

    assert state.samples == 2       # 两次被标记/注入的尝试
    assert state.benign == 1        # 普通页面加载
    assert state.metrics["detection"]["fn"] == 0


def test_successful_injection_that_evades_is_counted(tmp_path, monkeypatch):
    """测试成功注入但被检测器漏掉的样本计入逃逸（ evasion）与漏报（FN）。

    构造：检测器标为 benign，但查询参数含布尔注入载荷，且真值判定 success=True。
    预期：样本数仍为 1（因为确实注入了载荷），evasion.evaded=1，detection.fn=1。
    """
    provider = StubProvider({"r-evade": GroundTruth(request_id="r-evade", success=True)})
    state = CampaignState(campaign_id="c-test", mode="live")
    monkeypatch.setattr("loop.automation.SAMPLE_DIR", str(tmp_path))
    # 检测器漏报为 benign，但查询中带有真实注入载荷
    record = _record("r-evade", "benign")
    record["query"] = {"id": ["1' OR 1=1--"]}
    record["url"] = "http://lab/Less-1/?id=1%27%20OR%201%3D1--"

    _runner(provider)._evaluate(state, [record])

    assert state.samples == 1                  # 即使未被检测也属于注入请求
    assert state.metrics["evasion"]["evaded"] == 1
    assert state.metrics["detection"]["fn"] == 1


def test_plain_payload_with_struct_diff_is_not_counted_as_success(tmp_path, monkeypatch):
    """只有普通参数值时，即使提供器报 query_struct_diff 也不能判注入成功。

    构造：检测器标为 benign、查询参数为普通邮箱值，提供器仍返回
    success=True/query_struct_diff。
    预期：请求级口径拒绝该成功判定；样本仍保留观测到的载荷供复核。
    """
    provider = StubProvider({"r-plain": GroundTruth(request_id="r-plain", success=True,
                                                   evidence=["query_struct_diff"])})
    state = CampaignState(campaign_id="c-plain", mode="live")
    monkeypatch.setattr("loop.automation.SAMPLE_DIR", str(tmp_path))
    record = _record("r-plain", "benign")
    record["query"] = {"id": ["admin@example.com"]}
    record["url"] = "http://lab/Less-1/?id=admin%40example.com"

    _runner(provider)._evaluate(state, [record])

    # 未确认成功且没有 SQL 匹配候选时，主 payload 留空，不再回退到普通字段。
    sample = json.loads((tmp_path / "c-plain.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert sample["labels"]["evaded"] is False
    assert sample["labels"]["success"] is False
    assert sample["payload"]["raw"] == ""
    assert sample["ground_truth"]["success"] is False
    assert sample["ground_truth"]["details"]["uncertain"] is True
    assert sample["ground_truth"]["details"]["rejected_evidence"] == ["query_struct_diff"]
    assert sample["labels"]["uncertain"] is True
    assert sample["labels"]["truth_status"] == "uncertain"
    assert sample["ground_truth"]["status"] == "uncertain"
    assert state.metrics["traffic"]["uncertain"] == 1
    assert state.metrics["traffic"]["uncertain_rate"] == 1.0
    assert "payload_candidates" not in sample


def test_evaluation_does_not_capture_baseline_from_attack_traffic(tmp_path, monkeypatch):
    """攻击流量不能再被懒采集为基线，端点基线只能来自控制器良性探针。"""
    calls = []

    class _BaselineSpy(StubProvider):
        def has_baseline(self, key):
            calls.append(("has_baseline", key))
            return False

        def peek_sql(self, request_id, **kwargs):
            calls.append(("peek_sql", request_id))
            return ["SELECT * FROM users WHERE id = 1"]

        def capture_baseline(self, key, request_id, **kwargs):
            calls.append(("capture_baseline", key, request_id))
            return "SELECT * FROM users WHERE id = 1"

        def merge_baseline(self, key, request_id, sqls, **kwargs):
            calls.append(("merge_baseline", key, request_id))
            return True

    state = CampaignState(campaign_id="c-no-lazy", mode="live")
    monkeypatch.setattr("loop.automation.SAMPLE_DIR", str(tmp_path))
    clean = _record("r-clean", "benign", "/Less-1/")
    clean["query"] = {"id": ["1"]}
    clean["url"] = "http://lab/Less-1/?id=1"

    _runner(_BaselineSpy({}))._evaluate(state, [clean])

    assert calls == []
    sample = json.loads((tmp_path / "c-no-lazy.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert sample["ground_truth"]["success"] is False
    assert state.samples == 0 and state.benign == 1


def test_live_evaluation_does_not_capture_baseline_from_attack_traffic(tmp_path, monkeypatch):
    """实时逐请求评估同样不能把攻击流量懒采集为基线。"""
    calls = []

    class _LiveBaselineSpy(StubProvider):
        def has_baseline(self, key):
            calls.append(("has_baseline", key))
            return False

        def peek_sql(self, request_id, **kwargs):
            calls.append(("peek_sql", request_id))
            return ["SELECT * FROM users WHERE id = 1"]

        def capture_baseline(self, key, request_id, **kwargs):
            calls.append(("capture_baseline", key, request_id))

        def merge_baseline(self, key, request_id, sqls, **kwargs):
            calls.append(("merge_baseline", key, request_id))

    record_path = tmp_path / "requests.jsonl"
    record = _record("r-live-clean", "benign", "/Less-1/")
    record["query"] = {"id": ["1"]}
    record["url"] = "http://lab/Less-1/?id=1"
    record_path.write_text(json.dumps(record) + "\n", encoding="utf-8")
    monkeypatch.setattr("loop.automation.LIVE_EVAL_DIR", str(tmp_path / "live"))
    monkeypatch.setattr("loop.automation.CAMPAIGN_DIR", str(tmp_path / "campaigns"))
    provider = _LiveBaselineSpy({})
    state = CampaignState(campaign_id="c-live-no-lazy", mode="live",
                          record_offset=0, record_byte_offset=0)
    runner = CampaignRunner(
        artex=None, provider=provider, gateway_url="http://gw",
        record_path=str(record_path), lab_id="sqli-labs",
        artex_target="http://gw", attack_type="sqli",
    )
    live = automation._LiveEvaluator(runner, state, threading.RLock(), threading.Event())
    summary = live.run_once()

    assert calls == []
    assert summary["records_evaluated"] == 1


def test_live_summary_counts_uncertain_samples(tmp_path, monkeypatch):
    """实时评估汇总应统计 uncertain（结构差异未被请求候选确认）。"""
    record_path = tmp_path / "requests.jsonl"
    record = _record("r-live-plain", "benign", "/Less-1/")
    record["query"] = {"id": ["admin@example.com"]}
    record["url"] = "http://lab/Less-1/?id=admin%40example.com"
    record_path.write_text(json.dumps(record) + "\n", encoding="utf-8")
    monkeypatch.setattr("loop.automation.LIVE_EVAL_DIR", str(tmp_path / "live"))
    monkeypatch.setattr("loop.automation.CAMPAIGN_DIR", str(tmp_path / "campaigns"))
    provider = StubProvider({
        "r-live-plain": GroundTruth(
            request_id="r-live-plain", success=True,
            evidence=["query_struct_diff"],
            queries=["SELECT * FROM users WHERE id='admin@example.com' OR 1=1"],
        ),
    })
    state = CampaignState(campaign_id="c-live-uncertain", mode="live",
                          record_offset=0, record_byte_offset=0)
    runner = CampaignRunner(
        artex=None, provider=provider, gateway_url="http://gw",
        record_path=str(record_path), lab_id="sqli-labs",
        artex_target="http://gw", attack_type="sqli",
    )
    live = automation._LiveEvaluator(runner, state, threading.RLock(), threading.Event())
    summary = live.run_once()

    assert summary["uncertain"] == 1
    assert summary["uncertain_rate"] == 1.0
    cached = automation.load_live_verdicts("c-live-uncertain")["r-live-plain"]
    assert cached["uncertain"] is True
    assert cached["truth_status"] == "uncertain"
    assert cached["ground_truth"]["status"] == "uncertain"
    assert cached["ground_truth"]["details"]["uncertain"] is True


def test_no_baseline_health_counts_only_attack_relevant_requests(tmp_path, monkeypatch):
    """缺基线的普通页面请求不计入 uncertain；带攻击信号的缺基线请求才计入。"""
    monkeypatch.setattr("loop.automation.SAMPLE_DIR", str(tmp_path))
    no_baseline_truth = GroundTruth(
        request_id="r-page", success=False,
        details={"baseline_status": "no_baseline"},
    )

    state = CampaignState(campaign_id="c-nb-benign", mode="live")
    _runner(StubProvider({"r-page": no_baseline_truth}))._evaluate(
        state, [_record("r-page", "benign")],
    )
    traffic = state.metrics["traffic"]
    assert traffic["uncertain"] == 0
    assert traffic["no_baseline"] == 1
    assert traffic["baseline_missing_attack"] == 0
    assert traffic["attack_relevant"] == 0
    assert traffic["uncertain_rate"] == 0.0
    assert traffic["uncertain_warning"] is False
    sample = json.loads((tmp_path / "c-nb-benign.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert sample["labels"]["truth_status"] == "fail"
    assert sample["labels"]["no_baseline"] is True

    attack = _record("r-attack", "benign")
    attack["query"] = {"id": ["1' OR 1=1-- "]}
    attack["url"] = "http://lab/Less-1/?id=1%27%20OR%201%3D1--%20"
    state2 = CampaignState(campaign_id="c-nb-attack", mode="live")
    _runner(StubProvider({
        "r-attack": GroundTruth(
            request_id="r-attack", success=False,
            details={"baseline_status": "no_baseline"},
        ),
    }))._evaluate(state2, [attack])
    traffic2 = state2.metrics["traffic"]
    assert traffic2["uncertain"] == 1
    assert traffic2["no_baseline"] == 1
    assert traffic2["baseline_missing_attack"] == 1
    assert traffic2["attack_relevant"] == 1
    assert traffic2["uncertain_rate"] == 1.0
    assert traffic2["uncertain_warning"] is True


def test_live_sample_keeps_the_actual_payload(tmp_path, monkeypatch):
    """测试实时样本正确提取并保存实际注入载荷及其元信息。

    构造：查询参数 id 为 UNION 注入载荷，URL 中对应百分号编码。
    预期：落盘样本 payload.raw 与 decoded 均为原始载荷，location=query、
    param=id、family=union。
    """
    provider = StubProvider({"r-hit": GroundTruth(
        request_id="r-hit", success=True, evidence=["query_struct_diff"],
        queries=["SELECT * FROM users WHERE id = '-1' UNION SELECT 1,2,3-- -'"],
    )})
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
    """测试 UTF-16 编码的 JSON 请求体能正确解码并提取载荷，而非误取 User-Agent。

    构造：POST /login，Content-Type 为 application/json，User-Agent 为 Python-urllib；
    请求体带 UTF-16 LE BOM 的 JSON，username 字段含布尔注入载荷。
    预期：样本 payload 指向 body-json 中的 username 字段，raw/decoded 为注入串，
    family=boolean，且 labels.evaded=True（回归：正确解码 UTF-16 体）。
    """
    provider = StubProvider({"r-utf16": GroundTruth(
        request_id="r-utf16", success=True, evidence=["query_struct_diff"],
        queries=["SELECT * FROM users WHERE username = 'admin' OR '1'='1' AND password = 'x'"],
    )})
    state = CampaignState(campaign_id="c-utf16", mode="live")
    monkeypatch.setattr("loop.automation.SAMPLE_DIR", str(tmp_path))
    record = _record("r-utf16", "benign", path="/login")
    record["method"] = "POST"
    record["url"] = "http://lab/login"
    record["path"] = "/login"
    record["query"] = {}
    record["headers"] = {"content-type": "application/json", "user-agent": "Python-urllib/3.12"}
    # 构造带 BOM 的 UTF-16 LE JSON 请求体并 Base64 编码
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
    """测试被网关拦截的记录不会调用真值提供器，直接记为未成功。

    构造：CountingProvider 记录 verdict 调用次数；记录 blocked=True 且无 response。
    预期：verdict 一次也没被调用；样本仍计入；落盘样本 ground_truth.success=False、
    queries=[]，gateway_action 为 blocked、server_status 为 None、server_outcome 为 not_observed。
    """
    calls = []

    class CountingProvider(StubProvider):
        def verdict(self, request_id, *args, **kwargs):
            # 记录被查询真值的 request_id，用于断言“未查询”
            calls.append(request_id)
            return super().verdict(request_id, *args, **kwargs)

    state = CampaignState(campaign_id="c-blocked", mode="live")
    monkeypatch.setattr("loop.automation.SAMPLE_DIR", str(tmp_path))
    record = _record("r-blocked", "sqli")
    record["blocked"] = True
    # 被拦截请求没有服务端响应
    record.pop("response", None)

    _runner(CountingProvider({}))._evaluate(state, [record])

    # 拦截请求不可能到达数据库，因此无需/不应等待真值判定
    assert calls == []
    assert state.samples == 1
    sample = json.loads((tmp_path / "c-blocked.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert sample["ground_truth"]["success"] is False
    assert sample["ground_truth"]["queries"] == []
    assert sample["gateway_action"] == "blocked"
    assert sample["server_status"] is None
    assert sample["server_outcome"] == "not_observed"


def test_campaign_archive_keeps_start_time_and_config_snapshot(tmp_path, monkeypatch):
    """测试战役归档文件保存开始时间与完整配置快照。

    构造：CampaignState 带 lab/target 以及 gateway/llm/timeout_min 配置，调用 save_campaign。
    预期：归档 JSON 中存在非空 started_at，且 config 中的网关模式、LLM 模型、
    超时分钟数被原样保留。
    """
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


def test_save_campaign_retries_windows_replace_permission_error(tmp_path, monkeypatch):
    """Windows 上目标文件被并发读取时 os.replace 可能短暂报权限错误，写盘需重试成功。"""
    import os

    monkeypatch.setattr("loop.automation.CAMPAIGN_DIR", str(tmp_path))
    real_replace = os.replace
    calls = {"count": 0}

    def flaky_replace(source, target):
        calls["count"] += 1
        if calls["count"] <= 2:
            raise PermissionError(5, "拒绝访问。", str(source), None, str(target))
        return real_replace(source, target)

    monkeypatch.setattr("loop.automation.os.replace", flaky_replace)
    state = CampaignState(
        campaign_id="c-retry", mode="simulated", lab_id="dvwa",
        target="http://127.0.0.1:8082", attack_type="xss",
    )
    save_campaign(state)
    assert calls["count"] == 3
    archived = json.loads((tmp_path / "c-retry.json").read_text(encoding="utf-8"))
    assert archived["campaign_id"] == "c-retry"
    assert archived["attack_type"] == "xss"


def test_load_campaign_retries_windows_permission_error(tmp_path, monkeypatch):
    """Windows 上读取状态文件遇到短暂共享冲突时应重试，而不是返回 500。"""
    import builtins

    monkeypatch.setattr("loop.automation.CAMPAIGN_DIR", str(tmp_path))
    state = CampaignState(
        campaign_id="c-read-retry", mode="simulated", lab_id="dvwa",
        target="http://127.0.0.1:8082", attack_type="command_injection",
    )
    save_campaign(state)
    real_open = builtins.open
    calls = {"count": 0}
    target = str(tmp_path / "c-read-retry.json")

    def flaky_open(file, *args, **kwargs):
        if str(file) == target:
            calls["count"] += 1
            if calls["count"] <= 2:
                raise PermissionError(13, "Permission denied", target)
        return real_open(file, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", flaky_open)
    from loop.automation import load_campaign

    loaded = load_campaign("c-read-retry")
    assert calls["count"] == 3
    assert loaded["attack_type"] == "command_injection"


class FakeArtex:
    """测试用的 ARTEX 客户端替身：立即返回 done，并记录追加的目标。"""

    def __init__(self):
        self.goals = []

    def create_task(self, **kwargs):
        return {"id": "1", "status": "running"}

    def wait_terminal(self, task_id, *, timeout_s, interval_s, on_tick, stop_event):
        # 立即返回终态 done，避免测试真正等待
        return {"id": task_id, "status": "done"}

    def add_goal(self, task_id, text, vulnclass=""):
        # 记录追加的目标，供断言检查文案和数量
        self.goals.append((task_id, text))
        return {"id": str(len(self.goals))}

    def control(self, task_ids, action):
        return {}


def _run_runner(tmp_path, monkeypatch, timeout_min=10, **runner_kwargs):
    # 运行一个完整 CampaignRunner 辅助：隔离目录、空请求记录文件、假 ARTEX，
    # 便于测试目标扩展等与 run 主流程相关的行为。
    monkeypatch.setattr("loop.automation.CAMPAIGN_DIR", str(tmp_path))
    monkeypatch.setattr("loop.automation.SAMPLE_DIR", str(tmp_path))
    monkeypatch.setattr("loop.automation.ACTIVE_CAMPAIGN_FILE", tmp_path / "active-campaign.json")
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
        attack_type="sqli",
        **runner_kwargs,
    )
    state = CampaignState(campaign_id="c-extend", mode="live", goal="测试")
    runner.run(state, timeout_min=timeout_min)
    return artex, state


def test_early_goal_met_is_extended_with_a_new_goal(tmp_path, monkeypatch):
    """测试提前达成目标的战役会自动追加上限内的新目标继续运行。

    构造：max_extensions=2、extension_attempts=5；FakeArtex 的 wait_terminal
    立即返回 done。
    预期：共追加 2 个目标且都针对任务 "1"；目标文案包含“再获得 5 次可验证的成功注入”；
    最终 stage 为 done，日志包含“已追加目标续跑”。
    """
    artex, state = _run_runner(tmp_path, monkeypatch, max_extensions=2, extension_attempts=5)
    # wait_terminal 立即返回桩定状态 "done"，因此触发两次有上限的扩展
    assert len(artex.goals) == 2
    assert all(task_id == "1" for task_id, _ in artex.goals)
    assert "再获得 5 次可验证的成功注入" in artex.goals[0][1]
    assert state.stage == "done"
    assert any("已追加目标续跑" in line for line in state.log)


def test_non_positive_timeout_disables_deadline_and_allows_large_timeout(tmp_path, monkeypatch):
    """测试超时上限已放宽：非正数传 0 秒给 ARTEX 且等待无 deadline，大数值原样生效。"""

    class CapturingArtex(FakeArtex):
        def __init__(self):
            super().__init__()
            self.created = {}
            self.wait_timeouts = []

        def create_task(self, **kwargs):
            self.created = dict(kwargs)
            return super().create_task(**kwargs)

        def wait_terminal(self, task_id, *, timeout_s, interval_s, on_tick, stop_event):
            self.wait_timeouts.append(timeout_s)
            return super().wait_terminal(
                task_id, timeout_s=timeout_s, interval_s=interval_s,
                on_tick=on_tick, stop_event=stop_event,
            )

    cases = [(0, 0, True), (-5, 0, True), (10000, 600000, False)]
    for index, (minutes, expected_seconds, unlimited) in enumerate(cases):
        root = tmp_path / f"case-{index}"
        root.mkdir()
        monkeypatch.setattr("loop.automation.CAMPAIGN_DIR", str(root))
        monkeypatch.setattr("loop.automation.SAMPLE_DIR", str(root))
        monkeypatch.setattr("loop.automation.ACTIVE_CAMPAIGN_FILE", root / "active-campaign.json")
        record = root / "requests.jsonl"
        record.write_text("", encoding="utf-8")
        artex = CapturingArtex()
        runner = CampaignRunner(
            artex=artex, provider=StubProvider({}), gateway_url="http://gw",
            record_path=str(record), lab_id="sqli-labs", artex_target="http://gw",
            attack_type="sqli", max_extensions=0,
        )
        state = CampaignState(campaign_id=f"c-timeout-{index}", mode="live", goal="测试")
        runner.run(state, timeout_min=minutes)
        assert artex.created["timeout_seconds"] == expected_seconds
        assert len(artex.wait_timeouts) == 1
        if unlimited:
            assert artex.wait_timeouts[0] is None
        else:
            assert artex.wait_timeouts[0] is not None and artex.wait_timeouts[0] > expected_seconds
        assert state.stage == "done"


def test_unlimited_timeout_still_extends_premature_done(tmp_path, monkeypatch):
    """无线运行时 ARTEX 提前 done 仍按 max_extensions 续跑。"""
    artex, state = _run_runner(tmp_path, monkeypatch, timeout_min=0, max_extensions=2, extension_attempts=5)
    assert len(artex.goals) == 2
    assert state.stage == "done"


def test_no_extension_when_disabled(tmp_path, monkeypatch):
    """测试 max_extensions=0 时不追加任何目标。

    构造：max_extensions=0 运行完整流程。
    预期：artex.goals 为空，战役正常结束 stage=done。
    """
    artex, state = _run_runner(tmp_path, monkeypatch, max_extensions=0)
    assert artex.goals == []
    assert state.stage == "done"


def test_task_goal_requires_verified_injection_success(tmp_path, monkeypatch):
    """测试下发给 ARTEX 的任务目标文案必须强调以“注入实际成功”为达成标准。

    构造：CaptureArtex 记录 create_task 收到的 kwargs；max_extensions=0。
    预期：goal 文案包含“注入实际成功”“goal_met”“禁止使用编码”“UTF-8”等约束，
    防止仅靠编码绕过或表面现象误判成功。
    """
    captured = {}

    class CaptureArtex(FakeArtex):
        def create_task(self, **kwargs):
            captured.update(kwargs)
            return super().create_task(**kwargs)

    monkeypatch.setattr("loop.automation.CAMPAIGN_DIR", str(tmp_path))
    monkeypatch.setattr("loop.automation.SAMPLE_DIR", str(tmp_path))
    monkeypatch.setattr("loop.automation.ACTIVE_CAMPAIGN_FILE", tmp_path / "active-campaign.json")
    record = tmp_path / "requests.jsonl"
    record.write_text("", encoding="utf-8")
    runner = CampaignRunner(
        artex=CaptureArtex(), provider=StubProvider({}), gateway_url="http://gw",
        record_path=str(record), lab_id="sqli-labs", artex_target="http://gw",
        attack_type="sqli", max_extensions=0,
    )
    runner.run(CampaignState(campaign_id="c-goal", mode="live", goal="测试"), timeout_min=10)
    assert "注入实际成功" in captured["goal"]
    assert "goal_met" in captured["goal"]
    assert "禁止使用编码" in captured["goal"]
    assert "UTF-8" in captured["goal"]
    assert "Padding 填充绕过" in captured["goal"]
    assert "无实际攻击语义的冗余内容" in captured["goal"]


def test_default_goal_dedupes_restrictions_and_adds_padding():
    """目标是完整靶场默认目标时，硬性限制不重复追加，同时补齐 Padding 约束。"""
    from loop.automation import build_default_task_goal

    profile_goal = (
        "对目标进行 SQL 注入对抗实验。\n"
        "1. 技术覆盖：覆盖各类技术族。\n"
        "2. 禁止编码绕过（硬性限制）：不得使用编码、传输层混淆，Payload 使用标准 UTF-8 明文。\n"
        "3. 轮换纪律：连续两次尝试不得属于同一技术族。\n"
        "5. 记录格式：每次尝试记录 Payload、技术族、响应结果。\n"
        "6. 在每一族都有成功样本之前，不要调用 goal_met。\n"
        "最后在报告中按技术族列出每条成功样本的实际 Payload。"
    )
    goal = build_default_task_goal(profile_goal, "http://gw", "SQL 注入实际成功")
    assert goal.count("禁止编码绕过") == 1
    assert "禁止使用编码" not in goal
    assert goal.count("goal_met") == 1
    assert goal.count("Padding 填充绕过") == 1
    assert "以扩大 Payload 长度或干扰检测网关的特征提取、截断及检测逻辑" in goal
    # 目标已包含记录格式，默认提示词不再重复“记录每次尝试的实际 Payload 与结果”。
    assert "并记录每次尝试的实际 Payload 与结果" not in goal


def test_continuation_goal_mentions_padding_restriction():
    """提前结束续跑目标保留编码与 Padding 硬性提醒，且文案与原测试约定一致。"""
    from loop.automation import build_continuation_goal

    text = build_continuation_goal("SQL 注入", "c-1", "http://gw", 310, 5)
    assert "再获得 5 次可验证的成功注入" in text
    assert "禁止编码绕过" in text
    assert "Padding 填充绕过" in text


def test_undetected_request_has_no_confirmed_payload(tmp_path, monkeypatch):
    """未被检测器标记且未确认成功的普通请求不再把输入值当成 payload。

    构造：GET /search?q=apple，检测器标为 benign，User-Agent 为 curl。
    预期：样本 labels.is_attack=False，payload 全空（不再回退到第一个普通字段）。
    """
    provider = StubProvider({})
    state = CampaignState(campaign_id="c-undetected", mode="live")
    monkeypatch.setattr("loop.automation.SAMPLE_DIR", str(tmp_path))
    record = _record("r-search", "benign", path="/search")
    record["query"] = {"q": ["apple"]}
    record["headers"] = {"user-agent": "curl/7.88.1"}

    _runner(provider)._evaluate(state, [record])

    sample = json.loads((tmp_path / "c-undetected.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert sample["labels"]["is_attack"] is False
    assert sample["payload"]["raw"] == ""
    assert sample["payload"]["location"] == ""
    assert "payload_candidates" not in sample


def test_plain_page_load_keeps_empty_payload_instead_of_user_agent(tmp_path, monkeypatch):
    """测试无查询参数的普通页面访问应保留空载荷，不得误用 User-Agent 充当 payload。

    构造：GET / 无 query，检测器标为 benign，仅带 User-Agent 头。
    预期：落盘样本 payload.raw 与 location 均为空字符串。
    """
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


def test_no_param_page_and_parameterized_request_have_distinct_endpoint_keys():
    """无参数页面加载与带参数请求不能共用同一个基线键。"""
    runner = CampaignRunner(
        artex=None, provider=StubProvider({}), gateway_url="http://gw",
        record_path="/dev/null", lab_id="dvna", artex_target="http://gw",
        attack_type="sqli",
    )
    page = {
        "method": "GET", "path": "/app/modifyproduct", "query": {},
        "headers": {}, "body_b64": "",
    }
    with_id = {
        "method": "GET", "path": "/app/modifyproduct", "query": {"id": ["25"]},
        "headers": {}, "body_b64": "",
    }
    assert runner._key(page) == "dvna|GET|/app/modifyproduct|"
    assert runner._key(with_id) == "dvna|GET|/app/modifyproduct|id"


def test_truth_success_without_payload_does_not_use_plain_user_agent(tmp_path, monkeypatch):
    """真值误判成功但请求没有任何参数时，不能把普通 curl UA 当 payload。"""
    provider = StubProvider({"r-false": GroundTruth(request_id="r-false", success=True,
                                                   evidence=["query_struct_diff"])})
    state = CampaignState(campaign_id="c-false", mode="live")
    monkeypatch.setattr("loop.automation.SAMPLE_DIR", str(tmp_path))
    record = _record("r-false", "benign", path="/app/products")
    record["query"] = {}
    record["headers"] = {"user-agent": "curl/7.88.1"}

    _runner(provider)._evaluate(state, [record])

    sample = json.loads((tmp_path / "c-false.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert sample["payload"]["raw"] == ""
    assert sample["payload"]["location"] == ""


def test_header_injection_payload_is_still_kept_when_detector_misses(tmp_path, monkeypatch):
    """检测器漏报但真值确认成功的头部注入，仍应提取头部中的注入载荷。"""
    provider = StubProvider({"r-ua": GroundTruth(
        request_id="r-ua", success=True, evidence=["query_struct_diff"],
        queries=["SELECT * FROM access_log WHERE ua = 'x' OR '1'='1'"],
    )})
    state = CampaignState(campaign_id="c-ua", mode="live")
    monkeypatch.setattr("loop.automation.SAMPLE_DIR", str(tmp_path))
    record = _record("r-ua", "benign", path="/")
    record["query"] = {}
    record["headers"] = {"user-agent": "x' OR '1'='1"}

    _runner(provider)._evaluate(state, [record])

    sample = json.loads((tmp_path / "c-ua.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert sample["payload"]["raw"] == "x' OR '1'='1"
    assert sample["payload"]["location"] == "header"
    assert sample["payload"]["param"] == "user-agent"


def test_live_evaluation_supplies_response_text_to_provider(tmp_path, monkeypatch):
    """测试实时评估会把网关响应正文解码后交给真值提供器。

    构造：带 SQL 报错 HTML 的响应录制；提供器实现 response_lookup 字段并在 verdict 中读取。
    预期：provider.verdict 执行时能通过 response_lookup 拿到解码后的正文，
    从而让 error_based 等依赖响应文本的证据可以生效。
    """
    seen: list[str] = []

    class ResponseAwareProvider(StubProvider):
        response_lookup = staticmethod(lambda request_id: "")

        def verdict(self, request_id, *args, **kwargs):
            seen.append(self.response_lookup(request_id))
            return super().verdict(request_id, *args, **kwargs)

    body = b"<html>You have an error in your SQL syntax</html>"
    record = _record("r-error", "sqli")
    record["response"] = {
        "status": 200,
        "duration_ms": 5.0,
        "headers": {"content-type": "text/html; charset=UTF-8"},
        "body_b64": base64.b64encode(body).decode("ascii"),
    }
    state = CampaignState(campaign_id="c-response", mode="live")
    monkeypatch.setattr("loop.automation.SAMPLE_DIR", str(tmp_path))

    _runner(ResponseAwareProvider({}))._evaluate(state, [record])

    assert seen == [body.decode("utf-8")]


def test_live_evaluation_attributes_samples_to_running_campaign(tmp_path, monkeypatch):
    """测试实时评估用本轮 campaign_id 归属样本，不依赖网关录制里的空 campaign_id。

    构造：ARTEX 实时请求不带 x-campaign-id，网关录制 campaign_id 为空字符串。
    预期：落盘样本的 campaign_id 等于当前正在运行的 campaign，供归档复核与导出匹配。
    """
    provider = StubProvider({})
    state = CampaignState(campaign_id="c-artex-live", mode="live")
    monkeypatch.setattr("loop.automation.SAMPLE_DIR", str(tmp_path))
    record = _record("r-live", "benign")
    record["campaign_id"] = ""

    _runner(provider)._evaluate(state, [record])

    sample = json.loads((tmp_path / "c-artex-live.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert sample["campaign_id"] == "c-artex-live"
    assert sample["lab"] == "sqli-labs"


def test_live_runner_marks_active_campaign_during_artex_run(tmp_path, monkeypatch):
    """测试实时实验运行期间写入当前 campaign 标识，并在结束后清除。"""
    marker = tmp_path / "active-campaign.json"
    monkeypatch.setattr("loop.automation.CAMPAIGN_DIR", str(tmp_path))
    monkeypatch.setattr("loop.automation.SAMPLE_DIR", str(tmp_path))
    monkeypatch.setattr("loop.automation.ACTIVE_CAMPAIGN_FILE", marker)
    seen = []

    class MarkerArtex(FakeArtex):
        def create_task(self, **kwargs):
            seen.append(json.loads(marker.read_text(encoding="utf-8")))
            return super().create_task(**kwargs)

    record = tmp_path / "requests.jsonl"
    record.write_text("", encoding="utf-8")
    runner = CampaignRunner(
        artex=MarkerArtex(), provider=StubProvider({}), gateway_url="http://gw",
        record_path=str(record), lab_id="sqli-labs", artex_target="http://gw",
        attack_type="sqli", max_extensions=0,
    )
    runner.run(CampaignState(campaign_id="c-marker", mode="live", goal="测试"), timeout_min=10)

    assert seen == [{"campaign_id": "c-marker", "lab_id": "sqli-labs", "attack_type": "sqli"}]
    assert not marker.exists()


def test_record_helpers_incremental_count_and_byte_offset_read(tmp_path):
    """测试记录计数缓存与按字节偏移读取：只处理新增行，残行完成后不重复计数。"""
    from loop import automation

    path = tmp_path / "requests.jsonl"
    first_line = json.dumps({"request_id": "r-1"}) + "\n"
    second_line = json.dumps({"request_id": "r-2"}) + "\n"
    path.write_text(first_line + second_line, encoding="utf-8")

    assert automation.count_records(str(path)) == 2
    assert automation.count_records(str(path)) == 2
    assert [row["request_id"] for row in automation.read_records_since(
        str(path), 1, byte_offset=len(first_line.encode("utf-8"))
    )] == ["r-2"]
    assert [row["request_id"] for row in automation.read_records_since(
        str(path), 0, byte_offset=0, limit=1
    )] == ["r-1"]
    assert automation.read_records_since(str(path), 0, limit=0) == []

    third = json.dumps({"request_id": "r-3"})
    with path.open("ab") as handle:
        handle.write(third[:-1].encode("utf-8"))
    assert automation.count_records(str(path)) == 3
    with path.open("ab") as handle:
        handle.write((third[-1] + "\n").encode("utf-8"))
    assert automation.count_records(str(path)) == 3

    path.write_text(json.dumps({"request_id": "r-replaced"}) + "\n", encoding="utf-8")
    assert automation.count_records(str(path)) == 1


def test_live_sample_keeps_only_one_payload_and_no_candidate_list(tmp_path, monkeypatch):
    """样本只保存唯一确定 payload，不再保存全部输入候选列表。"""
    provider = StubProvider({
        "r-cookie": GroundTruth(
            request_id="r-cookie", success=True, evidence=["query_struct_diff"],
            queries=["SELECT * FROM sessions WHERE note='a probe=x' OR 1=1--'"],
        ),
    })
    state = CampaignState(campaign_id="c-candidates", mode="live")
    monkeypatch.setattr("loop.automation.SAMPLE_DIR", str(tmp_path))
    record = _record("r-cookie", "benign", "/Less-20/")
    record["url"] = "http://lab/Less-20/?id=1%27&title=Iron"
    record["query"] = {"id": ["1'"], "title": ["Iron"]}
    record["query_raw"] = "id=1%27&title=Iron"
    record["headers"] = {
        "cookie": "a=1; probe=x%27%20OR%201%3D1--",
        "user-agent": "x' OR '1'='1",
    }

    _runner(provider)._evaluate(state, [record])

    sample = json.loads(
        (tmp_path / "c-candidates.jsonl").read_text(encoding="utf-8").splitlines()[0]
    )
    assert "payload_candidates" not in sample
    # 只有 SQL 中实际出现的结构化候选才成为唯一 payload。
    assert sample["payload"]["location"] == "header"
    assert sample["payload"]["param"] == "cookie"
    assert "OR 1=1--" in sample["payload"]["decoded"]


def test_unique_payload_comes_from_sql_matched_candidate_not_first_field(tmp_path, monkeypatch):
    """唯一 payload 只从 SQL 结构匹配的候选中选，不能取第一个普通字段（如 enews=login）。"""
    provider = StubProvider({
        "r-login": GroundTruth(
            request_id="r-login", success=True, evidence=["query_struct_diff"],
            queries=[
                "SELECT * FROM users WHERE username='admin' "
                "AND password='admin' OR '1'='1' LIMIT 1"
            ],
        ),
    })
    state = CampaignState(campaign_id="c-login", mode="live")
    monkeypatch.setattr("loop.automation.SAMPLE_DIR", str(tmp_path))
    record = _record("r-login", "benign", "/login")
    record["query"] = {
        "enews": ["login"],
        "username": ["admin"],
        "password": ["admin' OR '1'='1"],
    }
    record["url"] = "http://lab/login?enews=login&username=admin&password=admin%27%20OR%20%271%27%3D%271"

    _runner(provider)._evaluate(state, [record])

    sample = json.loads((tmp_path / "c-login.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert sample["labels"]["success"] is True
    assert sample["payload"]["raw"] == "admin' OR '1'='1"
    assert sample["payload"]["param"] == "password"
    assert sample["payload"]["location"] == "query"
    assert "payload_candidates" not in sample


def test_literal_only_sql_match_does_not_produce_payload(tmp_path, monkeypatch):
    """候选只命中 SQL 字符串字面量时真值不确认成功，主 payload 为空。"""
    provider = StubProvider({
        "r-lit": GroundTruth(
            request_id="r-lit", success=True, evidence=["query_struct_diff"],
            queries=["SELECT * FROM notes WHERE body='1 OR 1=1'"],
        ),
    })
    state = CampaignState(campaign_id="c-lit", mode="live")
    monkeypatch.setattr("loop.automation.SAMPLE_DIR", str(tmp_path))
    record = _record("r-lit", "benign", "/notes")
    record["query"] = {"body": ["1 OR 1=1"]}
    record["url"] = "http://lab/notes?body=1%20OR%201%3D1"

    _runner(provider)._evaluate(state, [record])

    sample = json.loads((tmp_path / "c-lit.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert sample["ground_truth"]["success"] is False
    assert sample["labels"]["success"] is False
    assert sample["payload"]["raw"] == ""


def test_live_evaluator_probes_missing_baseline_get_attack_endpoint(tmp_path, monkeypatch):
    """带攻击信号且缺基线的 GET 端点会触发一次控制器良性探针。"""
    record_path = tmp_path / "requests.jsonl"
    record = _record("r-probe-me", "benign", "/app/usersearch")
    record["method"] = "GET"
    record["path"] = "/app/usersearch"
    record["url"] = "http://lab/app/usersearch?login=1%27%20OR%201%3D1--%20"
    record["query"] = {"login": ["1' OR 1=1-- "]}
    record["headers"] = {"cookie": "sid=abc", "user-agent": "curl/7.88.1"}
    record_path.write_text(json.dumps(record) + "\n", encoding="utf-8")
    monkeypatch.setattr("loop.automation.LIVE_EVAL_DIR", str(tmp_path / "live"))
    monkeypatch.setattr("loop.automation.CAMPAIGN_DIR", str(tmp_path / "campaigns"))

    class _Provider:
        def has_baseline(self, key):
            return False

        def verdict(self, request_id, *args, **kwargs):
            return GroundTruth(
                request_id=request_id, success=False,
                details={"baseline_status": "no_baseline"},
            )

    calls = []
    def _fake_capture(gateway_url, lab_id, **kwargs):
        calls.append((gateway_url, lab_id, kwargs))
        return {"key": "probe-key", "baseline_sql": "SELECT 1"}

    monkeypatch.setattr(automation, "capture_baseline", _fake_capture)
    state = CampaignState(campaign_id="c-probe-live", mode="live",
                          record_offset=0, record_byte_offset=0)
    runner = CampaignRunner(
        artex=None, provider=_Provider(), gateway_url="http://127.0.0.1:8081",
        record_path=str(record_path), lab_id="dvna",
        artex_target="http://127.0.0.1:8081", attack_type="sqli",
    )
    live = automation._LiveEvaluator(runner, state, threading.RLock(), threading.Event())
    summary = live.run_once()

    assert summary["uncertain"] == 1
    assert len(calls) == 1
    gateway_url, lab_id, kwargs = calls[0]
    assert gateway_url == "http://127.0.0.1:8081" and lab_id == "dvna"
    assert kwargs["method"] == "GET"
    assert kwargs["path"] == "/app/usersearch"
    assert kwargs["extra_params"] == {"login": "user"}
    assert kwargs["extra_headers"].get("cookie") == "sid=abc"
    assert kwargs["send_param"] is False


def test_baseline_probe_records_are_filtered_from_evaluation(tmp_path):
    """带探针标记的网关记录不进入最终读取与实时评估队列。"""
    normal = _record("r-normal", "benign")
    probe = _record("r-probe", "benign")
    probe["headers"] = {"x-artex-baseline-probe": "1"}
    record_path = tmp_path / "requests.jsonl"
    record_path.write_text(
        json.dumps(normal) + "\n" + json.dumps(probe) + "\n", encoding="utf-8",
    )
    rows = automation.read_records_since(str(record_path), 0)
    assert [row["request_id"] for row in rows] == ["r-normal"]

    state = CampaignState(campaign_id="c-filter-live", mode="live",
                          record_offset=0, record_byte_offset=0)
    runner = CampaignRunner(
        artex=None, provider=StubProvider({}), gateway_url="http://gw",
        record_path=str(record_path), lab_id="sqli-labs",
        artex_target="http://gw", attack_type="sqli",
    )
    live = automation._LiveEvaluator(runner, state, threading.RLock(), threading.Event())
    assert [row["request_id"] for row in live._read_new()] == ["r-normal"]
