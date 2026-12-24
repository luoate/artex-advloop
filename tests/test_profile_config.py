"""Phase 3 测试：实验配置数据化、远程能力声明与前端元数据驱动。"""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from fastapi import HTTPException
from fastapi.testclient import TestClient
import pytest

from dashboard import labs, remote_labs, server


ROOT = Path(__file__).resolve().parent.parent


def test_shipped_profiles_declare_runtime_config():
    manifests = labs.load_manifests()
    catalog = json.loads((labs.LABS_ROOT / "catalog.json").read_text(encoding="utf-8"))
    for lab_id, manifest in manifests.items():
        assert manifest.get("attack_types"), lab_id
        if lab_id in catalog["labs"]:
            assert list(manifest["attack_types"]) == catalog["labs"][lab_id]["attack_types"]
        for attack_type, section in manifest["attack_types"].items():
            default = section.get("baseline_default")
            assert isinstance(default, dict), (lab_id, attack_type)
            assert default.get("method") in ("GET", "POST"), (lab_id, attack_type)
            assert isinstance(default.get("param"), str) and default["param"], (lab_id, attack_type)
            assert "benign" in default, (lab_id, attack_type)
            if attack_type != "sqli":
                assert section.get("route_hint"), (lab_id, attack_type)
                assert section.get("success_criterion"), (lab_id, attack_type)
            levels = section.get("security_levels") or {}
            if levels:
                assert section.get("allowed_security_levels") == list(levels), (lab_id, attack_type)
        if lab_id in ("dvwa", "bwapp"):
            assert manifest.get("default_security_level") == "low"
            sqli = manifest["attack_types"]["sqli"]
            assert set(sqli.get("level_instructions") or {}) == {"low", "medium", "high"}
    assert manifests["dvwa"]["attack_types"]["sqli"]["security_levels"]["high"]["prefer_profile_path"] is True
    assert "high" in manifests["dvwa"].get("level_notes", {})


def test_profile_driven_goal_composition_and_baseline_defaults():
    dvwa = server._profile("dvwa", "low", "sqli")
    dvwa_goal = server._compose_goal(dvwa, dvwa["goal"], "dvwa", "low")
    assert "DVWA 安全等级：low。" in dvwa_goal
    assert "/vulnerabilities/sqli_blind/" in dvwa_goal

    bwapp = server._profile("bwapp", "medium", "sqli")
    bwapp_goal = server._compose_goal(bwapp, bwapp["goal"], "bwapp", "medium")
    assert "bWAPP 安全等级：medium。" in bwapp_goal
    assert "addslashes" in bwapp_goal

    xss = server._profile("dvwa", "low", "xss")
    xss_goal = server._compose_goal(xss, xss["goal"], "dvwa", "low")
    assert "入口提示：" in xss_goal and "/vulnerabilities/xss_r/?name=..." in xss_goal
    assert "成功判定：" in xss_goal and "gt_<随机串>" in xss_goal

    spec = server._default_baseline_spec(xss, "/custom", "dvwa", "xss")
    assert spec == {"method": "GET", "param": "name", "benign": "Alice", "path": "/custom"}

    xxe = server._profile("bwapp", "low", "xxe")
    xxe_spec = server._default_baseline_spec(xxe, "/xxe-2.php", "bwapp", "xxe")
    assert xxe_spec["raw_body"].startswith("<reset>") and xxe_spec["param"] == "body-xml"

    csrf = server._profile("dvwa", None, "csrf")
    csrf_spec = server._default_baseline_spec(csrf, "/vulnerabilities/csrf/", "dvwa", "csrf")
    assert csrf_spec["send_param"] is False and csrf_spec["param"] == "password_new"

    with pytest.raises(HTTPException) as exc:
        server._default_baseline_spec({}, "/x", "dvwa", "xss")
    assert exc.value.status_code == 400


def test_list_catalog_exposes_profile_metadata(monkeypatch):
    monkeypatch.setattr(labs, "_catalog_health", lambda specs, force=False: {})
    specs = {item["lab_id"]: item for item in labs.list_catalog()}
    assert specs["dvwa"]["attack_types"][:2] == ["sqli", "xss"]
    assert specs["dvwa"]["security_levels"] == ["low", "medium", "high"]
    assert specs["dvwa"]["default_security_level"] == "low"
    assert "会话输入" in specs["dvwa"]["level_notes"]["high"]
    assert specs["bwapp"]["security_levels"] == ["low", "medium", "high"]
    assert specs["bwapp"]["level_notes"] == {}
    assert specs["sqli-labs"]["security_levels"] == []
    assert specs["sqli-labs"]["default_security_level"] == ""


def test_remote_capabilities_are_declared_and_exposed(monkeypatch):
    monkeypatch.delenv("VULFOCUS_ATTACK_TYPES", raising=False)
    assert remote_labs.capabilities() == {"attack_types": ["sqli"], "modes": ["live"]}
    monkeypatch.setenv("VULFOCUS_ATTACK_TYPES", "sqli,xss,unknown")
    assert remote_labs.capabilities()["attack_types"] == ["sqli"]
    xss_adapter = remote_labs.RemoteAttackAdapter(
        attack_type="xss", categories=("XSS",), goal_template="{scene} XSS",
    )
    monkeypatch.setitem(remote_labs._REMOTE_ADAPTERS, "xss", xss_adapter)
    monkeypatch.setitem(remote_labs.GOAL_TEMPLATES, "xss", xss_adapter.goal_template)
    assert remote_labs.capabilities()["attack_types"] == ["sqli", "xss"]
    monkeypatch.delenv("VULFOCUS_URL", raising=False)
    snap = remote_labs.snapshot()
    assert snap["attack_types"] == ["sqli", "xss"]
    assert snap["modes"] == ["live"]

    monkeypatch.setattr(server, "_ensure_session", lambda: None)
    monkeypatch.setattr(server, "_campaign_index", lambda: ({}, []))
    monkeypatch.setattr(server, "_state_health", lambda force=False: ([], {"ok": True}))
    monkeypatch.setattr(server, "_load_llm_cache", lambda: {})
    monkeypatch.setattr(server, "_artex", SimpleNamespace(connected=False, auth_status=lambda: {}))
    data = TestClient(server.app).get("/api/state").json()
    assert data["remote_labs"]["attack_types"] == ["sqli", "xss"]
    assert data["remote_labs"]["modes"] == ["live"]


def test_start_campaign_local_uses_profile_config(monkeypatch, tmp_path):
    monkeypatch.setattr(server, "ROOT", tmp_path)
    monkeypatch.setattr(server, "_ensure_session", lambda: None)
    monkeypatch.setattr(server, "_session_headers", lambda *args, **kwargs: {})
    monkeypatch.setattr(server, "_gateway_state", lambda url: {"ok": True, "mode": "block", "detector": "rules"})
    monkeypatch.setattr(server, "save_campaign", lambda state: None)
    monkeypatch.setattr(labs, "start_for_experiment", lambda lab_id: {"ok": True, "running": True})
    monkeypatch.setattr(labs, "stop_for_experiment", lambda lab_id: {"ok": True})

    class FakeManager:
        def __init__(self):
            self.state = None
            self.stop_event = None

        def running(self):
            return False

        def start(self, factory, state):
            self.state = state

    fake_manager = FakeManager()
    monkeypatch.setattr(server, "manager", fake_manager)
    response = TestClient(server.app).post("/api/campaigns", json={
        "lab_id": "dvwa", "attack_type": "xss", "security_level": "low",
        "mode": "simulated", "timeout_min": 5,
    })
    assert response.status_code == 200, response.text
    config = fake_manager.state.config
    assert config["attack_type"] == "xss" and config["security_level"] == "low"
    assert config["path"] == "/vulnerabilities/xss_r/"
    assert "入口提示：" in config["goal"] and "成功判定：" in config["goal"]
    assert config["baselines"] == [{
        "method": "GET", "param": "name", "benign": "Alice", "path": "/vulnerabilities/xss_r/",
    }]


def test_remote_campaign_rejects_unsupported_attack_type(monkeypatch):
    monkeypatch.setattr(server, "manager", SimpleNamespace(running=lambda: False))
    monkeypatch.setattr(server, "_ensure_session", lambda: None)
    monkeypatch.delenv("VULFOCUS_ATTACK_TYPES", raising=False)
    monkeypatch.setattr(server.remote_labs, "snapshot", lambda: {
        "configured": True, "ok": True, "error": "",
        "items": [{"id": "demo-1", "runnable": True, "kind": "http"}],
    })
    response = TestClient(server.app).post(
        "/api/campaigns",
        json={"lab_id": "vulfocus:demo-1", "attack_type": "csrf", "mode": "live"},
    )
    assert response.status_code == 400
    assert "远程靶场暂不支持攻击类型: csrf" in response.json()["detail"]


def test_frontend_reads_api_metadata_instead_of_sqli_fallbacks():
    overview = (ROOT / "dashboard/static/js/views/overview.js").read_text(encoding="utf-8")
    detector = (ROOT / "dashboard/static/js/views/detector.js").read_text(encoding="utf-8")
    review = (ROOT / "dashboard/static/js/views/review.js").read_text(encoding="utf-8")
    html = (ROOT / "dashboard/static/index.html").read_text(encoding="utf-8")
    assert "syncRunAttackTypeOptions" in overview and "attack_type:" in overview
    assert 'isRemote ? "sqli"' not in overview
    assert '|| "sqli"' not in overview
    assert "LAB_LABELS" not in overview and "ATTACK_TYPE_LABELS" not in overview
    assert 'labId === "dvwa"' not in overview and 'labId === "bwapp"' not in overview
    assert 'label === "sqli"' not in detector
    assert "const labNames" not in detector
    assert "LOCAL_LAB_IDS" not in review
    assert "isLocalLab" in review
    assert "runDvwaLevel" in overview and "security_levels" in overview
    assert ">sqli<" not in html
    assert 'placeholder="sqli,xss"' not in html


def test_new_experiment_bidirectional_lab_attack_type_and_history_column():
    overview = (ROOT / "dashboard/static/js/views/overview.js").read_text(encoding="utf-8")
    html = (ROOT / "dashboard/static/index.html").read_text(encoding="utf-8")
    # 新建实验：靶场与攻击类型双向联动，均按元数据分组并自动收敛到兼容选项。
    assert "runnableLocalLabs" in overview and "orderedAttackTypeIds" in overview
    assert "syncRunLabOptions(state, attackType" in overview
    assert "preferLab" in overview and "其他靶场" in overview and "其他攻击类型" in overview
    assert 'renderRunControls(stateData(), "lab")' in overview
    assert 'renderRunControls(stateData(), "attack")' in overview
    assert overview.count('$("runLab").addEventListener("change"') == 1
    # 重建下拉选项前必须先保存原选择，避免 replaceChildren 后 select.value 被重置为第一项。
    for function in ("syncRunLabOptions", "syncRunAttackTypeOptions"):
        body = overview.split(f"function {function}(", 1)[1].split("\n}", 1)[0]
        assert body.index("const previous = select.value;") < body.index("select.replaceChildren(fragment);"), function
    # 历史实验表格：增加攻击类型列，单元格复用统一展示名映射。
    assert '<th scope="col">攻击类型</th>' in html
    assert 'colspan="13"' in html
    assert 'history-attack-type' in overview and 'attackTypeLabel(c)' in overview
