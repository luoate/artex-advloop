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
            levels = section.get("security_levels") or {}
            if levels:
                for level, config in levels.items():
                    assert isinstance(config.get("path"), str) and config["path"], (lab_id, attack_type, level)
            else:
                assert isinstance(section.get("path"), str) and section["path"], (lab_id, attack_type)
            flag_targets = section.get("flag_targets")
            assert isinstance(flag_targets, list), (lab_id, attack_type)
            assert all(
                isinstance(target, str) and target in labs.FLAG_TARGET_VALUES
                for target in flag_targets
            ), (lab_id, attack_type, flag_targets)
        if lab_id in ("dvwa", "bwapp"):
            assert manifest.get("default_security_level") == "low"
    assert manifests["dvwa"]["attack_types"]["sqli"]["security_levels"]["high"]["path"] == "/vulnerabilities/sqli/session-input.php"
    assert "high" in manifests["dvwa"].get("level_notes", {})
    assert manifests["bwapp"]["attack_types"]["code_execution"]["security_levels"]["low"]["path"] == "/php_eval.php"
    assert manifests["bwapp"]["attack_types"]["file_inclusion"]["security_levels"]["low"]["path"] == "/rlfi.php"
    assert manifests["vulnerableapp"]["gateway_port"] == 8093
    assert manifests["vulnerableapp"]["attack_types"]["sqli"]["path"] == "/VulnerableApp/UnionBasedSQLInjectionVulnerability/LEVEL_1"
    assert manifests["vulnerableapp"]["attack_types"]["command_injection"]["path"] == "/VulnerableApp/CommandInjection/LEVEL_1"


def test_attack_flag_targets_follow_attack_type():
    """profile.json 的 flag_targets 按攻击类型决定注入落点。"""
    assert labs.attack_flag_targets("dvwa", ["sqli"]) == ["db"]
    assert labs.attack_flag_targets("dvwa", ["command_injection"]) == ["file"]
    assert labs.attack_flag_targets("dvwa", ["sqli", "path_traversal"]) == ["db", "file"]
    assert labs.attack_flag_targets("dvwa", ["xss"]) == []
    assert labs.attack_flag_targets("vulnerableapp", ["sqli"]) == ["db"]
    assert labs.attack_flag_targets("vulnerableapp", ["command_injection", "ssrf"]) == ["file"]
    assert labs.attack_flag_targets("ssti") == ["template"]
    assert labs.attack_flag_targets("dvwa") == ["db", "file"]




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








def test_frontend_reads_api_metadata_instead_of_sqli_fallbacks():
    overview = (ROOT / "dashboard/static/js/views/overview.js").read_text(encoding="utf-8")
    detector = (ROOT / "dashboard/static/js/views/detector.js").read_text(encoding="utf-8")
    review = (ROOT / "dashboard/static/js/views/review.js").read_text(encoding="utf-8")
    html = (ROOT / "dashboard/static/index.html").read_text(encoding="utf-8")
    assert "renderFlagDialogMatrix" in overview and "attack_types:" in overview
    assert 'isRemote ? "sqli"' not in overview
    assert '|| "sqli"' not in overview
    assert "LAB_LABELS" not in overview and "ATTACK_TYPE_LABELS" not in overview
    assert 'labId === "dvwa"' not in overview and 'labId === "bwapp"' not in overview
    assert 'label === "sqli"' not in detector
    assert "const labNames" not in detector
    assert "LOCAL_LAB_IDS" not in review
    assert "isLocalLab" in review
    assert "lab.attack_types" in overview and "target-matrix-row" in overview
    assert ">sqli<" not in html
    assert 'placeholder="sqli,xss"' not in html


def test_new_experiment_bidirectional_lab_attack_type_and_history_column():
    overview = (ROOT / "dashboard/static/js/views/overview.js").read_text(encoding="utf-8")
    html = (ROOT / "dashboard/static/index.html").read_text(encoding="utf-8")
    # 新建实验：多个靶场 × 多个攻击类型的矩阵选择。
    assert "renderFlagDialogMatrix" in overview
    assert "flagDialogTargets" in overview
    assert "labCheck.dataset.lab" in overview
    assert "typeCheck.dataset.labType" in overview
    assert 'class="target-matrix"' in html and 'id="labMatrix"' in html
    # 历史实验表格：保留攻击类型列，并增加实验类型（临时远程 / 本地）显著标识列。
    assert '<th scope="col">攻击类型</th>' in html
    assert '<th scope="col" title="临时远程靶场实验 / 远程靶场实验 / 本地靶场实验">实验类型</th>' in html
    assert 'colspan="14"' in html
    assert 'history-attack-type' in overview and 'attackTypeLabel(c)' in overview
    assert 'history-origin' in overview and 'campaignOrigin(c)' in overview
    assert 'id="originTag"' in html and 'id="reviewOriginTag"' in html
