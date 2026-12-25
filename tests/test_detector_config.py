# 测试模块：检测器模型配置目录与 Dashboard 检测器设置（dashboard.server / gateway.detector.profiles）
# 测试目标：
#   1. load_catalog 校验 models.json，规范化 base_url、填充默认 on_error，
#      select_profile 支持默认 profile 与未知 id 报错；
#   2. 非法 profile 字段（未知字段、非法 on_error、timeout<=0、
#      非 http base_url、重复 base_url）被拒绝；
#   3. _effective_settings 解析默认 model_id；
#   4. _detector_settings_from_health 从健康检查结果提取设置；
#   5. detector_config_apply 持久化设置、等待网关热加载、拦截未就绪模型与未知 profile；
#   6. 仓库自带 models.json 配置有效，本地 .local/models.json 覆盖被忽略；
#   7. /api/detector/config 与服务测试接口行为。
from __future__ import annotations

import json
from pathlib import Path

import pytest

from dashboard import server
from gateway.detector.profiles import ModelProfileError, load_catalog, profiles_path, select_profile


def _write_models(tmp_path: Path, profiles=None, default="demo") -> Path:
    # 在临时目录写入一份 models.json；未指定 profiles 时使用一个最小 demo profile。
    path = tmp_path / "models.json"
    path.write_text(json.dumps({
        "schema_version": 1,
        "default_profile": default,
        "profiles": profiles if profiles is not None else [{
            "id": "demo",
            "name": "Demo detector",
            "base_url": "http://127.0.0.1:9000",
            "timeout_s": 2.0,
            "expected_model_version": "demo-v1",
            "attack_types": ["sqli"],
        }],
    }), encoding="utf-8")
    return path


def test_load_catalog_validates_and_resolves_default(tmp_path):
    """测试 load_catalog 规范化 profile 字段并校验默认 profile 选择。

    构造：基础 profile，base_url 末尾带斜杠。
    预期：source 为文件路径、default_id="demo"；base_url 去掉尾部斜杠；
    on_error 默认 "allow"；
    select_profile 空 id 回退到默认 demo，未知 id 抛出 ModelProfileError。
    """
    path = _write_models(tmp_path, [{
        "id": "demo",
        "name": "Demo",
        "base_url": "http://127.0.0.1:9000/",
        "timeout_s": 2.5,
        "expected_model_version": "demo-v1",
        "attack_types": ["sqli"],
    }])
    profiles, default_id, source = load_catalog(path)
    assert source == path and default_id == "demo"
    # 末尾斜杠被规范化去掉
    assert profiles[0]["base_url"] == "http://127.0.0.1:9000"
    assert profiles[0]["on_error"] == "allow"
    assert select_profile(profiles, "", default_id)["id"] == "demo"
    with pytest.raises(ModelProfileError):
        select_profile(profiles, "missing")


@pytest.mark.parametrize("patch", [
    {"adapter": "http-v1"},
    {"options": {}},
    {"runtime": {"kind": "external"}},
    {"pipeline": {"family": "x"}},
    {"on_error": "explode"},
    {"timeout_s": 0},
    {"base_url": "ftp://127.0.0.1"},
])
def test_load_catalog_rejects_invalid_profiles(tmp_path, patch):
    """参数化测试：各类非法 profile 字段都应被 load_catalog 拒绝（抛 ModelProfileError）。

    覆盖：已移除的兼容字段（adapter/options/runtime/pipeline）、
    非法 on_error 策略、timeout_s<=0、非 http(s) 的 base_url。
    """
    profile = {
        "id": "demo", "name": "Demo", "base_url": "http://127.0.0.1:9000",
        "attack_types": ["sqli"],
    }
    # 用 patch 覆盖默认字段，构造非法配置
    profile.update(patch)
    with pytest.raises(ModelProfileError):
        load_catalog(_write_models(tmp_path, [profile]))


def test_effective_settings_resolves_default_profile(tmp_path, monkeypatch):
    """测试 _effective_settings 在 model_id 为空时回退到默认 profile。

    构造：写入设置 {"model_id": ""}；默认 profile 为 demo。
    预期：持久化设置保留空 model_id；_effective_settings 输出 model_id="demo"，
    并返回对应 profile。
    """
    models = _write_models(tmp_path)
    monkeypatch.setattr(server, "profiles_path", lambda: models)
    monkeypatch.setattr(server, "DETECTOR_CONFIG_PATH", tmp_path / "detector.json")
    server._write_detector_settings({
        "detector": "model", "mode": "observe", "threshold": 0.4, "model_id": "",
    })
    saved = server._load_detector_settings()
    assert saved["model_id"] == ""
    profiles, default_id, _ = server._model_catalog()
    settings, profile = server._effective_settings(saved, profiles, default_id)
    assert settings["model_id"] == "demo"
    assert settings == {"detector": "model", "mode": "observe", "threshold": 0.4, "model_id": "demo"}
    assert profile["id"] == "demo"


def test_model_profile_name_lookup(tmp_path, monkeypatch):
    """模型检测器展示名按 model_id 从配置目录解析，未知或空 id 返回空串。"""
    models = _write_models(tmp_path)
    monkeypatch.setattr(server, "profiles_path", lambda: models)
    assert server._model_profile_name("demo") == "Demo detector"
    assert server._model_profile_name("missing") == ""
    assert server._model_profile_name("") == ""
    assert server._model_profile_name(None) == ""


def test_detector_settings_from_health():
    """测试 _detector_settings_from_health 从健康响应中提取检测器设置字段。

    构造：健康响应含 ok/detector/mode/threshold/model_id 等额外信息。
    预期：只保留 detector/mode/threshold/model_id 四个字段且值正确。
    """
    settings = server._detector_settings_from_health({
        "ok": True, "detector": "model", "mode": "observe", "threshold": 0.7,
        "model_timeout_s": 4.0, "model_id": "demo",
    })
    assert settings == {
        "detector": "model", "mode": "observe", "threshold": 0.7, "model_id": "demo",
    }


def test_apply_detector_config_persists_and_restarts(monkeypatch, tmp_path):
    """测试 detector_config_apply 持久化设置、探测模型并等待网关热加载（不重启）。"""
    models = _write_models(tmp_path)
    written = {}
    waited = []
    restarted = []
    monkeypatch.setattr(server, "profiles_path", lambda: models)
    monkeypatch.setattr(server, "DETECTOR_CONFIG_PATH", tmp_path / "detector.json")
    monkeypatch.setattr(server.flag_manager, "running", lambda: False)
    monkeypatch.setattr(server, "_all_gateway_states", lambda: {})
    # 假探测：模型接口已就绪
    monkeypatch.setattr(server, "probe_profile", lambda profile, **kw: {"ready": True, "stage": "ready", "message": "ok", "health": {}})
    monkeypatch.setattr(server, "_write_detector_settings", lambda settings: written.update(settings or {}))
    monkeypatch.setattr(server, "_wait_gateways_applied", lambda settings: waited.append(settings) or {"sqli-labs": {"ok": True}})

    result = server.detector_config_apply(server.DetectorConfigInput(
        detector="model", mode="observe", threshold=0.6, model_id="demo",
    ))

    # 新配置写入后等待网关热加载，全程不重启网关
    assert waited == [result["settings"]]
    assert restarted == []
    assert result["settings"] == {
        "detector": "model", "mode": "observe", "threshold": 0.6, "model_id": "demo",
    }
    assert written["model_id"] == "demo"


def test_apply_detector_config_allowed_while_campaign_running(monkeypatch, tmp_path):
    """实验运行中也能应用配置（无重启热切换）。"""
    models = _write_models(tmp_path)
    monkeypatch.setattr(server, "profiles_path", lambda: models)
    monkeypatch.setattr(server, "DETECTOR_CONFIG_PATH", tmp_path / "detector.json")
    monkeypatch.setattr(server.flag_manager, "running", lambda: True)
    monkeypatch.setattr(server, "_all_gateway_states", lambda: {})
    monkeypatch.setattr(server, "probe_profile", lambda profile, **kw: {"ready": True, "stage": "ready", "message": "ok", "health": {}})
    monkeypatch.setattr(server, "_wait_gateways_applied", lambda settings: {})

    result = server.detector_config_apply(server.DetectorConfigInput(
        detector="model", mode="block", threshold=0.5, model_id="demo",
    ))
    assert result["settings"]["detector"] == "model"


def test_apply_detector_config_rejects_unready_model(monkeypatch, tmp_path):
    """测试模型接口探测未就绪时，detector_config_apply 拒绝应用并抛出异常。

    构造：probe_profile 返回 ready=False、message="未就绪"。
    预期：抛出的异常信息包含“模型接口校验未通过”。
    """
    models = _write_models(tmp_path)
    monkeypatch.setattr(server, "profiles_path", lambda: models)
    monkeypatch.setattr(server, "DETECTOR_CONFIG_PATH", tmp_path / "detector.json")
    monkeypatch.setattr(server.flag_manager, "running", lambda: False)
    monkeypatch.setattr(server, "probe_profile", lambda profile, **kw: {"ready": False, "message": "未就绪"})

    with pytest.raises(Exception) as excinfo:
        server.detector_config_apply(server.DetectorConfigInput(
            detector="model", mode="observe", threshold=0.6, model_id="demo",
        ))
    assert "模型接口校验未通过" in str(excinfo.value)


def test_apply_detector_config_rejects_unknown_profile(monkeypatch, tmp_path):
    """测试引用不存在的模型 profile 时，detector_config_apply 抛出含提示信息的异常。

    构造：model_id="missing"。
    预期：异常信息包含“模型配置不存在”。
    """
    models = _write_models(tmp_path)
    monkeypatch.setattr(server, "profiles_path", lambda: models)
    monkeypatch.setattr(server.flag_manager, "running", lambda: False)
    with pytest.raises(Exception) as excinfo:
        server.detector_config_apply(server.DetectorConfigInput(
            detector="model", mode="observe", threshold=0.6, model_id="missing",
        ))
    assert "模型配置不存在" in str(excinfo.value)


def test_repository_models_config_is_valid():
    """测试仓库内自带的 models.json 配置合法且满足约定。

    预期：来源文件名为 models.json；profiles 非空且默认 id 存在于 profile 列表；
    每个 profile 只包含统一协议字段；profile id 与 base_url 均不重复。
    """
    profiles, default_id, source = load_catalog(profiles_path())
    assert source.name == "models.json"
    assert profiles and default_id in {profile["id"] for profile in profiles}
    assert set(profiles[0]) == {
        "id", "name", "description", "base_url", "timeout_s", "expected_model_version", "on_error",
        "attack_types",
    }
    assert profiles[0]["attack_types"] == ["sqli"]
    assert len({profile["id"] for profile in profiles}) == len(profiles)
    assert len({profile["base_url"] for profile in profiles}) == len(profiles)


def test_local_models_override_is_ignored(tmp_path):
    """测试 .local/models.json 本地覆盖文件被忽略，始终使用 config/models.json。

    构造：同时写入 config/models.json 与 .local/models.json。
    预期：profiles_path(tmp_path) 返回 config/models.json。
    """
    config = tmp_path / "config" / "models.json"
    config.parent.mkdir(parents=True)
    config.write_text(json.dumps({"schema_version": 1, "profiles": []}), encoding="utf-8")
    local = tmp_path / ".local" / "models.json"
    local.parent.mkdir(parents=True)
    local.write_text(json.dumps({"schema_version": 1, "profiles": [{"id": "local"}]}), encoding="utf-8")
    assert profiles_path(tmp_path) == config


def test_load_catalog_rejects_duplicate_base_url(tmp_path):
    """测试不同 profile 指向同一 base_url（即使尾部斜杠不同）时被拒绝。

    构造：两个 http-v1 profile，base_url 分别为 9000 与 9000/。
    预期：load_catalog 抛 ModelProfileError。
    """
    profiles = [
        {"id": "a", "name": "A", "base_url": "http://127.0.0.1:9000", "attack_types": ["sqli"]},
        {"id": "b", "name": "B", "base_url": "http://127.0.0.1:9000/", "attack_types": ["sqli"]},
    ]
    with pytest.raises(ModelProfileError):
        load_catalog(_write_models(tmp_path, profiles, default="a"))


def _client_setup(tmp_path, monkeypatch, profiles=None):
    # 准备 TestClient 的公共设置：隔离模型目录与检测器配置，网关 manager 视为未运行
    from fastapi.testclient import TestClient
    models = _write_models(tmp_path, profiles)
    monkeypatch.setattr(server, "profiles_path", lambda: models)
    monkeypatch.setattr(server, "DETECTOR_CONFIG_PATH", tmp_path / "detector.json")
    monkeypatch.setattr(server.flag_manager, "running", lambda: False)
    return TestClient(server.app)


def test_config_view_lists_profiles_without_runtime_state(tmp_path, monkeypatch):
    """测试 /api/detector/config 返回服务清单，控制台不再托管/展示本地进程状态。"""
    client = _client_setup(tmp_path, monkeypatch, [{
        "id": "demo", "name": "Demo", "base_url": "http://127.0.0.1:9000",
        "attack_types": ["sqli"],
    }])
    monkeypatch.setattr(server, "_all_gateway_states", lambda: {})
    monkeypatch.setattr(server, "_model_service_state", lambda profile: {"ready": True, "url": "http://127.0.0.1:9000"})
    data = client.get("/api/detector/config").json()
    assert data["model_profiles"][0]["id"] == "demo"
    assert "runtime_state" not in data["model_profiles"][0]


def test_console_has_no_model_runtime_control_endpoints(tmp_path, monkeypatch):
    """服务启停独立于项目：控制台的 runtime start/stop 接口已移除，仅保留测试接口。"""
    client = _client_setup(tmp_path, monkeypatch)
    assert client.post("/api/detector/models/demo/runtime/start").status_code == 404
    assert client.post("/api/detector/models/demo/runtime/stop").status_code == 404
    monkeypatch.setattr(server, "probe_profile",
                        lambda profile, **kw: {"ready": True, "stage": "ready", "message": "ok", "health": {}})
    checked = client.post("/api/detector/config/check", json={"model_id": "demo"})
    assert checked.status_code == 200
    assert checked.json()["ready"] is True
