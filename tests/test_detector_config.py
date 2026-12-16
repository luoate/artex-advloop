from __future__ import annotations

import json
from pathlib import Path

import pytest

from dashboard import server
from gateway.detector.profiles import ModelProfileError, load_catalog, profiles_path, resolve_runtime, select_profile


def _write_models(tmp_path: Path, profiles=None, default="demo") -> Path:
    path = tmp_path / "models.json"
    path.write_text(json.dumps({
        "schema_version": 1,
        "default_profile": default,
        "profiles": profiles if profiles is not None else [{
            "id": "demo",
            "name": "Demo detector",
            "adapter": "http-v1",
            "base_url": "http://127.0.0.1:9000",
            "timeout_s": 2.0,
            "expected_model_version": "demo-v1",
        }],
    }), encoding="utf-8")
    return path


def test_load_catalog_validates_and_resolves_default(tmp_path):
    path = _write_models(tmp_path, [{
        "id": "demo",
        "name": "Demo",
        "adapter": "http-v1",
        "base_url": "http://127.0.0.1:9000/",
        "timeout_s": 2.5,
        "expected_model_version": "demo-v1",
    }])
    profiles, default_id, source = load_catalog(path)
    assert source == path and default_id == "demo"
    assert profiles[0]["base_url"] == "http://127.0.0.1:9000"
    assert profiles[0]["on_error"] == "allow"
    assert profiles[0]["runtime"] == {"kind": "external"}
    assert select_profile(profiles, "", default_id)["id"] == "demo"
    with pytest.raises(ModelProfileError):
        select_profile(profiles, "missing")


@pytest.mark.parametrize("patch", [
    {"adapter": "unknown"},
    {"pipeline": {"family": "x"}},
    {"runtime": {"kind": "managed-svm"}},
    {"on_error": "explode"},
    {"timeout_s": 0},
    {"base_url": "ftp://127.0.0.1"},
])
def test_load_catalog_rejects_invalid_profiles(tmp_path, patch):
    profile = {
        "id": "demo", "name": "Demo", "adapter": "http-v1", "base_url": "http://127.0.0.1:9000",
    }
    profile.update(patch)
    with pytest.raises(ModelProfileError):
        load_catalog(_write_models(tmp_path, [profile]))


def test_http_json_adapter_options_are_validated(tmp_path):
    profile = {
        "id": "custom", "name": "Custom", "adapter": "http-json", "base_url": "http://127.0.0.1:9100",
        "options": {"detect_path": "/predict", "request_shape": "texts", "score_path": "result.prob"},
    }
    profiles, _, _ = load_catalog(_write_models(tmp_path, [profile], default="custom"))
    assert profiles[0]["options"]["score_path"] == "result.prob"
    with pytest.raises(ModelProfileError):
        load_catalog(_write_models(tmp_path, [{**profile, "options": {"bogus": 1}}], default="custom"))
    with pytest.raises(ModelProfileError):
        load_catalog(_write_models(tmp_path, [{**profile, "options": {"request_shape": "xml"}}], default="custom"))


def test_command_runtime_resolves_placeholders(tmp_path):
    profile = {
        "id": "demo", "name": "Demo", "adapter": "http-v1", "base_url": "http://127.0.0.1:9000",
        "runtime": {
            "kind": "command",
            "working_dir": "service",
            "command": ["{working_dir}/bin/python", "-m", "server"],
            "env": {"MODEL": "{root}/weights/model.pkl", "PORT": "9000"},
        },
    }
    resolved = resolve_runtime(profile, tmp_path)
    assert resolved["working_dir"] == str((tmp_path / "service").resolve())
    assert resolved["argv"][0] == str((tmp_path / "service" / "bin" / "python").resolve())
    assert resolved["argv"][1:] == ["-m", "server"]
    assert Path(resolved["env"]["MODEL"]) == tmp_path / "weights/model.pkl"
    assert resolved["env"]["PORT"] == "9000"


def test_effective_settings_resolves_default_profile_and_timeout(tmp_path, monkeypatch):
    models = _write_models(tmp_path)
    monkeypatch.setattr(server, "profiles_path", lambda: models)
    monkeypatch.setattr(server, "DETECTOR_CONFIG_PATH", tmp_path / "detector.json")
    server._write_detector_settings({
        "detector": "model", "mode": "observe", "threshold": 0.4, "model_id": "", "model_timeout_s": None,
    })
    saved = server._load_detector_settings()
    assert saved["model_id"] == ""
    profiles, default_id, _ = server._model_catalog()
    settings, profile = server._effective_settings(saved, profiles, default_id)
    assert settings["model_id"] == "demo"
    assert settings["model_timeout_s"] == 2.0
    assert profile["id"] == "demo"


def test_detector_settings_from_health():
    settings = server._detector_settings_from_health({
        "ok": True, "detector": "model", "mode": "observe", "threshold": 0.7,
        "model_timeout_s": 4.0, "model_id": "demo",
    })
    assert settings == {
        "detector": "model", "mode": "observe", "threshold": 0.7, "model_id": "demo", "model_timeout_s": 4.0,
    }


def test_apply_detector_config_persists_and_restarts(monkeypatch, tmp_path):
    models = _write_models(tmp_path)
    written = {}
    restarted = []
    stopped = []
    monkeypatch.setattr(server, "profiles_path", lambda: models)
    monkeypatch.setattr(server, "DETECTOR_CONFIG_PATH", tmp_path / "detector.json")
    monkeypatch.setattr(server.manager, "running", lambda: False)
    monkeypatch.setattr(server, "_all_gateway_states", lambda: {})
    monkeypatch.setattr(server, "probe_profile", lambda profile, **kw: {"ready": True, "stage": "ready", "message": "ok", "health": {}})
    monkeypatch.setattr(server, "_write_detector_settings", lambda settings: written.update(settings or {}))
    monkeypatch.setattr(server, "_restart_gateways", lambda settings: restarted.append(settings) or {"sqli-labs": {"ok": True}})
    monkeypatch.setattr(server, "_stop_model_service", lambda profile: stopped.append(profile))

    result = server.detector_config_apply(server.DetectorConfigInput(
        detector="model", mode="observe", threshold=0.6, model_timeout_s=2.5, model_id="demo",
    ))

    assert restarted == [result["settings"]]
    assert result["settings"] == {
        "detector": "model", "mode": "observe", "threshold": 0.6, "model_id": "demo", "model_timeout_s": 2.5,
    }
    assert written["model_id"] == "demo"
    assert stopped == []


def test_apply_detector_config_rejects_unready_model(monkeypatch, tmp_path):
    models = _write_models(tmp_path)
    monkeypatch.setattr(server, "profiles_path", lambda: models)
    monkeypatch.setattr(server, "DETECTOR_CONFIG_PATH", tmp_path / "detector.json")
    monkeypatch.setattr(server.manager, "running", lambda: False)
    monkeypatch.setattr(server, "probe_profile", lambda profile, **kw: {"ready": False, "message": "未就绪"})

    with pytest.raises(Exception) as excinfo:
        server.detector_config_apply(server.DetectorConfigInput(
            detector="model", mode="observe", threshold=0.6, model_id="demo",
        ))
    assert "模型接口校验未通过" in str(excinfo.value)


def test_apply_detector_config_rejects_unknown_profile(monkeypatch, tmp_path):
    models = _write_models(tmp_path)
    monkeypatch.setattr(server, "profiles_path", lambda: models)
    monkeypatch.setattr(server.manager, "running", lambda: False)
    with pytest.raises(Exception) as excinfo:
        server.detector_config_apply(server.DetectorConfigInput(
            detector="model", mode="observe", threshold=0.6, model_id="missing",
        ))
    assert "模型配置不存在" in str(excinfo.value)


def test_repository_models_config_is_valid():
    profiles, default_id, source = load_catalog(profiles_path())
    assert source.name == "models.json"
    assert profiles and default_id in {profile["id"] for profile in profiles}
    assert profiles[0]["adapter"] in ("http-v1", "http-json")
    assert "pipeline" not in profiles[0]
    assert len({profile["id"] for profile in profiles}) == len(profiles)
    assert len({profile["base_url"] for profile in profiles}) == len(profiles)
    for profile in profiles:
        if profile["runtime"]["kind"] == "command" and profile["adapter"] == "http-v1":
            assert profile["runtime"]["env"]["SQLI_SVM_MODEL_VERSION"] == profile["expected_model_version"]


def test_local_models_override_is_ignored(tmp_path):
    config = tmp_path / "config" / "models.json"
    config.parent.mkdir(parents=True)
    config.write_text(json.dumps({"schema_version": 1, "profiles": []}), encoding="utf-8")
    local = tmp_path / ".local" / "models.json"
    local.parent.mkdir(parents=True)
    local.write_text(json.dumps({"schema_version": 1, "profiles": [{"id": "local"}]}), encoding="utf-8")
    assert profiles_path(tmp_path) == config


def test_load_catalog_rejects_duplicate_base_url(tmp_path):
    profiles = [
        {"id": "a", "name": "A", "adapter": "http-v1", "base_url": "http://127.0.0.1:9000"},
        {"id": "b", "name": "B", "adapter": "http-v1", "base_url": "http://127.0.0.1:9000/"},
    ]
    with pytest.raises(ModelProfileError):
        load_catalog(_write_models(tmp_path, profiles, default="a"))


def _client_setup(tmp_path, monkeypatch, profiles=None):
    from fastapi.testclient import TestClient
    models = _write_models(tmp_path, profiles)
    monkeypatch.setattr(server, "profiles_path", lambda: models)
    monkeypatch.setattr(server, "DETECTOR_CONFIG_PATH", tmp_path / "detector.json")
    monkeypatch.setattr(server.manager, "running", lambda: False)
    return TestClient(server.app)


def test_config_view_reports_runtime_state_per_profile(tmp_path, monkeypatch):
    client = _client_setup(tmp_path, monkeypatch, [{
        "id": "demo", "name": "Demo", "adapter": "http-v1", "base_url": "http://127.0.0.1:9000",
        "runtime": {"kind": "command", "working_dir": ".", "command": ["python", "server.py"]},
    }])
    monkeypatch.setattr(server, "model_runtime_status",
                        lambda profile, root: {"profile_id": profile["id"], "kind": "command",
                                               "running": True, "pid": 4242})
    monkeypatch.setattr(server, "_all_gateway_states", lambda: {})
    monkeypatch.setattr(server, "_model_service_state", lambda profile: {"ready": True, "url": "http://127.0.0.1:9000"})
    data = client.get("/api/detector/config").json()
    assert data["model_profiles"][0]["runtime_state"]["running"] is True
    assert data["model_profiles"][0]["runtime_state"]["pid"] == 4242


def test_model_start_endpoint_invokes_runtime(tmp_path, monkeypatch):
    client = _client_setup(tmp_path, monkeypatch, [{
        "id": "demo", "name": "Demo", "adapter": "http-v1", "base_url": "http://127.0.0.1:9000",
        "runtime": {"kind": "command", "working_dir": ".", "command": ["python", "server.py"]},
    }])
    calls = []
    state = {"running": False}
    monkeypatch.setattr(server, "start_model_runtime",
                        lambda profile, root, **kw: calls.append((profile["id"], kw)) or {"ready": True, "message": "ok"})
    monkeypatch.setattr(server, "model_runtime_status",
                        lambda profile, root: {"profile_id": profile["id"], "kind": "command",
                                               "running": state["running"], "pid": 100 if state["running"] else None})
    monkeypatch.setattr(server, "_model_service_state", lambda profile: {"ready": True, "url": "http://127.0.0.1:9000"})
    state["running"] = True
    response = client.post("/api/detector/models/demo/runtime/start")
    assert response.status_code == 200
    body = response.json()
    assert body["outcome"]["ready"] is True
    assert body["runtime"]["running"] is True and body["runtime"]["pid"] == 100
    assert calls == [("demo", {"threshold": 0.5})]


def test_model_stop_endpoint_invokes_runtime(tmp_path, monkeypatch):
    client = _client_setup(tmp_path, monkeypatch, [{
        "id": "demo", "name": "Demo", "adapter": "http-v1", "base_url": "http://127.0.0.1:9000",
        "runtime": {"kind": "command", "working_dir": ".", "command": ["python", "server.py"]},
    }])
    calls = []
    monkeypatch.setattr(server, "stop_model_runtime",
                        lambda profile, root: calls.append(profile["id"]) or {"stopped": True, "message": "已停止本地模型进程。"})
    monkeypatch.setattr(server, "model_runtime_status",
                        lambda profile, root: {"profile_id": profile["id"], "kind": "command", "running": False, "pid": None})
    monkeypatch.setattr(server, "_model_service_state", lambda profile: {"ready": False, "url": "http://127.0.0.1:9000"})
    response = client.post("/api/detector/models/demo/runtime/stop")
    assert response.status_code == 200
    assert response.json()["outcome"]["stopped"] is True
    assert calls == ["demo"]


def test_model_runtime_endpoints_reject_external_profile(tmp_path, monkeypatch):
    client = _client_setup(tmp_path, monkeypatch)
    assert client.post("/api/detector/models/demo/runtime/start").status_code == 409
    assert client.post("/api/detector/models/demo/runtime/stop").status_code == 409


def test_model_stop_refused_while_campaign_uses_it(tmp_path, monkeypatch):
    client = _client_setup(tmp_path, monkeypatch, [{
        "id": "demo", "name": "Demo", "adapter": "http-v1", "base_url": "http://127.0.0.1:9000",
        "runtime": {"kind": "command", "working_dir": ".", "command": ["python", "server.py"]},
    }])
    server._write_detector_settings({
        "detector": "model", "mode": "block", "threshold": 0.5, "model_id": "demo", "model_timeout_s": None,
    })
    monkeypatch.setattr(server.manager, "running", lambda: True)
    called = []
    monkeypatch.setattr(server, "stop_model_runtime", lambda profile, root: called.append(True) or {})
    response = client.post("/api/detector/models/demo/runtime/stop")
    assert response.status_code == 409
    assert called == []
