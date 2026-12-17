# 测试模块：检测器模型配置目录与 Dashboard 检测器设置（dashboard.server / gateway.detector.profiles）
# 测试目标：
#   1. load_catalog 校验 models.json，规范化 base_url、填充默认 on_error/runtime，
#      select_profile 支持默认 profile 与未知 id 报错；
#   2. 非法 profile 字段（未知适配器、旧 pipeline、不可管理的 runtime、非法 on_error、
#      timeout<=0、非 http base_url、重复 base_url）被拒绝；
#   3. http-json 适配器 options 的字段校验；
#   4. command runtime 的占位符解析（{working_dir}、{root}）；
#   5. _effective_settings 解析默认 model_id 与超时；
#   6. _detector_settings_from_health 从健康检查结果提取设置；
#   7. detector_config_apply 持久化设置、重启网关、拦截未就绪模型与未知 profile；
#   8. 仓库自带 models.json 配置有效，本地 .local/models.json 覆盖被忽略；
#   9. /api/detector/config、模型 runtime start/stop 接口行为，
#      外部 profile 拒绝启停、战役运行中拒绝停止正在使用的模型。
from __future__ import annotations

import json
from pathlib import Path

import pytest

from dashboard import server
from gateway.detector.profiles import ModelProfileError, load_catalog, profiles_path, resolve_runtime, select_profile


def _write_models(tmp_path: Path, profiles=None, default="demo") -> Path:
    # 在临时目录写入一份 models.json；未指定 profiles 时使用一个最小 demo profile。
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
    """测试 load_catalog 规范化 profile 字段并校验默认 profile 选择。

    构造：基础 http-v1 profile，base_url 末尾带斜杠。
    预期：source 为文件路径、default_id="demo"；base_url 去掉尾部斜杠；
    on_error 默认 "allow"，runtime 默认 {"kind": "external"}；
    select_profile 空 id 回退到默认 demo，未知 id 抛出 ModelProfileError。
    """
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
    # 末尾斜杠被规范化去掉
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
    """参数化测试：各类非法 profile 字段都应被 load_catalog 拒绝（抛 ModelProfileError）。

    覆盖：未知 adapter、遗留 pipeline 字段、不受支持的 runtime kind、
    非法 on_error 策略、timeout_s<=0、非 http(s) 的 base_url。
    """
    profile = {
        "id": "demo", "name": "Demo", "adapter": "http-v1", "base_url": "http://127.0.0.1:9000",
    }
    # 用 patch 覆盖默认字段，构造非法配置
    profile.update(patch)
    with pytest.raises(ModelProfileError):
        load_catalog(_write_models(tmp_path, [profile]))


def test_http_json_adapter_options_are_validated(tmp_path):
    """测试 http-json 适配器的 options 合法字段被接受，未知字段/非法取值被拒绝。

    构造：含 detect_path/request_shape/score_path 的合法 options；
    再分别改为含 bogus 字段和 request_shape="xml" 的非法配置。
    预期：合法配置保留 score_path；两种非法配置均抛 ModelProfileError。
    """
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
    """测试 command runtime 正确解析工作目录、命令中的 {working_dir} 与 env 中的 {root} 占位符。

    构造：working_dir="service"，command 首项为 "{working_dir}/bin/python"，
    env.MODEL 为 "{root}/weights/model.pkl"，另有普通值 PORT。
    预期：working_dir 解析为绝对路径；argv[0] 为 service/bin/python 的绝对路径；
    其余参数保持 ["-m", "server"]；MODEL 指向 tmp_path/weights/model.pkl，PORT 原样保留。
    """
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
    """测试 _effective_settings 在 model_id 为空和超时为 None 时回退到默认值。

    构造：写入设置 {"model_id": "", "model_timeout_s": None}；默认 profile 超时为 2.0。
    预期：持久化设置保留空 model_id；_effective_settings 输出 model_id="demo"、
    model_timeout_s=2.0，并返回对应 profile。
    """
    models = _write_models(tmp_path)
    monkeypatch.setattr(server, "profiles_path", lambda: models)
    monkeypatch.setattr(server, "DETECTOR_CONFIG_PATH", tmp_path / "detector.json")
    # 存储 model_id 为空、超时未设置的设置
    server._write_detector_settings({
        "detector": "model", "mode": "observe", "threshold": 0.4, "model_id": "", "model_timeout_s": None,
    })
    saved = server._load_detector_settings()
    assert saved["model_id"] == ""
    profiles, default_id, _ = server._model_catalog()
    settings, profile = server._effective_settings(saved, profiles, default_id)
    # 生效值回退到默认 profile 及其超时
    assert settings["model_id"] == "demo"
    assert settings["model_timeout_s"] == 2.0
    assert profile["id"] == "demo"


def test_detector_settings_from_health():
    """测试 _detector_settings_from_health 从健康响应中提取检测器设置字段。

    构造：健康响应含 ok/detector/mode/threshold/model_timeout_s/model_id 等额外信息。
    预期：只保留 detector/mode/threshold/model_id/model_timeout_s 五个字段且值正确。
    """
    settings = server._detector_settings_from_health({
        "ok": True, "detector": "model", "mode": "observe", "threshold": 0.7,
        "model_timeout_s": 4.0, "model_id": "demo",
    })
    assert settings == {
        "detector": "model", "mode": "observe", "threshold": 0.7, "model_id": "demo", "model_timeout_s": 4.0,
    }


def test_apply_detector_config_persists_and_restarts(monkeypatch, tmp_path):
    """测试 detector_config_apply 持久化设置、探测模型并重启网关。

    构造：monkeypatch 掉网关状态、probe_profile（返回 ready）、设置写入、重启与停机函数。
    预期：返回的 settings 归一化为完整字段（threshold=0.6、model_id=demo、
    model_timeout_s=2.5）；_write_detector_settings 收到 model_id=demo；
    _restart_gateways 被调用一次且入参等于结果 settings；未停止模型服务。
    """
    models = _write_models(tmp_path)
    written = {}
    restarted = []
    stopped = []
    monkeypatch.setattr(server, "profiles_path", lambda: models)
    monkeypatch.setattr(server, "DETECTOR_CONFIG_PATH", tmp_path / "detector.json")
    monkeypatch.setattr(server.manager, "running", lambda: False)
    monkeypatch.setattr(server, "_all_gateway_states", lambda: {})
    # 假探测：模型接口已就绪
    monkeypatch.setattr(server, "probe_profile", lambda profile, **kw: {"ready": True, "stage": "ready", "message": "ok", "health": {}})
    monkeypatch.setattr(server, "_write_detector_settings", lambda settings: written.update(settings or {}))
    monkeypatch.setattr(server, "_restart_gateways", lambda settings: restarted.append(settings) or {"sqli-labs": {"ok": True}})
    monkeypatch.setattr(server, "_stop_model_service", lambda profile: stopped.append(profile))

    result = server.detector_config_apply(server.DetectorConfigInput(
        detector="model", mode="observe", threshold=0.6, model_timeout_s=2.5, model_id="demo",
    ))

    # 重启网关时使用的正是应用后的设置
    assert restarted == [result["settings"]]
    assert result["settings"] == {
        "detector": "model", "mode": "observe", "threshold": 0.6, "model_id": "demo", "model_timeout_s": 2.5,
    }
    assert written["model_id"] == "demo"
    assert stopped == []


def test_apply_detector_config_rejects_unready_model(monkeypatch, tmp_path):
    """测试模型接口探测未就绪时，detector_config_apply 拒绝应用并抛出异常。

    构造：probe_profile 返回 ready=False、message="未就绪"。
    预期：抛出的异常信息包含“模型接口校验未通过”。
    """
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
    """测试引用不存在的模型 profile 时，detector_config_apply 抛出含提示信息的异常。

    构造：model_id="missing"。
    预期：异常信息包含“模型配置不存在”。
    """
    models = _write_models(tmp_path)
    monkeypatch.setattr(server, "profiles_path", lambda: models)
    monkeypatch.setattr(server.manager, "running", lambda: False)
    with pytest.raises(Exception) as excinfo:
        server.detector_config_apply(server.DetectorConfigInput(
            detector="model", mode="observe", threshold=0.6, model_id="missing",
        ))
    assert "模型配置不存在" in str(excinfo.value)


def test_repository_models_config_is_valid():
    """测试仓库内自带的 models.json 配置合法且满足约定。

    预期：来源文件名为 models.json；profiles 非空且默认 id 存在于 profile 列表；
    首个 profile 的适配器为 http-v1/http-json；不再包含旧 pipeline 字段；
    profile id 与 base_url 均不重复；
    对 command runtime 且 http-v1 的 profile，环境变量 SQLI_SVM_MODEL_VERSION
    与 expected_model_version 保持一致。
    """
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
        {"id": "a", "name": "A", "adapter": "http-v1", "base_url": "http://127.0.0.1:9000"},
        {"id": "b", "name": "B", "adapter": "http-v1", "base_url": "http://127.0.0.1:9000/"},
    ]
    with pytest.raises(ModelProfileError):
        load_catalog(_write_models(tmp_path, profiles, default="a"))


def _client_setup(tmp_path, monkeypatch, profiles=None):
    # 准备 TestClient 的公共设置：隔离模型目录与检测器配置，网关 manager 视为未运行
    from fastapi.testclient import TestClient
    models = _write_models(tmp_path, profiles)
    monkeypatch.setattr(server, "profiles_path", lambda: models)
    monkeypatch.setattr(server, "DETECTOR_CONFIG_PATH", tmp_path / "detector.json")
    monkeypatch.setattr(server.manager, "running", lambda: False)
    return TestClient(server.app)


def test_config_view_reports_runtime_state_per_profile(tmp_path, monkeypatch):
    """测试 /api/detector/config 为每个 profile 附带运行时状态。

    构造：command runtime 的 demo profile；mock model_runtime_status 返回 running + pid=4242。
    预期：model_profiles[0].runtime_state.running 为 True，pid 为 4242。
    """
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
    """测试模型启动接口调用 start_model_runtime 并返回启动结果与状态。

    构造：command runtime 的 demo profile；mock start_model_runtime 记录调用并返回 ready；
    state["running"] 置为 True 以模拟启动成功后的运行状态。
    预期：POST /api/detector/models/demo/runtime/start 返回 200；
    outcome.ready=True，runtime.running=True 且 pid=100；
    启动调用参数为 ("demo", {"threshold": 0.5})。
    """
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
    # 模拟进程已启动后的运行状态
    state["running"] = True
    response = client.post("/api/detector/models/demo/runtime/start")
    assert response.status_code == 200
    body = response.json()
    assert body["outcome"]["ready"] is True
    assert body["runtime"]["running"] is True and body["runtime"]["pid"] == 100
    assert calls == [("demo", {"threshold": 0.5})]


def test_model_stop_endpoint_invokes_runtime(tmp_path, monkeypatch):
    """测试模型停止接口调用 stop_model_runtime 并返回停止结果。

    构造：command runtime 的 demo profile；mock stop_model_runtime 记录 profile id
    并返回 stopped=True；runtime 状态置为未运行。
    预期：POST .../runtime/stop 返回 200、outcome.stopped=True、stop 调用参数为 ["demo"]。
    """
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
    """测试 external 类型（非本机托管）的 profile 不允许通过接口启动或停止。

    构造：默认 demo profile（runtime.kind=external）。
    预期：runtime/start 与 runtime/stop 均返回 409。
    """
    client = _client_setup(tmp_path, monkeypatch)
    assert client.post("/api/detector/models/demo/runtime/start").status_code == 409
    assert client.post("/api/detector/models/demo/runtime/stop").status_code == 409


def test_model_stop_refused_while_campaign_uses_it(tmp_path, monkeypatch):
    """测试战役正在运行时拒绝停止其正在使用的模型进程。

    构造：command runtime 的 demo profile；设置 detector=model、model_id=demo；
    manager.running() 返回 True（战役运行中）。
    预期：runtime/stop 返回 409，且 stop_model_runtime 未被调用。
    """
    client = _client_setup(tmp_path, monkeypatch, [{
        "id": "demo", "name": "Demo", "adapter": "http-v1", "base_url": "http://127.0.0.1:9000",
        "runtime": {"kind": "command", "working_dir": ".", "command": ["python", "server.py"]},
    }])
    server._write_detector_settings({
        "detector": "model", "mode": "block", "threshold": 0.5, "model_id": "demo", "model_timeout_s": None,
    })
    # 模拟存在正在运行且使用该模型的战役
    monkeypatch.setattr(server.manager, "running", lambda: True)
    called = []
    monkeypatch.setattr(server, "stop_model_runtime", lambda profile, root: called.append(True) or {})
    response = client.post("/api/detector/models/demo/runtime/stop")
    assert response.status_code == 409
    assert called == []
