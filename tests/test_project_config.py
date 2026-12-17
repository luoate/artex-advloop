# 测试模块：统一配置入口（project_config）与模型运行时占位符
# 测试目标：
#   1. .env 解析支持注释、引号、export 前缀与 ${VAR} / ${VAR:-默认值} 展开；
#   2. load_dotenv 默认不覆盖已有环境变量，override=True 时覆盖；
#   3. WSL 发行版、MODELS_DIR 与虚拟环境解释器路径由统一配置函数解析；
#   4. 模型配置占位符支持 {models}、{venv_python}、{env:NAME} 与默认值；
#   5. 配置自检命令 check_config 对合法配置通过，对非法 models.json 报 error。
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

import project_config
from gateway.detector.profiles import (
    ModelProfileError, expand_placeholders, load_catalog, profiles_path, resolve_runtime,
)


def test_parse_env_file_handles_quotes_comments_and_expansion(tmp_path):
    """测试 .env 解析：注释、单双引号、行内注释、export 前缀与变量展开。"""
    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join([
            "# 注释",
            "PLAIN=value",
            "INLINE=abc # 行内注释",
            "DOUBLE=\"hello ${PLAIN}\"",
            "SINGLE='literal ${PLAIN}'",
            "export EXPORTED=1",
            "WITH_DEFAULT=${MISSING_VAR:-fallback}",
        ]),
        encoding="utf-8",
    )
    values = project_config.parse_env_file(env_file)
    assert values["PLAIN"] == "value"
    assert values["INLINE"] == "abc"
    assert values["DOUBLE"] == "hello value"
    assert values["SINGLE"] == "literal ${PLAIN}"
    assert values["EXPORTED"] == "1"
    assert values["WITH_DEFAULT"] == "fallback"


def test_load_dotenv_does_not_override_existing_environment(tmp_path, monkeypatch):
    """测试 load_dotenv 默认保留已有环境变量，override=True 时才覆盖。"""
    env_file = tmp_path / ".env"
    env_file.write_text("PROJECT_CONFIG_TEST_A=from-file\nPROJECT_CONFIG_TEST_B=from-file\n", encoding="utf-8")
    monkeypatch.setenv("PROJECT_CONFIG_TEST_A", "from-process")
    monkeypatch.delenv("PROJECT_CONFIG_TEST_B", raising=False)

    loaded = project_config.load_dotenv(env_file)
    assert loaded["PROJECT_CONFIG_TEST_A"] == "from-file"
    assert os.environ["PROJECT_CONFIG_TEST_A"] == "from-process"
    assert os.environ["PROJECT_CONFIG_TEST_B"] == "from-file"

    project_config.load_dotenv(env_file, override=True)
    assert os.environ["PROJECT_CONFIG_TEST_A"] == "from-file"


def test_unified_path_helpers(tmp_path, monkeypatch):
    """测试 wsl_distro、models_dir 与 venv_python 的统一解析规则。"""
    monkeypatch.delenv("ADVLOOP_WSL_DISTRO", raising=False)
    assert project_config.wsl_distro() == "DockerEngine"
    monkeypatch.setenv("ADVLOOP_WSL_DISTRO", "Ubuntu-24.04")
    assert project_config.wsl_distro() == "Ubuntu-24.04"

    monkeypatch.delenv("MODELS_DIR", raising=False)
    assert project_config.models_dir(tmp_path) == (tmp_path / "models").resolve()
    monkeypatch.setenv("MODELS_DIR", "weights")
    assert project_config.models_dir(tmp_path) == (tmp_path / "weights").resolve()

    python_path = project_config.venv_python(tmp_path)
    if os.name == "nt":
        assert python_path == tmp_path / ".venv" / "Scripts" / "python.exe"
    else:
        assert python_path == tmp_path / ".venv" / "bin" / "python"


def test_expand_placeholders_supports_models_venv_and_env(tmp_path, monkeypatch):
    """测试模型占位符展开：路径占位符、环境变量默认值与缺失环境变量报错。"""
    monkeypatch.delenv("MODELS_DIR", raising=False)
    monkeypatch.setenv("MODEL_ARG", "custom")
    monkeypatch.delenv("MODEL_MISSING", raising=False)
    value = expand_placeholders(
        "{models}/x|{venv_python}|{env:MODEL_ARG}|{env:MODEL_MISSING:-{root}/d}",
        tmp_path,
        tmp_path,
    )
    parts = value.split("|")
    assert Path(parts[0]) == tmp_path / "models" / "x"
    assert Path(parts[1]) == project_config.venv_python(tmp_path)
    assert parts[2] == "custom"
    assert Path(parts[3]) == tmp_path / "d"
    with pytest.raises(ModelProfileError):
        expand_placeholders("{env:MODEL_MISSING}", tmp_path, tmp_path)


def test_resolve_runtime_loads_root_dotenv(tmp_path, monkeypatch):
    """测试 resolve_runtime 从根目录 .env 读取环境变量并展开模型运行时路径。"""
    monkeypatch.delenv("SQLI_MODEL_TEST_PATH", raising=False)
    (tmp_path / ".env").write_text("SQLI_MODEL_TEST_PATH={root}/weights/demo.pkl\n", encoding="utf-8")
    profile = {
        "id": "demo", "name": "Demo", "adapter": "http-v1", "base_url": "http://127.0.0.1:9000",
        "runtime": {
            "kind": "command",
            "working_dir": ".",
            "command": ["{venv_python}", "-m", "model_service.server"],
            "env": {"MODEL_PATH": "{env:SQLI_MODEL_TEST_PATH}"},
        },
    }
    resolved = resolve_runtime(profile, tmp_path)
    assert resolved["argv"][0] == str(project_config.venv_python(tmp_path).resolve())
    assert Path(resolved["env"]["MODEL_PATH"]) == tmp_path / "weights" / "demo.pkl"
    assert os.environ["SQLI_MODEL_TEST_PATH"] == "{root}/weights/demo.pkl"


def test_repository_models_json_has_no_machine_specific_paths():
    """仓库自带 models.json 不写死仓库外绝对路径或 ../webdetect 路径。"""
    text = (project_config.ROOT / "config" / "models.json").read_text(encoding="utf-8")
    assert "../webdetect" not in text
    assert "Scripts/python.exe" not in text
    profiles, _default, _source = load_catalog(profiles_path())
    assert profiles


def test_check_config_reports_ok_and_errors(tmp_path, monkeypatch):
    """测试配置自检：合法最小项目返回 ok，非法 models.json 返回 error。"""
    monkeypatch.setenv("ADVLOOP_ENV_FILE", str(tmp_path / ".env"))
    (tmp_path / ".env").write_text("ADVLOOP_WSL_DISTRO=DockerEngine\n", encoding="utf-8")
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    (config_dir / "models.json").write_text(json.dumps({
        "schema_version": 1,
        "default_profile": "demo",
        "profiles": [{
            "id": "demo", "name": "Demo", "adapter": "http-v1", "base_url": "http://127.0.0.1:9000",
        }],
    }), encoding="utf-8")
    items = project_config.check_config(tmp_path, check_wsl=False, check_ports=False)
    levels = {entry["item"]: entry["level"] for entry in items}
    assert levels["models"] == "ok"
    assert levels[".env"] == "ok"
    assert not any(entry["level"] == "error" for entry in items)

    (config_dir / "models.json").write_text(json.dumps({
        "schema_version": 1, "profiles": [{"id": "bad"}],
    }), encoding="utf-8")
    items = project_config.check_config(tmp_path, check_wsl=False, check_ports=False)
    assert any(entry["item"] == "models" and entry["level"] == "error" for entry in items)
