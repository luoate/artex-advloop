# 测试模块：跨平台启动器（advloop 包）
# 测试目标：
#   1. .env 键值写入与随机密钥生成；
#   2. ensure_env_files 生成根 .env 与 artex/.env 并自动补全密钥/数据目录，已有值不被覆盖；
#   3. 相邻 webdetect 模型路径探测；
#   4. 启动器命令行 preflight/status 的 JSON 输出结构；
#   5. restart_gateways 的网关环境变量、进程启动与 PID 文件写入（mock 进程）；
#   6. DockerRunner 的命令行构造；
#   7. dashboard._restart_gateways 委托给共享启动器实现。
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from advloop import bootstrap as boot
from advloop import cli as launcher_cli
from advloop import docker as docker_module
from advloop import services
from advloop.docker import DockerRunner
from advloop.process import wsl_path


def test_set_env_value_and_random_secret():
    """测试 set_env_value 替换已有键/追加新键，随机密钥长度与字符集正确。"""
    text = "A=1\nB=2\n"
    assert "A=9" in boot.set_env_value(text, "A", "9")
    assert "B=2" in boot.set_env_value(text, "A", "9")
    appended = boot.set_env_value(text, "C", "3")
    assert appended.rstrip().endswith("C=3")
    secret = boot.random_secret(32)
    assert len(secret) == 32 and secret.isalnum()


def test_ensure_env_files_generates_secrets_and_preserves_existing(tmp_path):
    """测试 ensure_env_files 创建模板副本并补全随机密钥与数据目录，重复运行不覆盖已有密码。"""
    (tmp_path / ".env.example").write_text("GATEWAY_MODE=block\n", encoding="utf-8")
    artex = tmp_path / "artex"
    artex.mkdir()
    (artex / ".env.example").write_text(
        "POSTGRES_PASSWORD=change-me-please\n"
        "ARTEX_HOST_DATA_DIR=/path/to/ARTEX/data\n"
        "ARTEX_GATEWAY_TOKEN=\n"
        "ARTEX_DOCKER_PROXY_TOKEN=\n",
        encoding="utf-8",
    )
    boot.ensure_env_files(tmp_path, log=lambda _message: None)
    assert (tmp_path / ".env").read_text(encoding="utf-8") == "GATEWAY_MODE=block\n"
    artex_env = (artex / ".env").read_text(encoding="utf-8")
    assert "POSTGRES_PASSWORD=change-me-please" not in artex_env
    assert "ARTEX_HOST_DATA_DIR=/path/to/ARTEX/data" not in artex_env
    assert "ARTEX_GATEWAY_TOKEN=\n" not in artex_env
    assert "ARTEX_DOCKER_PROXY_TOKEN=\n" not in artex_env

    # 手动修改密码后再次运行，不应覆盖用户值。
    password_line = next(line for line in artex_env.splitlines() if line.startswith("POSTGRES_PASSWORD="))
    manual = password_line.split("=", 1)[1]
    (artex / ".env").write_text(
        artex_env.replace(password_line, "POSTGRES_PASSWORD=my-own-password"), encoding="utf-8",
    )
    boot.ensure_env_files(tmp_path, log=lambda _message: None)
    assert "POSTGRES_PASSWORD=my-own-password" in (artex / ".env").read_text(encoding="utf-8")
    assert manual != "my-own-password"


def test_detect_external_model_paths(tmp_path):
    """测试探测相邻 webdetect 项目的模型解释器与权重路径。"""
    root = tmp_path / "artex-advloop"
    root.mkdir()
    project = tmp_path / "webdetect" / "Final-project-SQL-injection-pipeline"
    python_rel = Path(".eval_venv/Scripts/python.exe") if os.name == "nt" else Path(".eval_venv/bin/python")
    python = project / python_rel
    python.parent.mkdir(parents=True)
    python.write_text("", encoding="utf-8")
    model = project / "release_assets_retrained" / "svm" / "main_svm_seed42.pkl"
    model.parent.mkdir(parents=True)
    model.write_text("", encoding="utf-8")
    python_value, model_value = boot._detect_external_model_paths(root)
    assert python_value.startswith("{root}/../webdetect/")
    assert model_value == "{root}/../webdetect/Final-project-SQL-injection-pipeline/release_assets_retrained/svm/main_svm_seed42.pkl"


def test_wsl_path_on_windows(tmp_path):
    """Windows 下盘符路径应转换为 /mnt/<drive>/...；其他平台按 POSIX 路径返回。"""
    converted = wsl_path(tmp_path)
    if os.name == "nt":
        assert converted.startswith("/mnt/") and "\\" not in converted
    else:
        assert converted == tmp_path.as_posix()


def test_read_detector_settings_defaults_to_model(tmp_path):
    """没有 .local/detector.json 时默认使用 model 检测器，便于启动后自动回退 rules。"""
    settings = services.read_detector_settings(tmp_path)
    assert settings["detector"] == "model"
    assert settings["mode"] == "block"


def test_gateway_env_and_matching(tmp_path):
    """测试网关环境变量构造（rules 模式清空 model profile）与健康匹配判断。"""
    item = services.GATEWAYS[0]
    env = services._gateway_env(tmp_path, {
        "detector": "rules", "mode": "observe", "threshold": 0.7, "model_id": "demo",
    }, item)
    assert env["GATEWAY_DETECTOR"] == "rules"
    assert env["GATEWAY_MODEL_PROFILE"] == ""
    assert env["GATEWAY_UPSTREAMS"] == item[2]
    assert env["GATEWAY_THRESHOLD"] == "0.7"

    settings = {"detector": "rules", "mode": "observe", "threshold": 0.7, "model_id": ""}
    health = {"ok": True, "detector": "rules", "mode": "observe", "threshold": 0.7, "upstreams": {"x": "y"}}
    assert services._gateway_matches(health, settings)
    assert not services._gateway_matches({**health, "mode": "block"}, settings)
    assert not services._gateway_matches({**health, "upstreams": {}}, settings)


def test_restart_gateways_spawns_all_ports_with_mocked_processes(tmp_path, monkeypatch):
    """测试 restart_gateways 会停止旧网关、为六个端口启动进程并写入 PID 文件。"""
    stopped_ports: list[int] = []
    spawned: list[list[str]] = []

    monkeypatch.setattr(services, "stop_listener", lambda port, marker: stopped_ports.append(port) or False)
    monkeypatch.setattr(services, "project_python", lambda root: "python")

    def fake_spawn(argv, cwd, env, stdout_path, stderr_path):
        spawned.append(argv)
        return 1000 + len(spawned)

    monkeypatch.setattr(services, "spawn_background", fake_spawn)
    monkeypatch.setattr(services, "_wait_gateways", lambda settings, timeout=30: {"ok": True})

    settings = {"detector": "rules", "mode": "block", "threshold": 0.5, "model_id": ""}
    result = services.restart_gateways(tmp_path, settings, log=lambda _message: None)
    assert result == {"ok": True}
    assert stopped_ports == list(services.GATEWAY_PORTS)
    assert len(spawned) == len(services.GATEWAY_PORTS)
    assert all("gateway.proxy:app" in " ".join(argv) for argv in spawned)
    for port in services.GATEWAY_PORTS:
        assert (tmp_path / "logs" / "gateways" / "pids" / f"{port}.pid").is_file()


def test_docker_runner_native_command(tmp_path):
    """测试 DockerRunner 原生模式的命令行与工作目录构造。"""
    runner = DockerRunner("native", docker="docker")
    command, cwd, _env = runner._command(["compose", "up", "-d"], tmp_path)
    assert command == ["docker", "compose", "up", "-d"]
    assert cwd == tmp_path
    assert runner.description.startswith("原生 Docker")


def test_detect_docker_prefers_wsl_on_windows(monkeypatch):
    """Windows 上 WSL Docker 可用时优先走 WSL，避免原生 Compose 传入 Windows 挂载路径。"""
    probes = []
    monkeypatch.setattr(docker_module.os, "name", "nt")
    monkeypatch.setattr(docker_module.shutil, "which", lambda name: {"docker": "docker.exe", "wsl.exe": "wsl.exe"}.get(name))
    monkeypatch.setattr(docker_module, "wsl_distro", lambda: "DockerEngine")
    monkeypatch.setattr(docker_module, "_run_probe", lambda cmd: probes.append(cmd) or cmd[:1] == ["wsl.exe"])
    runner = docker_module.detect_docker()
    assert runner.mode == "wsl"
    assert runner.distro == "DockerEngine"
    assert probes == [["wsl.exe", "-d", "DockerEngine", "-e", "docker", "info"]]


def test_detect_docker_falls_back_to_native_on_windows(monkeypatch):
    """WSL Docker 不可用时回退到本机 docker CLI（例如 Docker Desktop）。"""
    probes = []
    monkeypatch.setattr(docker_module.os, "name", "nt")
    monkeypatch.setattr(docker_module.shutil, "which", lambda name: {"docker": "docker.exe", "wsl.exe": "wsl.exe"}.get(name))
    monkeypatch.setattr(docker_module, "wsl_distro", lambda: "DockerEngine")
    monkeypatch.setattr(docker_module, "_run_probe", lambda cmd: probes.append(cmd) or cmd[:1] == ["docker.exe"])
    runner = docker_module.detect_docker()
    assert runner.mode == "native"
    assert runner.docker == "docker.exe"
    assert [cmd[:1] for cmd in probes] == [["wsl.exe"], ["docker.exe"]]


def test_windows_batch_wrappers_are_ascii_only():
    """根目录 .bat 只保留 ASCII：cmd.exe 会在 UTF-8 中文注释/提示处错位解析并执行残余文本。"""
    root = Path(__file__).resolve().parents[1]
    for name in ("start-artex-advloop.bat", "stop-artex-advloop.bat", "deploy-artex-advloop.bat"):
        data = (root / name).read_bytes()
        data.decode("ascii")
        assert b"\r\n" in data and b"-Interactive" in data


def test_linux_shell_wrappers_use_lf_and_delegate():
    """根目录 .sh 一键脚本必须为 LF 换行并委托给 scripts/*.sh 启动器包装。"""
    root = Path(__file__).resolve().parents[1]
    expected = {
        "start-artex-advloop.sh": ("scripts/up.sh", "scripts/down.sh", "STOP"),
        "stop-artex-advloop.sh": ("scripts/down.sh",),
        "deploy-artex-advloop.sh": ("scripts/bootstrap.sh", "scripts/up.sh"),
    }
    for name, needles in expected.items():
        data = (root / name).read_bytes()
        assert data.startswith(b"#!/usr/bin/env bash")
        assert b"\r\n" not in data, f"{name} 含 CRLF，Linux 上 bash 会解析失败"
        text = data.decode("utf-8")
        for needle in needles:
            assert needle in text, f"{name} 缺少 {needle}"
        if os.name != "nt":
            assert os.access(root / name, os.X_OK), f"{name} 缺少执行权限"


def test_cli_preflight_json(tmp_path, monkeypatch, capsys):
    """测试 ``advloop preflight --json`` 在合法最小项目上输出 JSON 且返回 0。"""
    monkeypatch.delenv("ADVLOOP_ENV_FILE", raising=False)
    (tmp_path / ".env").write_text("ADVLOOP_WSL_DISTRO=DockerEngine\n", encoding="utf-8")
    config = tmp_path / "config"
    config.mkdir()
    (config / "models.json").write_text(json.dumps({
        "schema_version": 1,
        "default_profile": "demo",
        "profiles": [{
            "id": "demo", "name": "Demo", "adapter": "http-v1", "base_url": "http://127.0.0.1:9000",
        }],
    }), encoding="utf-8")
    monkeypatch.setattr(services, "detect_docker", lambda: DockerRunner("native", docker="docker"))
    code = launcher_cli.main(["--root", str(tmp_path), "preflight", "--skip-wsl", "--skip-ports", "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    levels = {entry["item"]: entry["level"] for entry in payload["items"]}
    assert levels["models"] == "ok"
    assert levels["docker-transport"] == "ok"


def test_dashboard_restart_gateways_delegates_to_launcher(monkeypatch):
    """测试 dashboard._restart_gateways 调用共享启动器的 restart_gateways 并透传设置。"""
    from dashboard import server

    calls = []
    expected = {"sqli-labs": {"ok": True}}

    def fake_restart(root, settings, log=None, timeout=30):
        calls.append((root, settings, timeout))
        return expected

    monkeypatch.setattr(server, "restart_gateway_processes", fake_restart)
    settings = {"detector": "rules", "mode": "block", "threshold": 0.5, "model_id": "", "model_timeout_s": 3.0}
    assert server._restart_gateways(settings) == expected
    assert calls == [(server.ROOT, settings, 30)]
