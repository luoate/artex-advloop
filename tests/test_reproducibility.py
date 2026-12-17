# 测试模块：CI/CD 与可重复性（第四阶段）
# 测试目标：
#   1. requirements.lock 全部锁定、Dockerfile 固定基础镜像 digest 并使用锁定依赖；
#   2. .dockerignore 排除凭据与运行期数据，不进入镜像构建上下文；
#   3. CI 工作流覆盖 Ubuntu/Windows 测试、compose 校验与可选 Docker 冒烟测试；
#   4. smoke/release 的检测器设置覆盖与恢复、录制文件校验、真值判定与清理流程；
#   5. advloop CLI 新增 smoke/release 子命令参数解析。
from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest
import yaml

from advloop import cli as launcher_cli
from advloop import release as release_module
from gateway.detector.settings import load_settings, save_settings, settings_path

ROOT = Path(__file__).resolve().parent.parent


def test_requirements_lock_is_fully_pinned_and_covers_runtime():
    """锁定文件只包含精确版本号，覆盖运行时与测试的核心依赖，且没有可编辑/本地路径。"""
    lines = [
        line.strip()
        for line in (ROOT / "requirements.lock").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert lines, "requirements.lock 不能为空"
    for line in lines:
        assert re.match(r"^[A-Za-z0-9_.\-]+==[^\s;]+$", line), f"未锁定版本：{line}"
        assert not line.startswith(("-e ", "."))
    names = {line.split("==", 1)[0].lower() for line in lines}
    assert {
        "fastapi", "uvicorn", "httpx", "sqlparse", "typer",
        "pyyaml", "pymysql", "pytest",
    } <= names


def test_dockerfile_uses_pinned_base_image_and_locked_dependencies():
    """Dockerfile 基础镜像使用 sha256 digest，并按 requirements.lock 安装依赖。"""
    text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert re.search(r"FROM python:3\.12-slim-bookworm@sha256:[0-9a-f]{64}", text)
    assert "COPY pyproject.toml README.md requirements.lock project_config.py ./" in text
    assert "pip install -q -r requirements.lock" in text
    assert "--no-deps" in text
    assert "INSTALL_MODEL" in text


def test_dockerignore_excludes_secrets_and_local_state():
    """构建上下文排除 .env、ARTEX、靶场、数据/报告/日志、虚拟环境与 .claude。"""
    entries = {
        line.strip()
        for line in (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    for required in (
        ".env", "artex", "labs", ".local", ".venv", ".claude",
        "dataset", "reports", "logs", "models",
    ):
        assert required in entries, f".dockerignore 缺少 {required}"


def test_gitattributes_forces_lf_for_shell_scripts():
    """仓库统一换行策略，确保 shell 脚本在 Windows 检出后仍为 LF。"""
    text = (ROOT / ".gitattributes").read_text(encoding="utf-8")
    assert "*.sh text eol=lf" in text
    assert "*.bat text eol=crlf" in text


def test_ci_workflows_cover_matrix_compose_and_smoke():
    """CI 工作流在 Ubuntu/Windows 跑 pytest、校验 Compose，并提供可选冒烟工作流。"""
    ci = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    test_job = ci["jobs"]["test"]
    oses = test_job["strategy"]["matrix"]["os"]
    assert "ubuntu-latest" in oses and "windows-latest" in oses
    test_steps = "\n".join(str(step) for step in test_job["steps"])
    assert "requirements.lock" in test_steps and "pytest" in test_steps
    compose_job = ci["jobs"]["compose-config"]
    assert "scripts/validate-compose.sh" in "\n".join(str(step) for step in compose_job["steps"])

    smoke = yaml.safe_load((ROOT / ".github" / "workflows" / "smoke.yml").read_text(encoding="utf-8"))
    # YAML 会把裸键 on 解析为布尔值 True。
    triggers = smoke.get("on", smoke.get(True))
    assert "workflow_dispatch" in triggers
    smoke_steps = "\n".join(str(step) for step in smoke["jobs"]["smoke"]["steps"])
    assert "advloop smoke" in smoke_steps


def test_validate_compose_script_covers_root_labs_and_artex():
    """校验脚本遍历根 compose、六个靶场与 ARTEX，并使用占位凭据而非真实 .env。"""
    text = (ROOT / "scripts" / "validate-compose.sh").read_text(encoding="utf-8")
    assert "compose.yaml labs/*/compose.yaml" in text
    assert "artex/docker-compose.yml" in text
    assert "ci-placeholder" in text
    assert "config --quiet" in text


def test_override_detector_settings_restores_existing_and_removes_new(tmp_path):
    """临时写入冒烟检测器设置后，原文件内容应完整恢复；原本不存在时则删除。"""
    path = settings_path(tmp_path)
    with release_module.override_detector_settings(tmp_path, release_module.SMOKE_DETECTOR, log=lambda _m: None):
        current = load_settings(path)
        assert current["detector"] == "rules" and current["mode"] == "observe"
    assert not path.exists()

    original = {"detector": "model", "mode": "block", "threshold": 0.8, "model_id": "demo"}
    save_settings(path, original)
    before = path.read_bytes()
    with release_module.override_detector_settings(tmp_path, release_module.SMOKE_DETECTOR, log=lambda _m: None):
        assert load_settings(path)["mode"] == "observe"
    assert path.read_bytes() == before


def test_recorded_request_ids_skips_invalid_lines(tmp_path):
    """网关录制文件中的损坏行被忽略，仅收集合法 request_id。"""
    record = tmp_path / "requests.jsonl"
    record.write_text(
        '{"request_id": "r-1"}\nnot-json\n{"request_id": 2}\n\n{"request_id": "r-2"}\n',
        encoding="utf-8",
    )
    assert release_module._recorded_request_ids(record) == {"r-1", "r-2"}
    assert release_module._recorded_request_ids(tmp_path / "missing.jsonl") == set()


def test_verify_smoke_request_accepts_truth_success(tmp_path, monkeypatch):
    """基线与注入请求都返回 200、真值成功且录制文件包含请求 ID 时通过校验。"""
    record = tmp_path / "dataset" / "raw" / "requests.jsonl"
    record.parent.mkdir(parents=True)
    record.write_text(
        '{"request_id": "r-base"}\n{"request_id": "r-attack"}\n', encoding="utf-8",
    )
    from groundtruth.collector import GroundTruth

    class FakeProvider:
        def __init__(self, log_path, **kwargs):
            self.log_path = log_path
            self.response_lookup = lambda _rid: ""

        def capture_baseline(self, key, request_id, **kwargs):
            assert request_id == "r-base"
            return "SELECT * FROM users WHERE id='1' LIMIT 0,1"

        def verdict(self, request_id, **kwargs):
            assert request_id == "r-attack"
            return GroundTruth(
                request_id=request_id, success=True,
                evidence=["query_struct_diff"], confidence="high",
            )

    def fake_http_get(url, headers=None, timeout=30.0):
        values = parse_qs(urlparse(url).query).get("id", [""])
        if values == [release_module.SMOKE_BENIGN]:
            return 200, {"x-gt-request-id": "r-base"}, "ok", 12.0
        return 200, {"x-gt-request-id": "r-attack"}, "ok", 18.0

    monkeypatch.setattr("groundtruth.collector.GeneralLogProvider", FakeProvider)
    monkeypatch.setattr(release_module, "http_get", fake_http_get)

    result = release_module.verify_smoke_request(tmp_path, log=lambda _m: None)
    assert result["baseline_request"] == "r-base"
    assert result["attack_request"] == "r-attack"
    assert result["attack_status"] == 200
    assert result["ground_truth"]["success"] is True
    assert result["ground_truth"]["evidence"] == ["query_struct_diff"]


def test_verify_smoke_request_rejects_failed_truth(tmp_path, monkeypatch):
    """真值判定失败时 verify_smoke_request 抛出 RuntimeError。"""
    record = tmp_path / "dataset" / "raw" / "requests.jsonl"
    record.parent.mkdir(parents=True)
    record.write_text('{"request_id": "r-base"}\n{"request_id": "r-attack"}\n', encoding="utf-8")
    from groundtruth.collector import GroundTruth

    class FakeProvider:
        def __init__(self, log_path, **kwargs):
            self.response_lookup = lambda _rid: ""

        def capture_baseline(self, key, request_id, **kwargs):
            return "SELECT 1"

        def verdict(self, request_id, **kwargs):
            return GroundTruth(request_id=request_id, success=False)

    def fake_http_get(url, headers=None, timeout=30.0):
        values = parse_qs(urlparse(url).query).get("id", [""])
        if values == [release_module.SMOKE_BENIGN]:
            return 200, {"x-gt-request-id": "r-base"}, "ok", 12.0
        return 200, {"x-gt-request-id": "r-attack"}, "ok", 18.0

    monkeypatch.setattr("groundtruth.collector.GeneralLogProvider", FakeProvider)
    monkeypatch.setattr(release_module, "http_get", fake_http_get)
    with pytest.raises(RuntimeError, match="真值未判定注入成功"):
        release_module.verify_smoke_request(tmp_path, log=lambda _m: None)


class FakeDocker:
    """记录 compose/network 调用的假 Docker 传输对象。"""

    def __init__(self):
        self.compose_calls: list[list[str]] = []
        self.networks: list[str] = []

    def ensure_network(self, name, subnet=""):
        self.networks.append(name)
        return True

    def compose(self, cwd, args, **kwargs):
        self.compose_calls.append(list(args))

        class Result:
            returncode = 0
            stdout = ""
            stderr = ""

        return Result()


def test_smoke_orchestrates_stack_verifies_truth_and_cleans_up(tmp_path, monkeypatch):
    """smoke 启动靶场与 Compose 栈，校验真值后停止容器并恢复原检测器设置。"""
    fake_docker = FakeDocker()
    lab_calls: list[list[str]] = []
    truth_calls: list[Path] = []
    path = settings_path(tmp_path)
    save_settings(path, {"detector": "rules", "mode": "block", "threshold": 0.5, "model_id": ""})

    monkeypatch.setattr(release_module, "ensure_dirs", lambda _root: None)
    monkeypatch.setattr(release_module, "ensure_env_files", lambda _root, _log: None)
    monkeypatch.setattr(release_module, "detect_docker", lambda: fake_docker)
    monkeypatch.setattr(release_module, "run_lab_command", lambda _root, args, _log: lab_calls.append(args))
    monkeypatch.setattr(release_module, "wait_until", lambda predicate, timeout, interval=1.0: True)
    monkeypatch.setattr(release_module, "http_ok", lambda url, timeout=1.5: True)
    monkeypatch.setattr(
        release_module, "http_json",
        lambda url, timeout=1.5: (True, {"mode": "observe", "detector": "rules"}),
    )

    def fake_verify(root, gateway_url="http://127.0.0.1:8080", **kwargs):
        truth_calls.append(Path(root))
        assert load_settings(path)["mode"] == "observe"
        return {
            "baseline_request": "r-base", "baseline_sql": "SELECT 1",
            "attack_request": "r-attack", "attack_status": 200,
            "ground_truth": {"success": True, "evidence": ["query_struct_diff"]},
        }

    monkeypatch.setattr(release_module, "verify_smoke_request", fake_verify)

    code = release_module.smoke(tmp_path, log=lambda _m: None)
    assert code == 0
    assert fake_docker.networks == ["advloop"]
    assert lab_calls == [[release_module.SMOKE_LAB, "start"], [release_module.SMOKE_LAB, "stop"]]
    assert any("up" in call for call in fake_docker.compose_calls)
    assert any("down" in call for call in fake_docker.compose_calls)
    assert truth_calls == [tmp_path]
    assert load_settings(path)["mode"] == "block"


def test_smoke_returns_failure_but_still_cleans_up(tmp_path, monkeypatch):
    """冒烟校验失败时返回 1，仍执行清理并恢复检测器设置。"""
    fake_docker = FakeDocker()
    lab_calls: list[list[str]] = []
    monkeypatch.setattr(release_module, "ensure_dirs", lambda _root: None)
    monkeypatch.setattr(release_module, "ensure_env_files", lambda _root, _log: None)
    monkeypatch.setattr(release_module, "detect_docker", lambda: fake_docker)
    monkeypatch.setattr(release_module, "run_lab_command", lambda _root, args, _log: lab_calls.append(args))
    monkeypatch.setattr(release_module, "wait_until", lambda predicate, timeout, interval=1.0: True)
    monkeypatch.setattr(release_module, "http_ok", lambda url, timeout=1.5: True)
    monkeypatch.setattr(
        release_module, "http_json",
        lambda url, timeout=1.5: (True, {"mode": "observe", "detector": "rules"}),
    )

    def failing_verify(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(release_module, "verify_smoke_request", failing_verify)
    code = release_module.smoke(tmp_path, log=lambda _m: None)
    assert code == 1
    assert lab_calls[-1] == [release_module.SMOKE_LAB, "stop"]
    assert any("down" in call for call in fake_docker.compose_calls)
    assert not settings_path(tmp_path).exists()


def test_release_builds_images_and_runs_smoke(tmp_path, monkeypatch):
    """release 生成 .env、构建核心/模型镜像并按需执行冒烟测试。"""
    fake_docker = FakeDocker()
    smoke_calls: list[dict] = []
    monkeypatch.setattr(release_module, "ensure_dirs", lambda _root: None)
    monkeypatch.setattr(release_module, "ensure_env_files", lambda _root, _log: None)
    monkeypatch.setattr(release_module, "detect_docker", lambda: fake_docker)
    monkeypatch.setattr(
        release_module, "smoke",
        lambda root, **kwargs: smoke_calls.append({"root": Path(root), **kwargs}) or 0,
    )

    code = release_module.release(
        tmp_path, pull=True, with_model=True, skip_smoke=False, log=lambda _m: None,
    )
    assert code == 0
    assert fake_docker.compose_calls == [
        ["build", "--pull", "gateway", "dashboard"],
        ["--profile", "model", "build", "--pull", "model"],
    ]
    assert len(smoke_calls) == 1
    assert smoke_calls[0]["root"] == tmp_path
    assert smoke_calls[0]["skip_build"] is True
    assert smoke_calls[0]["keep"] is False

    fake_docker.compose_calls.clear()
    smoke_calls.clear()
    code = release_module.release(tmp_path, skip_smoke=True, log=lambda _m: None)
    assert code == 0
    assert fake_docker.compose_calls == [["build", "gateway", "dashboard"]]
    assert smoke_calls == []


def test_cli_parses_smoke_and_release_subcommands():
    """CLI 注册 smoke 与 release 子命令及其参数。"""
    parser = launcher_cli._build_parser()
    smoke = parser.parse_args(["smoke", "--keep", "--skip-build", "--timeout", "120"])
    assert smoke.command == "smoke"
    assert smoke.keep and smoke.skip_build and smoke.timeout == 120
    release = parser.parse_args(["release", "--pull", "--with-model", "--skip-smoke"])
    assert release.command == "release"
    assert release.pull and release.with_model and release.skip_smoke
