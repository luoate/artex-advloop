# 测试模块：靶场目录与启停控制（dashboard.labs）
# 测试目标：
#   1. 目录中的已接入与候选靶场都会出现在 CATALOG；已集成靶场的 start_cmd 中
#      {wsl_root} 会被解析为实际挂载路径（如 /mnt/...）；
#   2. list_catalog 输出 catalog_status / can_run / can_reset 等字段，不再包含旧 enabled 字段；
#   3. 对未接入部署脚本的候选靶场或未知靶场调用 start 会失败并返回中文错误提示；
#   4. 实验按需启动只允许 integrated 且同时具备 start_cmd 与 stop_cmd 的靶场；
#   5. 仓库自带的 catalog.json 不再包含旧 enabled 字段，已接入靶场均配置启停命令。
from __future__ import annotations

import json
import os
import socket
import time

import pytest

from dashboard import labs
from gateway.detector.adapters import shared_probe_client


@pytest.fixture
def isolated(tmp_path, monkeypatch):
    """隔离 labs 模块：把目录重定向到临时路径，并在测试前后 reload 使全局状态恢复。"""
    catalog = tmp_path / "catalog.json"
    # 最小目录：alpha 为已集成且带启停命令；beta 为候选、无部署命令、带 scenarios 字段
    catalog.write_text(
        json.dumps({
            "version": 1,
            "labs": {
                "alpha": {
                    "name": "Alpha", "status": "integrated",
                    "health_url": "", "start_cmd": "bash {wsl_root}/scripts/alpha.sh", "stop_cmd": "true",
                    "language": "PHP", "database": "MariaDB",
                },
                "beta": {
                    "name": "Beta", "status": "candidate",
                    "language": "Python", "database": "PostgreSQL", "scenarios": ["blind"],
                },
            },
        }),
        encoding="utf-8",
    )
    monkeypatch.setattr(labs, "CATALOG_PATH", catalog)
    labs.reload()
    yield catalog
    monkeypatch.undo()
    labs.reload()


def test_catalog_lists_integrated_and_candidate(isolated):
    """测试目录加载、{wsl_root} 展开以及 list_catalog 的输出字段。

    构造：见 isolated fixture（alpha 已接入、beta 候选）。
    预期：CATALOG 含 alpha 与 beta；list_catalog 中 beta.catalog_status="candidate"、
    can_run=False，alpha.catalog_status="integrated"、can_run=True；
    输出不再含 enabled；alpha.start_cmd 展开为本机对应的仓库根路径（Windows 下为 /mnt/...）。
    """
    assert set(labs.CATALOG) == {"alpha", "beta"}
    catalog = {item["lab_id"]: item for item in labs.list_catalog()}
    assert catalog["beta"]["catalog_status"] == "candidate"
    assert catalog["beta"]["can_run"] is False
    assert catalog["alpha"]["catalog_status"] == "integrated"
    assert catalog["alpha"]["can_run"] is True
    assert "enabled" not in catalog["beta"]
    assert "{wsl_root}" not in labs.CATALOG["alpha"].start_cmd
    expected_root = labs._wsl_root()
    assert labs.CATALOG["alpha"].start_cmd == f"bash {expected_root}/scripts/alpha.sh"
    if os.name == "nt":
        assert labs.CATALOG["alpha"].start_cmd.startswith("bash /mnt/")


def test_start_refuses_candidate_and_unknown(isolated):
    """测试对候选靶场和未知靶场调用 start 均返回失败及对应错误文案。"""
    result = labs.start("beta")
    assert result["ok"] is False
    assert "尚未接入部署脚本" in result["error"]
    assert labs.start("missing")["error"] == "未知靶场"


def test_start_for_experiment_requires_integrated_commands(isolated):
    """实验按需启动只允许 integrated 且同时具备 start_cmd/stop_cmd 的靶场。"""
    result = labs.start_for_experiment("beta")
    assert result["ok"] is False and "尚未接入完整的启动与停止流程" in result["error"]
    assert labs.start_for_experiment("missing")["error"] == "未知靶场"


def test_shipped_catalog_has_no_legacy_enabled_field():
    """测试仓库发布的 catalog.json 已移除旧 enabled 字段，已接入靶场均配置启停命令。

    构造：直接读取 labs.LABS_ROOT / catalog.json。
    预期：labs 非空；所有条目都不含 enabled 字段；integrated 靶场具备 start_cmd/stop_cmd/reset_cmd。
    """
    data = json.loads((labs.LABS_ROOT / "catalog.json").read_text(encoding="utf-8"))
    assert data["labs"]
    assert all("enabled" not in entry for entry in data["labs"].values())
    integrated = [entry for entry in data["labs"].values() if entry.get("status") == "integrated"]
    assert integrated
    assert all(entry.get("start_cmd") and entry.get("stop_cmd") and entry.get("reset_cmd") for entry in integrated)


def test_health_fast_fails_on_closed_local_port():
    """本机端口未监听时健康探测应在短连接超时内返回不可用。"""
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    spec = labs.LabSpec(
        lab_id="closed", name="Closed", kind="docker",
        health_url=f"http://127.0.0.1:{port}/", start_cmd="", stop_cmd="",
    )
    with shared_probe_client():
        pass
    started = time.perf_counter()
    assert labs.health(spec, 1.0) == {"ok": False, "status": 0}
    assert time.perf_counter() - started < 0.8


def test_list_catalog_health_cache_reuses_and_invalidates(isolated, monkeypatch):
    """目录健康探测在 TTL 内复用缓存，启停操作与重载目录都会主动失效。"""
    isolated.write_text(json.dumps({
        "version": 1,
        "labs": {
            "alpha": {
                "name": "Alpha", "status": "integrated",
                "health_url": "http://lab.invalid/health",
                "start_cmd": "start-alpha", "stop_cmd": "stop-alpha", "reset_cmd": "reset-alpha",
            },
        },
    }), encoding="utf-8")
    labs.reload()
    running = {"value": False}
    probes = []

    def fake_health(spec, timeout_s=3.0):
        probes.append(spec.lab_id)
        return {"ok": running["value"], "status": 200 if running["value"] else 0}

    def fake_run(script, timeout=180):
        running["value"] = True
        return {"ok": True, "error": "", "output": ""}

    monkeypatch.setattr(labs, "health", fake_health)
    monkeypatch.setattr(labs, "_run", fake_run)
    assert labs.list_catalog()[0]["running"] is False
    assert labs.list_catalog()[0]["running"] is False
    assert probes == ["alpha"]

    started = labs.start("alpha")
    assert started["ok"] is True and started["running"] is True
    assert labs.list_catalog()[0]["running"] is True
    assert probes == ["alpha"] * 4

    labs.reload()
    assert labs.list_catalog()[0]["running"] is True
    assert probes == ["alpha"] * 5


def test_list_catalog_health_cache_expires(isolated, monkeypatch):
    """缓存 TTL 为 0 时每次目录读取都会重新探测。"""
    isolated.write_text(json.dumps({
        "version": 1,
        "labs": {
            "alpha": {
                "name": "Alpha", "status": "integrated",
                "health_url": "http://lab.invalid/health",
                "start_cmd": "start-alpha", "stop_cmd": "stop-alpha",
            },
        },
    }), encoding="utf-8")
    labs.reload()
    calls = []
    monkeypatch.setattr(
        labs, "health",
        lambda spec, timeout_s=3.0: calls.append(spec.lab_id) or {"ok": False, "status": 0},
    )
    monkeypatch.setattr(labs, "HEALTH_CACHE_TTL", 0.0)
    labs.list_catalog()
    labs.list_catalog()
    assert calls == ["alpha", "alpha"]
