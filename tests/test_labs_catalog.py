# 测试模块：靶场目录与启停控制（dashboard.labs）
# 测试目标：
#   1. candidate 状态的靶场默认禁用，不出现在生效的 LABS 中但仍可在目录列表看到；
#      已集成靶场的 start_cmd 中 {wsl_root} 会被解析为实际挂载路径（如 /mnt/...）；
#   2. 对禁用候选或未知靶场调用 start 会失败并返回中文错误提示；
#   3. set_enabled 启用/禁用会持久化到本地 local/labs.json 覆盖文件，reload 后仍生效；
#      启用但未接入部署脚本时 start 仍拒绝；
#   4. LABS_ENABLED / LABS_DISABLED 环境变量可为当前会话临时覆盖启用/禁用状态；
#   5. 仓库自带的 catalog.json 中所有靶场默认都为禁用。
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
    """隔离 labs 模块：把目录与覆盖文件重定向到临时路径，清除环境变量覆盖，
    并在测试前后 reload 使全局状态恢复。"""
    catalog = tmp_path / "catalog.json"
    # 最小目录：alpha 为已集成且启用；beta 为候选且禁用、无部署命令、带 scenarios 字段
    catalog.write_text(
        json.dumps({
            "version": 1,
            "labs": {
                "alpha": {
                    "name": "Alpha", "enabled": True, "status": "integrated",
                    "health_url": "", "start_cmd": "bash {wsl_root}/scripts/alpha.sh", "stop_cmd": "true",
                    "language": "PHP", "database": "MariaDB",
                },
                "beta": {
                    "name": "Beta", "enabled": False, "status": "candidate",
                    "language": "Python", "database": "PostgreSQL", "scenarios": ["blind"],
                },
            },
        }),
        encoding="utf-8",
    )
    monkeypatch.setattr(labs, "CATALOG_PATH", catalog)
    monkeypatch.setattr(labs, "OVERRIDE_PATH", tmp_path / "local" / "labs.json")
    # 清除环境变量，避免宿主环境干扰默认行为测试
    monkeypatch.delenv("LABS_ENABLED", raising=False)
    monkeypatch.delenv("LABS_DISABLED", raising=False)
    labs.reload()
    yield catalog
    monkeypatch.undo()
    labs.reload()


def test_candidates_are_disabled_by_default(isolated):
    """测试 candidate 靶场默认不生效，且已集成靶场的启动命令会展开 {wsl_root}。

    构造：见 isolated fixture（alpha 启用、beta 候选禁用）。
    预期：LABS 仅含 alpha；beta 仍存在于 CATALOG 但 get 返回 None；
    list_catalog 中 beta.enabled=False、catalog_status="candidate"、alpha.enabled=True；
    alpha.start_cmd 不含 "{wsl_root}" 且展开为本机对应的仓库根路径（Windows 下为 /mnt/...）。
    """
    assert set(labs.LABS) == {"alpha"}
    assert "beta" in labs.CATALOG
    assert labs.get("beta") is None
    catalog = {item["lab_id"]: item for item in labs.list_catalog()}
    assert catalog["beta"]["enabled"] is False
    assert catalog["beta"]["catalog_status"] == "candidate"
    assert catalog["alpha"]["enabled"] is True
    assert "{wsl_root}" not in labs.LABS["alpha"].start_cmd
    expected_root = labs._wsl_root()
    assert labs.LABS["alpha"].start_cmd == f"bash {expected_root}/scripts/alpha.sh"
    if os.name == "nt":
        assert labs.LABS["alpha"].start_cmd.startswith("bash /mnt/")


def test_start_refuses_disabled_candidate(isolated):
    """测试对禁用候选靶场和未知靶场调用 start 均返回失败及对应错误文案。

    预期：start("beta") 返回 ok=False 且 error 含“未启用”；
    start("missing") 的 error 为“未知靶场”。
    """
    result = labs.start("beta")
    assert result["ok"] is False
    assert "未启用" in result["error"]
    assert labs.start("missing")["error"] == "未知靶场"


def test_enable_disable_persists_local_override(isolated):
    """测试启用/禁用靶场会写入本地覆盖文件并在 reload 后持续生效。

    构造：调用 set_enabled("beta", True) 后重新 reload；再调用 set_enabled("beta", False)。
    预期：
      - set_enabled 返回 ok/enabled=True，beta 出现在 LABS 中；
      - OVERRIDE_PATH 文件内容为 {"enabled": {"beta": True}}；
      - reload 后 beta 仍在 LABS；
      - beta 没有 start_cmd，启用后 start 仍失败并提示“尚未接入部署脚本”；
      - 禁用后 beta 从 LABS 中移除。
    """
    result = labs.set_enabled("beta", True)
    assert result["ok"] is True and result["enabled"] is True
    assert "beta" in labs.LABS
    saved = json.loads(labs.OVERRIDE_PATH.read_text(encoding="utf-8"))
    assert saved["enabled"]["beta"] is True

    # 重新加载后仍能看到该候选靶场处于启用状态。
    labs.reload()
    assert "beta" in labs.LABS

    # 启用并不代表已具备启动脚本。
    start = labs.start("beta")
    assert start["ok"] is False and "尚未接入部署脚本" in start["error"]

    labs.set_enabled("beta", False)
    assert "beta" not in labs.LABS


def test_env_override_enables_candidate_for_session(isolated, monkeypatch):
    """测试环境变量 LABS_ENABLED / LABS_DISABLED 对当前会话的临时启停覆盖。

    构造：设置 LABS_ENABLED=beta 并 reload -> beta 生效；
    再设置 LABS_DISABLED=beta 并 reload -> beta 被禁用。
    预期：两次 reload 后 beta 的生效状态与前述一致。
    """
    monkeypatch.setenv("LABS_ENABLED", "beta")
    labs.reload()
    assert "beta" in labs.LABS
    # 禁用变量优先级更高，可将候选靶场关闭
    monkeypatch.setenv("LABS_DISABLED", "beta")
    labs.reload()
    assert "beta" not in labs.LABS


def test_shipped_catalog_defaults_all_labs_to_disabled():
    """测试仓库发布的 catalog.json 中所有靶场默认 enabled=False（需显式启用）。

    构造：直接读取 labs.LABS_ROOT / catalog.json。
    预期：labs 非空，且每个条目的 enabled 字段显式为 False。
    """
    data = json.loads((labs.LABS_ROOT / "catalog.json").read_text(encoding="utf-8"))
    assert data["labs"]
    assert all(entry.get("enabled") is False for entry in data["labs"].values())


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
