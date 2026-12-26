# 测试模块：统一 Compose 与共享网络（第三阶段）
# 测试目标：
#   1. 根 compose.yaml 定义 gateway/dashboard 与可选 model profile，并使用共享网络 advloop；
#   2. 六个靶场 ingress 都接入外部网络 advloop 且设置与网关定义一致的服务别名；
#   3. ARTEX 服务加入 advloop 外部网络；
#   4. gateway.ports 在 compose 模式下使用服务名上游，不再出现 127.0.0.1；
#   5. gateway.multi 为每个网关注入正确的上游环境变量；
#   6. DockerRunner.ensure_network 在网络不存在时创建、存在时不重复创建。
from __future__ import annotations

from pathlib import Path

import yaml

import pytest

from advloop import docker as docker_module
from advloop import services
from advloop.docker import DockerRunner, restart_compose_service
from gateway import multi
from gateway.ports import COMPOSE_GATEWAYS, HOST_GATEWAYS, gateway_definitions

ROOT = Path(__file__).resolve().parent.parent
LAB_ALIASES = {
    "sqli-labs": "sqli-labs",
    "dvna": "dvna",
    "dvwa": "dvwa",
    "juice-shop": "juice-shop",
    "bwapp": "bwapp",
    "vulnado": "vulnado",
    "nodegoat": "nodegoat",
    "ssti": "ssti",
    "webgoat": "webgoat",
    "django-nv": "django-nv",
    "vulnerableapp": "vulnerableapp",
}


def test_root_compose_defines_core_services_and_network():
    """根 compose.yaml 包含 gateway/dashboard，网关暴露 8080-8088 并加入 advloop。"""
    data = yaml.safe_load((ROOT / "compose.yaml").read_text(encoding="utf-8"))
    assert data["name"] == "advloop"
    assert set(data["services"]) == {"gateway", "dashboard"}
    assert data["networks"]["advloop"]["name"] == "advloop"
    subnet = data["networks"]["advloop"]["ipam"]["config"][0]["subnet"]
    assert "172.16.254.0/24" in subnet
    gateway = data["services"]["gateway"]
    assert gateway["environment"]["ADVLOOP_NETWORK_MODE"] == "compose"
    assert any("8080-8089" in str(port) for port in gateway["ports"])
    assert any("8091" in str(port) for port in gateway["ports"])
    assert any("8093" in str(port) for port in gateway["ports"])
    assert "advloop" in gateway["networks"]
    assert "advloop" in data["services"]["dashboard"]["networks"]


def test_dashboard_port_binding_respects_console_host():
    """dashboard 宿主端口绑定由 CONSOLE_HOST 控制，0.0.0.0 时允许局域网访问。"""
    data = yaml.safe_load((ROOT / "compose.yaml").read_text(encoding="utf-8"))
    dashboard = data["services"]["dashboard"]
    assert dashboard["ports"] == [
        "${CONSOLE_HOST:-127.0.0.1}:${CONSOLE_PORT:-8090}:8090",
    ]
    assert dashboard["environment"]["CONSOLE_HOST"] == "0.0.0.0"


def test_all_labs_join_advloop_network_with_alias():
    """六个靶场的 ingress 服务都接入外部网络 advloop 并声明服务别名。"""
    for lab_id, alias in LAB_ALIASES.items():
        data = yaml.safe_load((ROOT / "labs" / lab_id / "compose.yaml").read_text(encoding="utf-8"))
        networks = data["networks"]
        assert networks["advloop"]["external"] is True
        assert networks["advloop"]["name"] == "advloop"
        ingress_name = "vulnado-ingress" if lab_id == "vulnado" else "ingress"
        ingress = data["services"][ingress_name]
        if isinstance(ingress["networks"], list):
            assert "advloop" in ingress["networks"]
        else:
            assert alias in ingress["networks"]["advloop"]["aliases"]


def test_vulnerableapp_h2_console_is_not_exposed_via_ingress():
    """VulnerableApp 的 H2 Console 只能由 app 容器内 localhost 注入脚本访问。"""
    data = yaml.safe_load((ROOT / "labs" / "vulnerableapp" / "compose.yaml").read_text(encoding="utf-8"))
    assert data["services"]["app"]["environment"][
        "SPRING_H2_CONSOLE_SETTINGS_WEB_ALLOW_OTHERS"
    ] == "false"
    nginx = (ROOT / "labs" / "vulnerableapp" / "nginx.conf").read_text(encoding="utf-8")
    assert "location ^~ /VulnerableApp/h2" in nginx
    assert "return 404;" in nginx


def test_new_lab_networks_do_not_overlap_artex_sandbox():
    """WebGoat/Django.nV 使用显式非重叠子网，避免占用 172.30.0.0/16 导致 artex-sandbox 创建失败。"""
    artex = yaml.safe_load((ROOT / "artex" / "docker-compose.yml").read_text(encoding="utf-8"))
    sandbox = artex["networks"]["artex-sandbox"]["ipam"]["config"][0]["subnet"]
    assert sandbox == "${ARTEX_SANDBOX_SUBNET:-172.30.0.0/16}"
    for lab_id in ("webgoat", "django-nv", "vulnerableapp"):
        data = yaml.safe_load((ROOT / "labs" / lab_id / "compose.yaml").read_text(encoding="utf-8"))
        for name in ("lab", "host-ingress"):
            subnet = data["networks"][name]["ipam"]["config"][0]["subnet"]
            assert subnet.startswith("10.252.") or subnet.startswith("10.253.")
            assert not subnet.startswith("172.30.")


def test_artex_joins_advloop_network():
    """ARTEX 的 artex 服务加入外部网络 advloop，供控制台容器按服务名访问。"""
    data = yaml.safe_load((ROOT / "artex" / "docker-compose.yml").read_text(encoding="utf-8"))
    assert data["networks"]["advloop"]["external"] is True
    assert data["networks"]["advloop"]["name"] == "advloop"
    networks = data["services"]["artex"]["networks"]
    assert "advloop" in networks


def test_gateway_definitions_select_compose_service_names(monkeypatch):
    """compose 模式的网关上游使用靶场服务名，宿主模式使用 127.0.0.1。"""
    compose_defs = gateway_definitions("compose")
    assert compose_defs == COMPOSE_GATEWAYS
    for _port, _lab, upstreams, default in compose_defs:
        assert "127.0.0.1" not in upstreams and "127.0.0.1" not in default
        assert ":8080" in default
    host_defs = gateway_definitions("host")
    assert host_defs == HOST_GATEWAYS
    assert all("127.0.0.1" in default for _p, _l, _u, default in host_defs)
    monkeypatch.setenv("ADVLOOP_NETWORK_MODE", "compose")
    assert gateway_definitions() == COMPOSE_GATEWAYS


def test_multi_build_child_env_sets_upstreams():
    """gateway.multi 为每个端口注入专属 GATEWAY_UPSTREAMS/GATEWAY_DEFAULT_UPSTREAM 并保留父环境。"""
    definition = COMPOSE_GATEWAYS[2]
    env = multi.build_child_env({"GATEWAY_RECORD": "custom.jsonl", "OTHER": "1"}, definition)
    assert env["GATEWAY_UPSTREAMS"] == definition[2]
    assert env["GATEWAY_DEFAULT_UPSTREAM"] == definition[3]
    assert env["GATEWAY_RECORD"] == "custom.jsonl"
    assert env["OTHER"] == "1"


def test_multi_build_child_env_passes_remote_management_relay():
    """compose 模式下只有 8086 远程网关子进程获得 /__remote 管理中继上游。"""
    remote_def = next(item for item in COMPOSE_GATEWAYS if item[1] == "remote")
    env = multi.build_child_env({"VULFOCUS_URL": "http://172.18.37.238:18091"}, remote_def)
    assert env["GATEWAY_DYNAMIC_UPSTREAM_FILE"] == ".local/remote-upstream.json"
    assert env["GATEWAY_REMOTE_MANAGEMENT_URL"] == "http://172.18.37.238:18091"
    other = multi.build_child_env({"VULFOCUS_URL": "http://172.18.37.238:18091"}, COMPOSE_GATEWAYS[0])
    assert "GATEWAY_REMOTE_MANAGEMENT_URL" not in other


def test_docker_runner_ensure_network_creates_only_when_missing():
    """ensure_network 在网络已存在时不创建，不存在时执行 network create。"""
    runner = DockerRunner("native", docker="docker")
    calls: list[list[str]] = []

    class Result:
        def __init__(self, returncode):
            self.returncode = returncode
            self.stdout = ""
            self.stderr = ""

    def fake_run(args, **kwargs):
        calls.append(args)
        return Result(0 if args[:2] == ["network", "inspect"] else 0)

    # 已存在：只 inspect。
    runner.run = fake_run  # type: ignore[method-assign]
    assert runner.ensure_network("advloop") is False
    assert calls == [["network", "inspect", "advloop"]]

    # 不存在：inspect 失败后 create。
    calls.clear()

    def fake_run_missing(args, **kwargs):
        calls.append(args)
        return Result(1 if args[:2] == ["network", "inspect"] else 0)

    runner.run = fake_run_missing  # type: ignore[method-assign]
    assert runner.ensure_network("advloop", subnet="172.16.254.0/24") is True
    assert calls == [
        ["network", "inspect", "advloop"],
        ["network", "create", "--subnet", "172.16.254.0/24", "advloop"],
    ]


def test_decode_chunked_response():
    """chunked 响应体（Docker API 可能使用）能正确解码。"""
    raw = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
    assert docker_module._decode_chunked(raw) == b"hello world"


def test_restart_compose_service_uses_docker_socket_api(monkeypatch):
    """restart_compose_service 按 Compose 标签查找容器并调用 restart API。"""
    calls = []

    def fake_api(method, path, **kwargs):
        calls.append((method, path))
        if method == "GET":
            return 200, b'[{"Id": "abc123def456"}]'
        return 204, b""

    monkeypatch.setattr(docker_module, "docker_api", fake_api)
    container_id = restart_compose_service("advloop", "gateway")
    assert container_id == "abc123def456"
    assert calls[0][0] == "GET"
    assert "/containers/json?filters=" in calls[0][1]
    assert calls[1] == ("POST", "/containers/abc123def456/restart?t=15")


def test_restart_compose_service_missing_container(monkeypatch):
    """找不到对应 Compose 容器时抛出明确错误。"""
    monkeypatch.setattr(docker_module, "docker_api", lambda method, path, **kwargs: (200, b"[]"))
    with pytest.raises(RuntimeError, match="未找到 Compose 容器"):
        restart_compose_service("advloop", "gateway")


def test_gateway_health_host_prefers_env(monkeypatch):
    """Compose 控制台通过 ADVLOOP_GATEWAY_HOST 指定网关服务名，宿主模式默认 127.0.0.1。"""
    monkeypatch.delenv("ADVLOOP_GATEWAY_HOST", raising=False)
    assert services._gateway_health_host() == "127.0.0.1"
    monkeypatch.setenv("ADVLOOP_GATEWAY_HOST", "gateway")
    assert services._gateway_health_host() == "gateway"
