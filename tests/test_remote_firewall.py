"""远程临时测试硬隔离规则测试：iptables REJECT 规则的构造、校验与失败处理。"""

from __future__ import annotations

from dashboard import remote_firewall


RULE = "-s 172.30.0.0/16 -d 172.18.37.238/32 -j REJECT"


def test_ensure_remote_egress_block_builds_idempotent_iptables_rule():
    calls: list[str] = []

    def runner(command: str) -> dict:
        calls.append(command)
        return {"ok": True, "error": ""}

    result = remote_firewall.ensure_remote_egress_block(
        "172.30.0.0/16", "172.18.37.238", runner=runner,
    )
    assert result == {"ok": True, "rule": RULE, "error": ""}
    assert len(calls) == 1
    command = calls[0]
    # 先检查规则是否已存在，不存在才插入到 DOCKER-USER 首位，重复调用保持幂等。
    assert f"iptables -C DOCKER-USER {RULE}" in command
    assert f"iptables -I DOCKER-USER 1 {RULE}" in command


def test_ensure_remote_egress_block_uses_env_defaults(monkeypatch):
    monkeypatch.delenv("ARTEX_SANDBOX_SUBNET", raising=False)
    monkeypatch.setenv("VULFOCUS_URL", "http://172.18.37.238:18091")
    result = remote_firewall.ensure_remote_egress_block(
        runner=lambda _command: {"ok": True, "error": ""},
    )
    assert result["ok"] is True
    assert result["rule"] == RULE


def test_ensure_remote_egress_block_rejects_invalid_args(monkeypatch):
    monkeypatch.delenv("VULFOCUS_URL", raising=False)

    def runner(_command: str) -> dict:
        raise AssertionError("参数非法时不应执行命令")

    bad_subnet = remote_firewall.ensure_remote_egress_block(
        "172.30.0.0/16; rm -rf /", "172.18.37.238", runner=runner,
    )
    assert bad_subnet["ok"] is False and "无效" in bad_subnet["error"]
    bad_host = remote_firewall.ensure_remote_egress_block(
        "172.30.0.0/16", "not-an-ip", runner=runner,
    )
    assert bad_host["ok"] is False and "无效" in bad_host["error"]
    missing_host = remote_firewall.ensure_remote_egress_block(
        "172.30.0.0/16", "", runner=runner,
    )
    assert missing_host["ok"] is False


def test_ensure_remote_egress_block_reports_command_failure():
    result = remote_firewall.ensure_remote_egress_block(
        "172.30.0.0/16", "172.18.37.238",
        runner=lambda _command: {"ok": False, "error": "iptables: No chain/target/match"},
    )
    assert result["ok"] is False
    assert "No chain" in result["error"]


def test_remote_host_from_url():
    assert remote_firewall.remote_host_from_url("http://172.18.37.238:18091") == "172.18.37.238"
    assert remote_firewall.remote_host_from_url("https://vulfocus.example.test/base") == "vulfocus.example.test"
    assert remote_firewall.remote_host_from_url("") == ""
    assert remote_firewall.remote_host_from_url("not a url") == ""
