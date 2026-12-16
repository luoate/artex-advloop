from __future__ import annotations

from dashboard import server


def test_saved_password_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setattr(server, "ARTEX_CREDENTIAL_FILE", tmp_path / "credentials.json")
    server._save_password("local-secret")
    assert server._load_saved_password() == "local-secret"


def test_llm_cache_roundtrip_and_marks_stale(tmp_path, monkeypatch):
    monkeypatch.setattr(server, "LLM_CACHE_FILE", tmp_path / "llm.json")
    server._save_llm_cache({
        "configured": True,
        "provider": "openai",
        "model": "deepseek-flash",
        "base_url": "http://llm.example/v1",
        "reasoning_effort": "medium",
        "thinking_type": "",
        "key_set": True,
        "api_key": "must-not-be-cached",
    })
    cached = server._load_llm_cache()
    assert cached["model"] == "deepseek-flash"
    assert cached["cached"] is True
    assert "api_key" not in cached


def test_goal_path_prefers_route_named_in_goal():
    assert server._goal_path("只对 /Less-2/ 进行 SQL 注入测试") == "/Less-2/"
    assert server._goal_path("目标 /Less-3 参数 id") == "/Less-3/"
    assert server._goal_path("对目标进行 SQL 注入测试") == ""
    assert server._goal_path("测试 /vulnerabilities/sqli/ 页面") == "/vulnerabilities/sqli/"


def test_default_goals_forbid_encoding_evasion():
    for lab_id, profile in server.LAB_PROFILES.items():
        goal = profile["goal"]
        assert "禁止编码绕过" in goal, lab_id
        assert "UTF-8" in goal, lab_id
        assert "绕过方式" not in goal, lab_id
