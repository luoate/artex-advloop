from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from dashboard import server


class FakeArtex:
    connected = False

    def __init__(self):
        self.profiles = []
        self.saved = None

    def login(self, password):
        return None

    def list_llm_profiles(self):
        return list(self.profiles)

    def save_llm_profile(self, profile):
        self.saved = profile
        return {"id": profile.get("id") or 7}


def test_public_llm_profile_exposes_extended_settings_without_secrets():
    profile = {
        "id": 3, "name": "main", "format": "openai", "model": "gpt-5", "base_url": "http://gw/v1",
        "api_key_hint": "…abcd", "proxy": "http://user:pass@127.0.0.1:7890",
        "context_window_k": 128, "max_tokens": 4096, "max_tokens_field": "max_completion_tokens",
        "streaming": False, "rate_per_second": 1.5, "rate_per_minute": 60,
        "priority": 3, "pool_exclude": True, "session_header_key": "X-Session-Id",
        "reasoning_effort": "high", "thinking_type": "enabled", "is_default": True,
    }
    public = server._public_llm_profile(profile)
    assert public["proxy_set"] is True
    assert "proxy" not in public and "api_key" not in public
    assert public["context_window_k"] == 128
    assert public["max_tokens"] == 4096
    assert public["max_tokens_field"] == "max_completion_tokens"
    assert public["streaming"] is False
    assert public["rate_per_second"] == 1.5
    assert public["priority"] == 3
    assert public["pool_exclude"] is True
    assert public["session_header_key"] == "X-Session-Id"


def test_save_llm_profile_accepts_extended_settings(monkeypatch):
    fake = FakeArtex()
    monkeypatch.setattr(server, "_artex", fake)
    payload = {
        "id": 0, "name": "test", "provider": "openai", "model": "gpt-5",
        "base_url": "http://gateway", "api_key": "sk-test",
        "reasoning_effort": "high", "thinking_type": "enabled",
        "context_window_k": 128, "max_tokens": 4096,
        "max_tokens_field": "max_completion_tokens", "streaming": False,
        "rate_per_second": 1.5, "rate_per_minute": 60, "priority": 3,
        "pool_exclude": True, "session_header_key": "X-Session-Id",
        "proxy": "http://127.0.0.1:7890",
    }
    with TestClient(server.app) as client:
        response = client.post("/api/artex/llm/profiles", json=payload)
    assert response.status_code == 200
    saved = fake.saved
    assert saved["context_window_k"] == 128
    assert saved["max_tokens"] == 4096
    assert saved["max_tokens_field"] == "max_completion_tokens"
    assert saved["streaming"] is False
    assert saved["rate_per_second"] == 1.5
    assert saved["rate_per_minute"] == 60.0
    assert saved["priority"] == 3
    assert saved["pool_exclude"] is True
    assert saved["session_header_key"] == "X-Session-Id"
    assert saved["proxy"] == "http://127.0.0.1:7890"
    assert saved["base_url"] == "http://gateway/v1"


def test_save_llm_profile_rejects_invalid_numeric_settings(monkeypatch):
    fake = FakeArtex()
    monkeypatch.setattr(server, "_artex", fake)
    with TestClient(server.app) as client:
        response = client.post("/api/artex/llm/profiles", json={
            "id": 0, "name": "test", "provider": "anthropic", "model": "claude",
            "api_key": "sk-test", "context_window_k": 99999,
        })
    assert response.status_code == 400
    assert fake.saved is None
