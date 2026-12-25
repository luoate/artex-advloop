from __future__ import annotations

# 测试目标：验证 dashboard.server 的凭据/缓存持久化。
# 覆盖：
#   - 保存的登录密码可正确写入并读回；
#   - LLM 缓存可读写，读取结果标记 cached=True，且不包含敏感 api_key。

from dashboard import server


def test_saved_password_roundtrip(tmp_path, monkeypatch):
    """测试密码保存与读取的往返一致性。

    做法：将 server.ARTEX_CREDENTIAL_FILE 重定向到临时目录文件，避免污染真实凭据文件。
    预期：保存 "local-secret" 后再读取，结果相同。
    """
    monkeypatch.setattr(server, "ARTEX_CREDENTIAL_FILE", tmp_path / "credentials.json")
    server._save_password("local-secret")
    assert server._load_saved_password() == "local-secret"


def test_llm_cache_roundtrip_and_marks_stale(tmp_path, monkeypatch):
    """测试 LLM 缓存读写：可恢复配置字段、标记为缓存来源，并剔除敏感密钥。

    做法：将 server.LLM_CACHE_FILE 重定向到临时文件；保存的字典中故意包含 api_key="must-not-be-cached"。
    预期：
      - 读回的 model 等非敏感配置保持一致；
      - 读回结果带 cached=True 标记；
      - 结果中不包含 api_key 字段（密钥不得落盘/回传）。
    """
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
    # 非敏感配置字段往返后保持不变
    assert cached["model"] == "deepseek-flash"
    # 标记该结果来自本地缓存
    assert cached["cached"] is True
    # 敏感 api_key 不应被缓存或返回
    assert "api_key" not in cached
