from __future__ import annotations

# 测试目标：验证 dashboard 服务端对“LLM 配置档案（profile）”的公开序列化与保存校验逻辑。
# 覆盖场景：
#   1. 对外返回的 profile 必须暴露扩展配置项（上下文窗口、max_tokens、限速、优先级、代理是否已设置等），
#      同时绝不能泄露 api_key / proxy 等敏感明文；
#   2. 保存接口必须接受并规范化扩展字段（包括 base_url 自动补全 /v1、浮点限速等）；
#   3. 保存接口必须拒绝非法的数值配置（如过大的 context_window_k），返回 400 且不落库。

import pytest
from fastapi.testclient import TestClient

from dashboard import server


class FakeArtex:
    """伪造的 Artex 客户端，用于隔离真实外部服务。

    仅实现 dashboard.server 处理 profile 所需的最小接口：
    login / list_llm_profiles / save_llm_profile。
    """

    # 类属性标识当前未连接；server 逻辑可能借此判断连接状态
    connected = False

    def __init__(self):
        # 内存中保存的 profile 列表，供 list_llm_profiles 返回
        self.profiles = []
        # 记录最近一次保存请求实际传给 save_llm_profile 的 profile 参数
        self.saved = None

    def login(self, password):
        # 伪造登录：直接成功返回 None
        return None

    def list_llm_profiles(self):
        # 返回副本，避免调用方修改内部列表
        return list(self.profiles)

    def save_llm_profile(self, profile):
        # 记录传入的 profile，便于测试断言扩展字段是否被正确保留/转换
        self.saved = profile
        # 模拟后端的返回结构：已有 id 则原样返回，否则使用新建 id=7
        return {"id": profile.get("id") or 7}


def test_public_llm_profile_exposes_extended_settings_without_secrets():
    """测试公开视角的 profile 序列化：扩展字段完整保留，敏感字段被脱敏隐藏。

    输入：构造一个包含完整扩展配置与敏感信息（api_key_hint、带账号密码的 proxy）的 profile 字典。
    预期：
      - proxy_set 为 True（表明服务端知道已配置代理）；
      - 输出中不包含 proxy、api_key 的原始键；
      - 上下文窗口、max_tokens、字段名、流式开关、限速、优先级、连接池排除、会话头键等扩展设置原样透出。
    边界：即使 proxy 为含凭据的 URL，也只暴露“是否设置”而非明文。
    """
    profile = {
        "id": 3, "name": "main", "format": "openai", "model": "gpt-5", "base_url": "http://gw/v1",
        "api_key_hint": "…abcd", "proxy": "http://user:pass@127.0.0.1:7890",
        "context_window_k": 128, "max_tokens": 4096, "max_tokens_field": "max_completion_tokens",
        "streaming": False, "rate_per_second": 1.5, "rate_per_minute": 60,
        "priority": 3, "pool_exclude": True, "session_header_key": "X-Session-Id",
        "reasoning_effort": "high", "thinking_type": "enabled", "is_default": True,
    }
    # 调用被测的公开序列化函数
    public = server._public_llm_profile(profile)
    # 代理已设置应被标记为 True
    assert public["proxy_set"] is True
    # 不得泄露 proxy 明文和 api_key 字段
    assert "proxy" not in public and "api_key" not in public
    # 以下断言确认各扩展配置项在公开结果中完整保留
    assert public["context_window_k"] == 128
    assert public["max_tokens"] == 4096
    assert public["max_tokens_field"] == "max_completion_tokens"
    assert public["streaming"] is False
    assert public["rate_per_second"] == 1.5
    assert public["priority"] == 3
    assert public["pool_exclude"] is True
    assert public["session_header_key"] == "X-Session-Id"


def test_save_llm_profile_accepts_extended_settings(monkeypatch):
    """测试保存 profile 接口：扩展设置被接受、持久化并做类型/格式规范化。

    输入：通过 FastAPI TestClient 向 /api/artex/llm/profiles 发送包含全部扩展字段的 JSON。
    做法：monkeypatch 将 server._artex 替换为 FakeArtex，避免访问真实后端。
    预期：
      - 返回 200；
      - 保存下来的字段均与输入一致（rate_per_minute 被规范化为 60.0 浮点）；
      - base_url 由 "http://gateway" 自动补全为 "http://gateway/v1"。
    """
    fake = FakeArtex()
    # 用伪造客户端替换全局 _artex 实例
    monkeypatch.setattr(server, "_artex", fake)
    # 构造完整保存请求体，注意 rate_per_minute 传整数 60、base_url 未带 /v1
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
        # 发送保存请求
        response = client.post("/api/artex/llm/profiles", json=payload)
    assert response.status_code == 200
    # 取出 FakeArtex 实际收到的 profile
    saved = fake.saved
    # 断言扩展字段按预期被接收并保留
    assert saved["context_window_k"] == 128
    assert saved["max_tokens"] == 4096
    assert saved["max_tokens_field"] == "max_completion_tokens"
    assert saved["streaming"] is False
    assert saved["rate_per_second"] == 1.5
    # 整数 60 被规范化为浮点 60.0
    assert saved["rate_per_minute"] == 60.0
    assert saved["priority"] == 3
    assert saved["pool_exclude"] is True
    assert saved["session_header_key"] == "X-Session-Id"
    assert saved["proxy"] == "http://127.0.0.1:7890"
    # base_url 缺少 /v1 时由服务端自动补全
    assert saved["base_url"] == "http://gateway/v1"


def test_save_llm_profile_rejects_invalid_numeric_settings(monkeypatch):
    """测试保存接口的数值校验：非法配置被拒绝。

    输入：context_window_k=99999（明显超出合理范围）的请求体。
    预期：返回 400，且 save_llm_profile 未被调用（fake.saved 保持为 None）。
    边界：这是对超出上下限数值配置的保护性回归校验。
    """
    fake = FakeArtex()
    monkeypatch.setattr(server, "_artex", fake)
    with TestClient(server.app) as client:
        response = client.post("/api/artex/llm/profiles", json={
            "id": 0, "name": "test", "provider": "anthropic", "model": "claude",
            "api_key": "sk-test", "context_window_k": 99999,
        })
    # 非法数值应触发 400 校验错误
    assert response.status_code == 400
    # 校验失败时不得写入任何 profile
    assert fake.saved is None
