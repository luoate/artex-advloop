from __future__ import annotations

# 测试目标：验证 dashboard.server 的凭据/缓存持久化以及目标路由与默认目标配置。
# 覆盖：
#   - 保存的登录密码可正确写入并读回；
#   - LLM 缓存可读写，读取结果标记 cached=True，且不包含敏感 api_key；
#   - _goal_path 能从自然语言目标中提取页面路由，且不带路径时返回空串；
#   - 所有 lab profile 的默认目标文案都禁止编码绕过并限定 UTF-8，不包含旧版“绕过方式”表述。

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


def test_goal_path_prefers_route_named_in_goal():
    """测试从用户目标文本中提取路由路径。

    用例：
      - 中文目标中明确写出 "/Less-2/" -> 原样提取；
      - 写出 "/Less-3"（无结尾斜杠）-> 规范化补全为 "/Less-3/"；
      - 目标未提及任何路径 -> 返回空字符串；
      - 较长路由 "/vulnerabilities/sqli/" -> 完整提取，不被截断。
    """
    assert server._goal_path("只对 /Less-2/ 进行 SQL 注入测试") == "/Less-2/"
    assert server._goal_path("目标 /Less-3 参数 id") == "/Less-3/"
    # 没有路由信息时返回空串，由调用方决定回退逻辑
    assert server._goal_path("对目标进行 SQL 注入测试") == ""
    assert server._goal_path("测试 /vulnerabilities/sqli/ 页面") == "/vulnerabilities/sqli/"


def test_default_goals_forbid_encoding_evasion():
    """测试所有 lab 的默认目标文案约束。

    遍历 server.LAB_PROFILES 中每个实验配置，对其 goal 断言：
      - 明确包含“禁止编码绕过”；
      - 明确限定 UTF-8；
      - 不再包含旧文案“绕过方式”（防止回退到允许绕过的旧表述）。
    断言附加 lab_id 作为失败消息，便于定位哪个实验室配置不符合要求。
    """
    for lab_id, profile in server.LAB_PROFILES.items():
        goal = profile["goal"]
        # 必须显式禁止编码绕过
        assert "禁止编码绕过" in goal, lab_id
        # 必须限定编码为 UTF-8
        assert "UTF-8" in goal, lab_id
        # 旧版允许绕过方式的文案不得再出现
        assert "绕过方式" not in goal, lab_id
