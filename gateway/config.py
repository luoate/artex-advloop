# 网关运行时配置模块。
# 负责将「本地设置文件 .local/detector.json」与「进程级环境变量覆盖」合并为
# 不可变的 GatewayConfig 数据对象，并提供按 Host 头查找上游靶场地址的能力。
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from gateway.detector.settings import gateway_settings
from project_config import load_dotenv


def _parse_upstreams(raw: str) -> dict[str, str]:
    """解析环境变量 ``GATEWAY_UPSTREAMS`` 中的上游映射。

    格式为逗号分隔的 ``host=url`` 条目，例如
    ``"sqli-labs=http://127.0.0.1:8081,dvwa=http://127.0.0.1:8082"``。

    参数：
        raw: 原始环境变量字符串；空字符串返回空字典。

    返回：
        键为小写主机名、值为去掉首尾空白的上游基础 URL 的字典。

    异常：
        当某个非空条目缺少 ``=url`` 部分时抛出 ``ValueError``，
        以便启动阶段尽早暴露配置拼写错误。
    """
    upstreams: dict[str, str] = {}
    # 逐项解析，跳过由多余逗号产生的空条目。
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        # 使用 partition 只在第一个等号处分割，便于 URL 中携带查询参数。
        host, _, url = item.partition("=")
        if not url:
            raise ValueError(f"invalid upstream entry: {item!r} (expected host=url)")
        # 主机名统一小写，匹配时与请求 Host 头的小写形式对齐。
        upstreams[host.strip().lower()] = url.strip()
    return upstreams


def read_dynamic_upstream(path: str) -> str:
    """读取动态上游文件中的入口 URL（格式 ``{"url": "http://..."}``）。

    文件缺失、JSON 非法、字段缺失或协议不是 http/https 时返回空串，
    由调用方回退到静态上游配置。
    """
    if not path:
        return ""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return ""
    url = data.get("url") if isinstance(data, dict) else ""
    if not isinstance(url, str):
        return ""
    url = url.strip().rstrip("/")
    if not url.startswith(("http://", "https://")):
        return ""
    return url


@dataclass(slots=True)
class GatewayConfig:
    """网关运行配置的只读式数据载体。

    字段说明：
        mode: 运行模式，``block`` 拦截判定为 SQLi 的请求，``observe`` 仅记录不拦截。
        threshold: 检测得分达到该阈值即判为 sqli（0~1）。
        detector: 检测器类型，``rules`` 使用内置规则，``model`` 调用模型服务。
        upstreams: 主机名到上游靶场基础 URL 的映射表。
        default_upstream: 未在映射表中命中时使用的兜底上游地址。
        record_path: 请求/响应证据 JSONL 记录文件路径。
        model_profile: 模型检测器选用的模型配置 ID，空串表示使用清单默认模型。
        model_timeout_s: 模型推理超时覆盖值（秒），None 表示使用模型配置中的默认超时。
        dynamic_upstream_file: 动态上游 JSON 文件路径；文件存在时其 url 优先于
            静态 upstreams/default_upstream（远程靶场网关使用）。
    """

    mode: str = "block"
    threshold: float = 0.5
    detector: str = "rules"
    upstreams: dict[str, str] = field(default_factory=dict)
    default_upstream: str = ""
    record_path: str = "dataset/raw/requests.jsonl"
    model_profile: str = ""
    model_timeout_s: float | None = None
    dynamic_upstream_file: str = ""

    @classmethod
    def from_env(cls, root: Path | None = None) -> "GatewayConfig":
        """构造配置对象：设置文件为主，环境变量作为进程级显式覆盖。

        配置项来源与优先级：
            - mode:        ``GATEWAY_MODE`` 非空时优先，否则取设置文件。
            - threshold:   ``GATEWAY_THRESHOLD`` 非空时优先，否则取设置文件。
            - detector:    ``GATEWAY_DETECTOR`` 非空时优先，否则取设置文件。
            - upstreams:   仅来自 ``GATEWAY_UPSTREAMS``，格式见 ``_parse_upstreams``。
            - default_upstream: 仅来自 ``GATEWAY_DEFAULT_UPSTREAM``。
            - record_path: ``GATEWAY_RECORD``，未设置时默认 ``dataset/raw/requests.jsonl``。
            - model_profile: ``GATEWAY_MODEL_PROFILE`` 非空时优先，否则取设置文件的 ``model_id``。
            - model_timeout_s: 仅来自设置文件（不提供环境变量覆盖）。
            - dynamic_upstream_file: 仅来自 ``GATEWAY_DYNAMIC_UPSTREAM_FILE``（远程靶场网关）。

        参数：
            root: 项目根目录，用于定位 .local/detector.json；None 表示按模块位置推断。

        返回：
            新构建的 GatewayConfig 实例。

        异常：
            ``GATEWAY_UPSTREAMS`` 格式错误时由 ``_parse_upstreams`` 抛出 ValueError；
            ``GATEWAY_THRESHOLD`` 无法转换为 float 时抛出 ValueError。
        """
        # 先加载项目根目录 .env（不覆盖已有进程环境变量），让 .env 中的 GATEWAY_* 生效。
        load_dotenv(root=Path(root) if root is not None else None)
        # 设置文件是事实来源；少量环境变量保留为显式的进程级覆盖（供启动脚本和测试使用）。
        saved = gateway_settings(root)
        # 环境变量为空串时回退到设置文件中的 detector 值。
        detector = os.getenv("GATEWAY_DETECTOR", "").lower() or saved["detector"]
        return cls(
            mode=os.getenv("GATEWAY_MODE", "").lower() or saved["mode"],
            # 环境变量未设置或为空串时使用设置文件中的阈值；否则转换为浮点数。
            threshold=float(os.getenv("GATEWAY_THRESHOLD", "") or saved["threshold"]),
            detector=detector,
            upstreams=_parse_upstreams(os.getenv("GATEWAY_UPSTREAMS", "")),
            default_upstream=os.getenv("GATEWAY_DEFAULT_UPSTREAM", ""),
            record_path=os.getenv("GATEWAY_RECORD", "dataset/raw/requests.jsonl"),
            model_profile=os.getenv("GATEWAY_MODEL_PROFILE", "") or saved["model_id"],
            model_timeout_s=saved["model_timeout_s"],
            dynamic_upstream_file=os.getenv("GATEWAY_DYNAMIC_UPSTREAM_FILE", ""),
        )

    def upstream_for(self, host: str) -> str:
        """根据请求的 Host 头解析应转发到的上游靶场基础 URL。

        匹配顺序：
            1. 去掉端口并转小写后的完整主机名精确匹配 ``upstreams``；
            2. 主机名的第一段标签匹配 ``upstreams``（例如 ``sqli-labs.lab.local``
               可命中键为 ``sqli-labs`` 的条目）；
            3. 若配置了 ``default_upstream`` 则返回兜底地址；
            4. 以上均未命中则抛出 ``KeyError``。

        参数：
            host: 原始 Host 头值，可包含端口（如 ``sqli-labs.lab.local:8080``）。

        返回：
            上游基础 URL 字符串。

        异常：
            KeyError: 没有为该主机配置任何上游且未设置默认上游。
        """
        # 去掉端口部分（host:port -> host）并统一小写。
        hostname = host.split(":", 1)[0].lower()
        if hostname in self.upstreams:
            return self.upstreams[hostname]
        # 允许 "sqli-labs.lab.local" 命中键为 "sqli-labs" 的条目。
        label = hostname.split(".", 1)[0]
        if label in self.upstreams:
            return self.upstreams[label]
        if self.default_upstream:
            return self.default_upstream
        raise KeyError(f"no upstream configured for host {host!r}")
