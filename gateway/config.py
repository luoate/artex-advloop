# 网关运行时配置模块。
# 负责将「本地设置文件 .local/detector.json」与环境变量中的上游/记录路径合并为
# 不可变的 GatewayConfig 数据对象，并提供按 Host 头查找上游靶场地址的能力。
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from gateway.detector.settings import gateway_settings
from attack_types import is_known_attack_type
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
        mode: 运行模式，``block`` 拦截判定为正类的请求，``observe`` 仅记录不拦截。
        threshold: 检测得分达到该阈值即判为该攻击类型正类（0~1）。
        detector: 检测器类型，``rules`` 使用内置规则，``model`` 调用模型服务。
        upstreams: 主机名到上游靶场基础 URL 的映射表。
        default_upstream: 未在映射表中命中时使用的兜底上游地址。
        record_path: 请求/响应证据 JSONL 记录文件路径。
        model_profile: 模型检测器选用的模型配置 ID，空串表示使用清单默认模型。
        dynamic_upstream_file: 动态上游 JSON 文件路径；文件存在时其 url 优先于
            静态 upstreams/default_upstream（远程靶场网关使用）。
        lab_id: 该网关实例对应的靶场标识（GATEWAY_LAB_ID）；用于实时实验期间只给
            属于本靶场的请求写入活动 campaign 归属，避免跨靶场污染。空串表示未指定。
        attack_types: 该网关实例显式启用的攻击类型（GATEWAY_ATTACK_TYPES，逗号分隔）。
            空元组表示未显式限制：无活动 campaign 时评估全部已注册类型，
            活动 campaign 存在时仅评估其声明的类型。
        remote_management_url: 远程靶场管理接口（VULFOCUS_URL / GATEWAY_REMOTE_MANAGEMENT_URL）；
            仅远程网关（lab_id=remote）用它提供 /__remote/ 白名单管理中继，其他网关忽略。
    """

    mode: str = "block"
    threshold: float = 0.5
    detector: str = "rules"
    upstreams: dict[str, str] = field(default_factory=dict)
    default_upstream: str = ""
    record_path: str = "dataset/raw/requests.jsonl"
    model_profile: str = ""
    dynamic_upstream_file: str = ""
    lab_id: str = ""
    attack_types: tuple[str, ...] = ()
    remote_management_url: str = ""

    def __post_init__(self) -> None:
        kinds = tuple(self.attack_types or ())
        for kind in kinds:
            if not is_known_attack_type(kind):
                raise ValueError(f"未知攻击类型: {kind!r}")
        self.attack_types = tuple(dict.fromkeys(kinds))

    @classmethod
    def from_env(cls, root: Path | None = None) -> "GatewayConfig":
        """构造配置对象：检测器设置来自设置文件，上游与路径来自环境变量。

        配置项来源：
            - mode / threshold / detector / model_profile: 设置文件。
            - upstreams:   仅来自 ``GATEWAY_UPSTREAMS``，格式见 ``_parse_upstreams``。
            - default_upstream: 仅来自 ``GATEWAY_DEFAULT_UPSTREAM``。
            - record_path: ``GATEWAY_RECORD``，未设置时默认 ``dataset/raw/requests.jsonl``。
            - dynamic_upstream_file: 仅来自 ``GATEWAY_DYNAMIC_UPSTREAM_FILE``（远程靶场网关）。
            - lab_id: 来自 ``GATEWAY_LAB_ID``（该网关对应的靶场标识）。
            - remote_management_url: 优先 ``GATEWAY_REMOTE_MANAGEMENT_URL``，其次 ``VULFOCUS_URL``。

        参数：
            root: 项目根目录，用于定位 .local/detector.json；None 表示按模块位置推断。

        返回：
            新构建的 GatewayConfig 实例。

        异常：
            ``GATEWAY_UPSTREAMS`` 格式错误时由 ``_parse_upstreams`` 抛出 ValueError。
        """
        # 先加载项目根目录 .env（不覆盖已有进程环境变量），让 .env 中的 GATEWAY_* 生效。
        load_dotenv(root=Path(root) if root is not None else None)
        saved = gateway_settings(root)
        return cls(
            mode=saved["mode"],
            threshold=float(saved["threshold"]),
            detector=saved["detector"],
            upstreams=_parse_upstreams(os.getenv("GATEWAY_UPSTREAMS", "")),
            default_upstream=os.getenv("GATEWAY_DEFAULT_UPSTREAM", ""),
            record_path=os.getenv("GATEWAY_RECORD", "dataset/raw/requests.jsonl"),
            model_profile=saved["model_id"],
            dynamic_upstream_file=os.getenv("GATEWAY_DYNAMIC_UPSTREAM_FILE", ""),
            lab_id=os.getenv("GATEWAY_LAB_ID", "").strip(),
            attack_types=tuple(
                item.strip() for item in os.getenv("GATEWAY_ATTACK_TYPES", "").split(",")
                if item.strip()
            ),
            remote_management_url=(
                os.getenv("GATEWAY_REMOTE_MANAGEMENT_URL", "").strip()
                or os.getenv("VULFOCUS_URL", "").strip()
            ),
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
