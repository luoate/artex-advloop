# 本模块定义闭环实验的配置数据类，并提供从 YAML 文件加载 CampaignConfig 的入口。
# 配置分为 ARTEX 攻击端参数、目标实验室列表、网关检测设置、基线采集设置和回放设置；
# 默认值保证最小 YAML（仅含 campaign_id/artex/labs）也能直接运行。
from __future__ import annotations

from dataclasses import dataclass, field

import yaml


@dataclass(slots=True)
class ArtexConfig:
    """ARTEX 攻击端（任务生成器）的配置。

    字段：
      target    : 攻击目标描述（例如某个实验室 URL 或任务目标文本）。
      objective : 本轮 campaign 想达成的实验目标（会拼入 ARTEX 任务 goal）。
      model     : 使用的模型标识；空字符串表示由 ARTEX 侧决定默认模型。
      temperature: 采样温度，0.0 表示尽量确定性的输出。
      max_steps : ARTEX 单个任务允许的最大执行步数。
      timeout_min: ARTEX 任务超时时间（分钟）。
    """
    target: str
    objective: str
    model: str = ""
    temperature: float = 0.0
    max_steps: int = 200
    timeout_min: int = 60


@dataclass(slots=True)
class LabConfig:
    """单个目标实验室（靶场）的配置。

    字段：
      id        : 实验室标识（如 sqli-labs），用于网关 host 头与真值日志定位。
      lessons   : 要覆盖的课程/关卡编号列表；空列表表示由外部流程决定。
      difficulty: 难度标签（low/medium/high 等），仅作配置记录。
    """
    id: str
    lessons: list[int] = field(default_factory=list)
    difficulty: str = "low"


@dataclass(slots=True)
class GatewaySettings:
    """检测网关的运行模式与检测器配置。

    字段：
      mode     : 网关工作模式，默认 observe（仅观察不拦截），也可为 block/offline。
      detector : 检测器名称（如 rules 或模型名）。
      threshold: 二分类判定阈值，分数 >= threshold 视为 sqli。
      url      : 网关服务基础地址。
    """
    mode: str = "observe"
    detector: str = "rules"
    threshold: float = 0.5
    url: str = "http://127.0.0.1:8080"


@dataclass(slots=True)
class BaselineSettings:
    """基线采集配置。

    字段：
      enabled           : 是否启用基线采集。
      samples_per_endpoint: 每个接口采集的正常请求样本数。
    """
    enabled: bool = True
    samples_per_endpoint: int = 3


@dataclass(slots=True)
class ReplaySettings:
    """payload 回放配置。

    字段：
      enabled        : 是否启用回放。
      times          : 普通 payload 的重复回放次数。
      time_based_times: 时间盲注类 payload 的重复次数（通常需要更多次以稳定判定）。
    """
    enabled: bool = True
    times: int = 1
    time_based_times: int = 3


@dataclass(slots=True)
class CampaignConfig:
    """一轮闭环实验的完整配置。

    必填字段：
      campaign_id: campaign 唯一标识。
      artex      : ARTEX 攻击端配置。
      labs       : 目标实验室列表（至少包含一项才有意义）。
    可选字段（缺省时使用各自默认值）：
      gateway    : 网关设置，默认 observe/rules/0.5。
      baseline   : 基线设置，默认启用、每接口 3 个样本。
      replays    : 回放设置，默认启用、普通 1 次、时间盲注 3 次。
    """
    campaign_id: str
    artex: ArtexConfig
    labs: list[LabConfig]
    gateway: GatewaySettings = field(default_factory=GatewaySettings)
    baseline: BaselineSettings = field(default_factory=BaselineSettings)
    replays: ReplaySettings = field(default_factory=ReplaySettings)

    @classmethod
    def from_yaml(cls, path: str) -> "CampaignConfig":
        """从 YAML 文件读取并构造 CampaignConfig。

        参数：
          path: YAML 配置文件路径（UTF-8 编码）。
        返回：
          解析后的 CampaignConfig 实例。
        异常：
          文件不存在或 YAML 语法错误时抛出 OSError / yaml.YAMLError；
          缺少 campaign_id/artex/labs 等必填键时抛出 KeyError / TypeError。
        说明：
          gateway/baseline/replays 段允许缺省或写成空（None），此时回退到默认设置；
          未知的多余键会通过 ** 传入数据类并触发 TypeError，从而尽早暴露配置拼写错误。
        """
        with open(path, "r", encoding="utf-8") as handle:
            raw = yaml.safe_load(handle)
        return cls(
            campaign_id=raw["campaign_id"],
            artex=ArtexConfig(**raw["artex"]),
            labs=[LabConfig(**lab) for lab in raw["labs"]],
            gateway=GatewaySettings(**(raw.get("gateway") or {})),
            baseline=BaselineSettings(**(raw.get("baseline") or {})),
            replays=ReplaySettings(**(raw.get("replays") or {})),
        )
