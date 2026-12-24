# 检测器公共数据模型与协议定义。
# 该模块被 gateway.normalize、gateway.detector.rules_v0 以及各模型适配器引用，
# 定义了「归一化请求 -> 候选文本 -> 检测结果」之间的稳定契约，
# 使网关代理层与具体检测实现解耦。
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Protocol


@dataclass(slots=True)
class Candidate:
    """单个可注入位置的候选文本及其多种表示形式。

    字段说明：
        location: 候选来源位置，如 ``query``、``body-json``、``body-form``、``header``。
        name: 参数名、JSON 路径或请求头名称。
        raw: 原始文本（未做 URL 解码）。
        decoded: 经多层 URL 解码后的文本，供规则匹配和模型推理使用。
        skeleton: SQL 结构骨架（字面量被占位符替换），用于去重和结构特征。
        wire: 请求在线路上传输时的原始编码文本（保留 %xx、+、JSON 转义等形态），
            用于训练数据还原编码前后的对应关系；无法还原时退化为 raw。
    """
    # 候选项保留来源、名称和不同形式的文本，供检测器按需读取。
    location: str
    name: str
    raw: str
    decoded: str
    skeleton: str
    wire: str = ""


@dataclass(slots=True)
class NormalizedRequest:
    """与 HTTP 框架无关的统一请求表示。

    由 gateway.normalize.normalize_request 构造，检测器无需感知 FastAPI/Starlette
    的请求对象即可完成判定。

    字段说明：
        request_id/campaign_id/lab_id: 网关请求 ID、评估战役 ID、目标靶场 ID。
        method/host/path: HTTP 方法（大写）、Host 头、请求路径。
        query: 解析后的查询参数字典（参数名 -> 值列表）。
        headers: 小写键名的请求头字典。
        body: 原始请求体字节串。
        candidates: 从 query/body/header 提取的候选文本列表。
        client_ip: 客户端 IP。
        timestamp: 请求开始时间（ISO 8601 UTC）。
    """
    # 统一请求数据结构，使检测器不依赖具体 HTTP 框架的请求对象。
    request_id: str
    campaign_id: str
    lab_id: str
    method: str
    host: str
    path: str
    query: dict[str, list[str]]
    headers: dict[str, str]
    body: bytes
    candidates: list[Candidate]
    client_ip: str
    timestamp: str


@dataclass(slots=True)
class DetectionResult:
    """检测器的统一输出结构。

    字段说明：
        label: 判定标签，负类为 ``benign``，正类标签由 attack_type 决定。
        attack_type: 主判定对应的攻击类型；未由检测器显式填写时为中性 ``unknown``。
        scores: 本次评估的各攻击类型分数映射（类型 ID -> 0~1）。
        score: 主判定置信度分数（0~1），达到阈值即判定为正类。
        hits: 命中的规则标签列表（规则检测器）或 ``model_error`` 等标记。
        evidence: 证据字典，保存每个候选的命中片段或错误阶段/信息。
        detector_name/detector_id/detector_version: 检测器身份信息。
        latency_ms: 本次检测耗时（毫秒）。
    """
    # 判定、评分和证据与检测器身份一起保存，方便后续复核。
    label: str
    score: float
    hits: list[str] = field(default_factory=list)
    evidence: dict = field(default_factory=dict)
    detector_name: str = ""
    detector_id: str = ""
    detector_version: str = ""
    latency_ms: float = 0.0
    attack_type: str = "unknown"
    scores: dict[str, float] = field(default_factory=dict)

    def as_dict(self) -> dict:
        """转换为普通字典，便于写入 JSONL 记录和 JSON 序列化。"""
        # 递归转换数据类字段，便于序列化和写入记录。
        return asdict(self)


class Detector(Protocol):
    """检测器协议：任何实现以下属性和方法的对象都可被网关使用。

    属性：
        name: 检测器名称（如 ``rules``、``model``）。
        version: 检测器版本（规则版本或模型期望版本）。
    """
    # 使用协议描述检测器必须提供的接口，具体实现无需继承此类。
    name: str
    version: str

    # warmup: 启动预热钩子，用于建立连接或加载缓存，允许为空操作。
    def warmup(self) -> None: ...

    # detect: 对归一化请求执行检测并返回 DetectionResult。
    def detect(self, req: NormalizedRequest) -> DetectionResult: ...

