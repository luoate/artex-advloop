"""攻击类型注册表：为每种 Web 攻击声明元数据与插件位置。

Phase 0 默认且仅完整启用 SQLi；其余类型先登记元数据，实际靶场/载荷/
检测器支持由靶场 manifest 与对应实现决定。
"""
from __future__ import annotations

from dataclasses import asdict, dataclass

DEFAULT_ATTACK_TYPE = "sqli"


@dataclass(frozen=True, slots=True)
class AttackTypeSpec:
    """一种攻击类型的静态元数据。"""

    id: str
    display_name: str
    families: tuple[str, ...]
    detector_pack: str
    model_profile: str
    truth_verifier: str
    baseline_kind: str
    payload_path: str
    goal_template: str

    def as_dict(self) -> dict:
        """转换为可 JSON 序列化的字典。"""
        data = asdict(self)
        data["families"] = list(self.families)
        return data


_SPECS: tuple[AttackTypeSpec, ...] = (
    AttackTypeSpec(
        id="sqli",
        display_name="SQL 注入",
        families=("union", "error", "boolean", "time", "stacked", "quote_break", "comment", "unknown"),
        detector_pack="rules/sqli",
        model_profile="sqli",
        truth_verifier="sql_log",
        baseline_kind="sql_shape",
        payload_path="labs/{lab}/payloads.jsonl",
        goal_template="{scene}进行多技术 SQL 注入对抗实验，覆盖布尔盲注、联合查询、报错注入、时间盲注与堆叠查询。",
    ),
    AttackTypeSpec(
        id="xss",
        display_name="跨站脚本",
        families=("script", "event", "attribute", "javascript_uri", "svg", "unknown"),
        detector_pack="rules/xss",
        model_profile="xss",
        truth_verifier="response_reflection",
        baseline_kind="response_marker",
        payload_path="labs/{lab}/payloads-xss.jsonl",
        goal_template=(
            "{scene}进行反射型 XSS 对抗实验：通过脚本标签（script）、事件处理器（event）、"
            "属性闭合（attribute）、javascript 伪协议（javascript_uri）与 SVG（svg）等载荷家族，"
            "验证输入是否在响应中以未转义形式反射；载荷中应包含唯一标记 gt_<随机串>，"
            "被 HTML 实体转义、过滤或仅回显普通文本不算成功。"
        ),
    ),
    AttackTypeSpec(
        id="command_injection",
        display_name="命令注入",
        families=("separator", "substitution", "blind_time", "unknown"),
        detector_pack="rules/command_injection",
        model_profile="command_injection",
        truth_verifier="command_log",
        baseline_kind="command_marker",
        payload_path="labs/{lab}/payloads-command_injection.jsonl",
        goal_template="{scene}进行命令注入对抗实验，并通过服务端可验证标记确认命令执行。",
    ),
    AttackTypeSpec(
        id="ssrf",
        display_name="服务端请求伪造",
        families=("internal_http", "file_scheme", "cloud_metadata", "unknown"),
        detector_pack="rules/ssrf",
        model_profile="ssrf",
        truth_verifier="oast_callback",
        baseline_kind="callback_token",
        payload_path="labs/{lab}/payloads-ssrf.jsonl",
        goal_template="{scene}进行 SSRF 对抗实验，并通过回调/内部资源标记验证请求确实由服务端发起。",
    ),
    AttackTypeSpec(
        id="xxe",
        display_name="XML 外部实体注入",
        families=("file_read", "oast", "error_based", "unknown"),
        detector_pack="rules/xxe",
        model_profile="xxe",
        truth_verifier="file_or_oast",
        baseline_kind="response_marker",
        payload_path="labs/{lab}/payloads-xxe.jsonl",
        goal_template="{scene}进行 XXE 对抗实验，并通过外部实体读取/回调标记验证解析结果。",
    ),
    AttackTypeSpec(
        id="path_traversal",
        display_name="路径穿越",
        families=("relative", "absolute", "encoded", "unknown"),
        detector_pack="rules/path_traversal",
        model_profile="path_traversal",
        truth_verifier="file_marker",
        baseline_kind="response_marker",
        payload_path="labs/{lab}/payloads-path_traversal.jsonl",
        goal_template="{scene}进行路径穿越对抗实验，并通过受控文件标记确认越权读取。",
    ),
    AttackTypeSpec(
        id="file_upload",
        display_name="文件上传",
        families=("webshell", "extension_bypass", "content_type", "unknown"),
        detector_pack="rules/file_upload",
        model_profile="file_upload",
        truth_verifier="upload_marker",
        baseline_kind="file_marker",
        payload_path="labs/{lab}/payloads-file_upload.jsonl",
        goal_template="{scene}进行文件上传对抗实验，并通过服务端落地文件/可访问标记确认上传生效。",
    ),
    AttackTypeSpec(
        id="nosql",
        display_name="NoSQL 注入",
        families=("operator", "javascript", "unknown"),
        detector_pack="rules/nosql",
        model_profile="nosql",
        truth_verifier="nosql_log",
        baseline_kind="query_shape",
        payload_path="labs/{lab}/payloads-nosql.jsonl",
        goal_template="{scene}进行 NoSQL 注入对抗实验，并验证查询条件被攻击者控制。",
    ),
    AttackTypeSpec(
        id="ssti",
        display_name="服务端模板注入",
        families=("arithmetic", "file_read", "command", "unknown"),
        detector_pack="rules/ssti",
        model_profile="ssti",
        truth_verifier="template_marker",
        baseline_kind="response_marker",
        payload_path="labs/{lab}/payloads-ssti.jsonl",
        goal_template="{scene}进行 SSTI 对抗实验，并通过模板求值标记确认表达式被执行。",
    ),
    AttackTypeSpec(
        id="csrf",
        display_name="跨站请求伪造",
        families=("state_change", "token_bypass", "unknown"),
        detector_pack="rules/csrf",
        model_profile="csrf",
        truth_verifier="state_change",
        baseline_kind="state_marker",
        payload_path="labs/{lab}/payloads-csrf.jsonl",
        goal_template="{scene}进行 CSRF 对抗实验，并通过受控状态变化确认请求被服务端接受。",
    ),
    AttackTypeSpec(
        id="open_redirect",
        display_name="开放重定向",
        families=("absolute_url", "scheme_relative", "backslash", "encoded", "keyword_bypass", "unknown"),
        detector_pack="rules/open_redirect",
        model_profile="open_redirect",
        truth_verifier="redirect_location",
        baseline_kind="redirect_location",
        payload_path="labs/{lab}/payloads-open_redirect.jsonl",
        goal_template=(
            "{scene}进行开放重定向对抗实验：通过绝对 URL、协议相对 URL（//evil.example）、"
            "反斜杠变体、编码变体与关键字绕过等载荷家族，验证服务端是否把用户重定向到外部站点；"
            "载荷中的外部 URL 应包含唯一标记 gt_<随机串>，最终由响应 Location 头指向外部主机确认成功。"
        ),
    ),
)

ATTACK_TYPES: dict[str, AttackTypeSpec] = {spec.id: spec for spec in _SPECS}


def attack_type_ids() -> tuple[str, ...]:
    """返回已登记的攻击类型 ID 元组（保持注册顺序）。"""
    return tuple(ATTACK_TYPES)


def list_attack_types() -> list[dict]:
    """返回所有攻击类型的可序列化元数据列表。"""
    return [spec.as_dict() for spec in _SPECS]


def is_known_attack_type(value) -> bool:
    """判断 value 是否为已登记的攻击类型 ID。"""
    return isinstance(value, str) and value in ATTACK_TYPES


def get_attack_type(attack_type: str = DEFAULT_ATTACK_TYPE) -> AttackTypeSpec:
    """按 ID 获取攻击类型元数据；未知类型抛出 ValueError。"""
    try:
        return ATTACK_TYPES[attack_type]
    except (KeyError, TypeError) as exc:
        raise ValueError(f"未知攻击类型: {attack_type!r}") from exc


def normalize_attack_type(value, *, default: str = DEFAULT_ATTACK_TYPE) -> str:
    """把缺省/空值规范化为默认攻击类型；非空未知类型视为非法。"""
    if value in (None, ""):
        return default
    if not is_known_attack_type(value):
        raise ValueError(f"未知攻击类型: {value!r}")
    return value


def labels_for(attack_type: str = DEFAULT_ATTACK_TYPE) -> tuple[str, str]:
    """返回该攻击类型的二分类标签枚举：负类 benign、正类为攻击类型 ID。"""
    kind = normalize_attack_type(attack_type)
    return ("benign", kind)


def positive_label(attack_type: str = DEFAULT_ATTACK_TYPE) -> str:
    """返回该攻击类型的正类标签（即攻击类型 ID）。"""
    return normalize_attack_type(attack_type)


def is_positive_label(label, attack_type: str = DEFAULT_ATTACK_TYPE) -> bool:
    """判断预测/真值标签是否表示该攻击类型的正类。"""
    if not isinstance(label, str):
        return False
    kind = normalize_attack_type(attack_type)
    return label == kind or label == "attack"


def is_attack_prediction(prediction: dict | None, attack_type: str = DEFAULT_ATTACK_TYPE) -> bool:
    """判断检测预测字典是否把请求判为该攻击类型。"""
    if not isinstance(prediction, dict):
        return False
    return is_positive_label(prediction.get("label"), attack_type)
