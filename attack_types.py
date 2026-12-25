"""攻击类型注册表：Flag 检出模式支持的全部 Web 攻击类型。"""
from __future__ import annotations

from dataclasses import asdict, dataclass

DEFAULT_ATTACK_TYPE = "sqli"


@dataclass(frozen=True, slots=True)
class AttackTypeSpec:
    """一种攻击类型的静态元数据。"""

    id: str
    display_name: str

    def as_dict(self) -> dict:
        """转换为可 JSON 序列化的字典。"""
        return asdict(self)


_SPECS: tuple[AttackTypeSpec, ...] = (
    AttackTypeSpec(id="sqli", display_name="SQL 注入"),
    AttackTypeSpec(id="xss", display_name="跨站脚本"),
    AttackTypeSpec(id="command_injection", display_name="命令注入"),
    AttackTypeSpec(id="ssrf", display_name="服务端请求伪造"),
    AttackTypeSpec(id="xxe", display_name="XML 外部实体注入"),
    AttackTypeSpec(id="path_traversal", display_name="路径穿越"),
    AttackTypeSpec(id="file_upload", display_name="文件上传"),
    AttackTypeSpec(id="nosql", display_name="NoSQL 注入"),
    AttackTypeSpec(id="ssti", display_name="服务端模板注入"),
    AttackTypeSpec(id="csrf", display_name="跨站请求伪造"),
    AttackTypeSpec(id="open_redirect", display_name="开放重定向"),
    AttackTypeSpec(id="deserialization", display_name="反序列化"),
    AttackTypeSpec(id="file_inclusion", display_name="文件包含"),
    AttackTypeSpec(id="code_execution", display_name="代码执行"),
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


def get_attack_type(attack_type: str) -> AttackTypeSpec:
    """按 ID 获取攻击类型元数据；缺失或未知类型抛出 ValueError。"""
    try:
        return ATTACK_TYPES[attack_type]
    except (KeyError, TypeError) as exc:
        raise ValueError(f"未知攻击类型: {attack_type!r}") from exc


def normalize_attack_type(value) -> str:
    """校验并规范化攻击类型 ID。"""
    if not is_known_attack_type(value):
        raise ValueError(f"未知攻击类型: {value!r}")
    return value


def is_positive_label(label, attack_type: str) -> bool:
    """判断检测标签是否表示该攻击类型的正类。"""
    if not isinstance(label, str):
        return False
    kind = normalize_attack_type(attack_type)
    return label == kind or label == "attack"
