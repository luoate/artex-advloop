# 模型配置清单加载与校验模块。
# 负责读取版本化的 config/models.json，校验并规范化每个检测服务配置（profile）。
# 所有检测服务统一使用 advloop-detect-v1 协议；本模块描述服务地址、超时、
# 期望版本、失败策略以及服务支持评估的攻击类型，服务进程由外部独立部署和启停。
from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import urlsplit

from groundtruth.attack_types import is_known_attack_type

ROOT = Path(__file__).resolve().parents[2]
CONFIG_RELATIVE = Path("config") / "models.json"
PROFILE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")
PROFILE_KEYS = {
    "id", "name", "description", "base_url", "timeout_s",
    "expected_model_version", "on_error", "attack_types",
}


class ModelProfileError(ValueError):
    """模型配置读取、解析或校验失败时抛出的统一异常（ValueError 子类）。"""


def profiles_path(root: Path | None = None) -> Path:
    """返回模型配置清单 config/models.json 的完整路径。"""
    base = Path(root) if root is not None else ROOT
    return base / CONFIG_RELATIVE


def load_catalog(path: Path | None = None) -> tuple[list[dict], str, Path]:
    """加载并校验模型配置文件，返回 (profiles, default_profile_id, source_path)。"""
    source = Path(path) if path is not None else profiles_path()
    try:
        document = json.loads(source.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ModelProfileError(f"无法读取模型配置文件：{source}") from exc
    except UnicodeError as exc:
        raise ModelProfileError(f"模型配置文件必须使用 UTF-8 编码：{source}") from exc
    except json.JSONDecodeError as exc:
        raise ModelProfileError(f"模型配置文件 JSON 格式错误（第 {exc.lineno} 行）") from exc

    profiles, default_id = _parse_catalog_document(document)
    return profiles, default_id, source


def _parse_catalog_document(document) -> tuple[list[dict], str]:
    """校验模型配置清单文档，返回规范化后的 (profiles, default_id)。"""
    schema_version = document.get("schema_version") if isinstance(document, dict) else None
    if (not isinstance(document, dict) or isinstance(schema_version, bool)
            or not isinstance(schema_version, int) or schema_version != 1):
        raise ModelProfileError("模型配置文件必须是 schema_version 为 1 的 JSON 对象")
    raw_profiles = document.get("profiles")
    if not isinstance(raw_profiles, list):
        raise ModelProfileError("模型配置文件缺少 profiles 数组")
    default_id = document.get("default_profile", "")
    if not isinstance(default_id, str):
        raise ModelProfileError("default_profile 必须是字符串")

    result = []
    seen = set()
    endpoints: dict[str, str] = {}
    for index, item in enumerate(raw_profiles):
        label = f"profiles[{index}]"
        profile = _validate_profile(item, label)
        if profile["id"] in seen:
            raise ModelProfileError(f"模型 ID 重复：{profile['id']}")
        if profile["base_url"] in endpoints:
            raise ModelProfileError(
                f"{label}.base_url 与模型 {endpoints[profile['base_url']]} 重复：{profile['base_url']}"
            )
        seen.add(profile["id"])
        endpoints[profile["base_url"]] = profile["id"]
        result.append(profile)
    if default_id and default_id not in seen:
        raise ModelProfileError(f"default_profile 指向不存在的模型：{default_id}")
    return result, default_id


def save_catalog(path: Path | None, profiles: list[dict], default_id: str = "") -> tuple[list[dict], str, Path]:
    """校验并以原子方式写入模型配置清单。"""
    source = Path(path) if path is not None else profiles_path()
    document = {"schema_version": 1, "default_profile": default_id, "profiles": list(profiles)}
    clean_profiles, clean_default = _parse_catalog_document(document)
    payload = {
        "schema_version": 1,
        "default_profile": clean_default,
        "profiles": clean_profiles,
    }
    source.parent.mkdir(parents=True, exist_ok=True)
    pending = source.with_name(source.name + ".tmp")
    pending.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    pending.replace(source)
    loaded_profiles, loaded_default, _ = load_catalog(source)
    return loaded_profiles, loaded_default, source


def _validate_profile(item, label: str) -> dict:
    """校验并规范化单个检测服务配置条目。"""
    if not isinstance(item, dict):
        raise ModelProfileError(f"{label} 必须是 JSON 对象")
    unknown = sorted(set(item) - PROFILE_KEYS)
    if unknown:
        raise ModelProfileError(f"{label} 包含不受支持的字段：{', '.join(unknown)}")
    profile_id = item.get("id")
    if not isinstance(profile_id, str) or not PROFILE_ID_RE.fullmatch(profile_id):
        raise ModelProfileError(f"{label}.id 格式无效")
    name = item.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ModelProfileError(f"{label}.name 不能为空")
    description = item.get("description", "")
    if not isinstance(description, str):
        raise ModelProfileError(f"{label}.description 必须是字符串")
    endpoint = _validate_base_url(item.get("base_url"), label)
    timeout = item.get("timeout_s", 3.0)
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0.1 <= timeout <= 60:
        raise ModelProfileError(f"{label}.timeout_s 必须在 0.1 到 60 秒之间")
    expected_version = item.get("expected_model_version", "")
    if not isinstance(expected_version, str):
        raise ModelProfileError(f"{label}.expected_model_version 必须是字符串")
    on_error = item.get("on_error", "allow")
    if on_error not in ("allow", "block"):
        raise ModelProfileError(f"{label}.on_error 必须是 allow 或 block")
    if "attack_types" not in item:
        raise ModelProfileError(f"{label}.attack_types 不能为空")
    attack_types = item["attack_types"]
    if not isinstance(attack_types, list) or not attack_types:
        raise ModelProfileError(f"{label}.attack_types 必须是非空攻击类型数组")
    if any(not is_known_attack_type(kind) for kind in attack_types):
        raise ModelProfileError(f"{label}.attack_types 包含未知攻击类型")
    if len(set(attack_types)) != len(attack_types):
        raise ModelProfileError(f"{label}.attack_types 不能包含重复攻击类型")
    return {
        "id": profile_id,
        "name": name,
        "description": description,
        "base_url": endpoint,
        "timeout_s": float(timeout),
        "expected_model_version": expected_version,
        "on_error": on_error,
        "attack_types": list(attack_types),
    }


def _validate_base_url(endpoint, label: str) -> str:
    """校验并规范化模型服务的基础 URL。"""
    if not isinstance(endpoint, str):
        raise ModelProfileError(f"{label}.base_url 必须是 http(s) 地址")
    endpoint = endpoint.strip().rstrip("/")
    try:
        parsed = urlsplit(endpoint)
        _ = parsed.port
    except ValueError as exc:
        raise ModelProfileError(f"{label}.base_url 必须是有效的 http(s) 地址") from exc
    if (parsed.scheme not in ("http", "https") or not parsed.hostname
            or parsed.username or parsed.password or parsed.query or parsed.fragment):
        raise ModelProfileError(f"{label}.base_url 必须是 http(s) 地址")
    return endpoint


def load_model_profiles(path: Path | None = None) -> tuple[list[dict], Path]:
    """仅加载模型配置列表（忽略默认模型 id）的便捷封装。"""
    profiles, _default, source = load_catalog(path)
    return profiles, source


def profile_attack_types(profile: dict) -> tuple[str, ...]:
    """返回 profile 显式声明的攻击类型；缺失、空值、未知或重复时抛出 ModelProfileError。"""
    values = profile.get("attack_types")
    if not isinstance(values, (list, tuple)) or not values:
        raise ModelProfileError("模型配置缺少非空 attack_types 数组")
    kinds = tuple(values)
    if any(not is_known_attack_type(kind) for kind in kinds):
        raise ModelProfileError("模型配置 attack_types 包含未知攻击类型")
    if len(set(kinds)) != len(kinds):
        raise ModelProfileError("模型配置 attack_types 不能包含重复攻击类型")
    return kinds


def select_profile(profiles: list[dict], profile_id: str = "", default_id: str = "") -> dict:
    """按优先级从配置列表中选择一个模型配置。"""
    if profile_id:
        match = next((item for item in profiles if item["id"] == profile_id), None)
        if match is None:
            raise ModelProfileError(f"模型配置不存在：{profile_id}")
        return match
    if default_id:
        match = next((item for item in profiles if item["id"] == default_id), None)
        if match is not None:
            return match
    if profiles:
        return profiles[0]
    raise ModelProfileError("模型配置文件中没有可用模型")
