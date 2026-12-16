from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import urlsplit

from gateway.detector.adapters import adapter_class, adapter_names

ROOT = Path(__file__).resolve().parents[2]
CONFIG_RELATIVE = Path("config") / "models.json"
PROFILE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")
PROFILE_KEYS = {
    "id", "name", "description", "adapter", "base_url", "timeout_s",
    "expected_model_version", "on_error", "options", "runtime",
}
RUNTIME_KINDS = ("external", "command")


class ModelProfileError(ValueError):
    pass


def profiles_path(root: Path | None = None) -> Path:
    base = Path(root) if root is not None else ROOT
    return base / CONFIG_RELATIVE


def load_catalog(path: Path | None = None) -> tuple[list[dict], str, Path]:
    """Load and validate the model config file.

    Returns ``(profiles, default_profile_id, source_path)``.
    """
    source = Path(path) if path is not None else profiles_path()
    try:
        document = json.loads(source.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ModelProfileError(f"无法读取模型配置文件：{source}") from exc
    except UnicodeError as exc:
        raise ModelProfileError(f"模型配置文件必须使用 UTF-8 编码：{source}") from exc
    except json.JSONDecodeError as exc:
        raise ModelProfileError(f"模型配置文件 JSON 格式错误（第 {exc.lineno} 行）") from exc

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
    return result, default_id, source


def _validate_profile(item, label: str) -> dict:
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
    adapter = item.get("adapter")
    if not isinstance(adapter, str) or adapter not in adapter_names():
        raise ModelProfileError(
            f"{label}.adapter 不受支持：{adapter}；可用适配器：{', '.join(sorted(adapter_names()))}"
        )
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
    options = item.get("options", {})
    if not isinstance(options, dict):
        raise ModelProfileError(f"{label}.options 必须是 JSON 对象")
    runtime = _validate_runtime(item.get("runtime", {"kind": "external"}), label)
    profile = {
        "id": profile_id,
        "name": name,
        "description": description,
        "adapter": adapter,
        "base_url": endpoint,
        "timeout_s": float(timeout),
        "expected_model_version": expected_version,
        "on_error": on_error,
        "options": options,
        "runtime": runtime,
    }
    try:
        adapter_class(adapter).validate_options(profile)
    except ValueError as exc:
        raise ModelProfileError(f"{label}.{exc}") from exc
    return profile


def _validate_base_url(endpoint, label: str) -> str:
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


def _validate_runtime(runtime, label: str) -> dict:
    if not isinstance(runtime, dict):
        raise ModelProfileError(f"{label}.runtime 必须是 JSON 对象")
    kind = runtime.get("kind", "external")
    if kind not in RUNTIME_KINDS:
        raise ModelProfileError(f"{label}.runtime.kind 必须是 {' 或 '.join(RUNTIME_KINDS)}")
    if kind == "external":
        unknown = sorted(set(runtime) - {"kind"})
        if unknown:
            raise ModelProfileError(f"{label}.runtime 为 external 时不支持字段：{', '.join(unknown)}")
        return {"kind": "external"}
    unknown = sorted(set(runtime) - {"kind", "working_dir", "command", "env", "health_timeout_s"})
    if unknown:
        raise ModelProfileError(f"{label}.runtime 包含不受支持的字段：{', '.join(unknown)}")
    working_dir = runtime.get("working_dir", ".")
    if not isinstance(working_dir, str) or not working_dir.strip():
        raise ModelProfileError(f"{label}.runtime.working_dir 不能为空")
    command = runtime.get("command")
    if (not isinstance(command, list) or not command
            or any(not isinstance(part, str) or not part for part in command)):
        raise ModelProfileError(f"{label}.runtime.command 必须是非空字符串数组")
    env = runtime.get("env", {})
    if not isinstance(env, dict) or any(
        not isinstance(key, str) or not key or not isinstance(value, str) for key, value in env.items()
    ):
        raise ModelProfileError(f"{label}.runtime.env 必须是字符串到字符串的对象")
    health_timeout = runtime.get("health_timeout_s", 120)
    if isinstance(health_timeout, bool) or not isinstance(health_timeout, (int, float)) \
            or not 1 <= health_timeout <= 600:
        raise ModelProfileError(f"{label}.runtime.health_timeout_s 必须在 1 到 600 秒之间")
    return {
        "kind": "command",
        "working_dir": working_dir,
        "command": list(command),
        "env": dict(env),
        "health_timeout_s": float(health_timeout),
    }


def load_model_profiles(path: Path | None = None) -> tuple[list[dict], Path]:
    profiles, _default, source = load_catalog(path)
    return profiles, source


def select_profile(profiles: list[dict], profile_id: str = "", default_id: str = "") -> dict:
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


def expand_placeholders(value: str, root: Path, working_dir: Path) -> str:
    return value.replace("{root}", str(root)).replace("{working_dir}", str(working_dir))


def resolve_runtime(profile: dict, root: Path) -> dict:
    """Resolve a ``command`` runtime into concrete argv, cwd and environment."""
    runtime = profile.get("runtime") or {"kind": "external"}
    if runtime.get("kind") != "command":
        return {"kind": "external"}
    root = Path(root).resolve()
    raw_dir = expand_placeholders(runtime["working_dir"], root, root)
    working_dir = Path(raw_dir)
    if not working_dir.is_absolute():
        working_dir = (root / working_dir).resolve()
    argv = [expand_placeholders(part, root, working_dir) for part in runtime["command"]]
    executable = Path(argv[0])
    if not executable.is_absolute():
        executable = working_dir / executable
    argv[0] = str(executable.resolve())
    env = {key: expand_placeholders(value, root, working_dir) for key, value in runtime.get("env", {}).items()}
    return {
        "kind": "command",
        "argv": argv,
        "working_dir": str(working_dir),
        "env": env,
        "health_timeout_s": float(runtime.get("health_timeout_s", 120)),
    }
