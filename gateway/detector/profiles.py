# 模型配置清单加载与校验模块。
# 负责读取版本化的 config/models.json，校验并规范化每个模型配置（profile），
# 包括适配器类型、服务地址、超时、期望版本、出错策略、适配器专属选项和运行方式。
# 在系统中的位置：
#   - gateway.proxy 启动时通过 load_catalog/select_profile 选择模型检测器配置；
#   - gateway.detector.adapters 使用 profile 构造具体的 HTTP 适配器；
#   - gateway.detector.runtime 使用 resolve_runtime 将 command 型运行时解析为 argv/cwd/env；
#   - 控制面板保存模型配置时也会调用这些校验函数。
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from urllib.parse import urlsplit

from gateway.detector.adapters import adapter_class, adapter_names
from project_config import load_dotenv, models_dir, venv_python

# 项目根目录：本文件位于 <root>/gateway/detector/profiles.py，向上两级即项目根目录。
ROOT = Path(__file__).resolve().parents[2]
# 模型清单相对于项目根目录保存，避免依赖启动命令所在的目录。
CONFIG_RELATIVE = Path("config") / "models.json"
# 标识以小写字母或数字开头，后续允许点、下划线和连字符，总长度为 2 至 64。
PROFILE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")
# 显式列出允许的字段，拼错字段时可以尽早发现。
PROFILE_KEYS = {
    "id", "name", "description", "adapter", "base_url", "timeout_s",
    "expected_model_version", "on_error", "options", "runtime",
}
# 运行时类型：external 表示模型服务由外部独立管理；
# command 表示由项目（runtime.py）负责启动/停止本地推理进程。
RUNTIME_KINDS = ("external", "command")


class ModelProfileError(ValueError):
    """模型配置读取、解析或校验失败时抛出的统一异常（ValueError 子类）。"""
    # 清单读取和字段校验使用同一种异常，便于调用方展示配置错误。
    pass


def profiles_path(root: Path | None = None) -> Path:
    """返回模型配置清单 config/models.json 的完整路径。

    参数：
        root: 可选项目根目录；None 表示使用模块推导出的 ``ROOT``。

    返回：
        ``<root>/config/models.json`` 路径。
    """
    # 允许调用方传入根目录，便于从其他工作目录定位清单。
    base = Path(root) if root is not None else ROOT
    return base / CONFIG_RELATIVE


def load_catalog(path: Path | None = None) -> tuple[list[dict], str, Path]:
    """加载并校验模型配置文件。

    校验内容包括：
        - 文件可读、UTF-8 编码、合法 JSON；
        - 顶层为对象且 ``schema_version == 1``（显式排除 bool 类型）；
        - ``profiles`` 为数组、``default_profile`` 为字符串；
        - 每个 profile 通过 ``_validate_profile`` 校验；
        - 模型 id 不重复、``base_url`` 不重复；
        - ``default_profile``（若非空）必须指向已存在的 id。

    参数：
        path: 配置文件路径；None 时使用 ``profiles_path()``。

    返回：
        三元组 ``(profiles, default_profile_id, source_path)``；
        profiles 为规范化后的配置字典列表。

    异常：
        ModelProfileError: 文件不存在/不可读、编码错误、JSON 语法错误、
            结构或字段校验失败、重复 id/端点、默认模型不存在等情况。
    """
    source = Path(path) if path is not None else profiles_path()
    # 分别报告文件访问、字符编码和 JSON 语法错误，保留原始异常作为原因。
    try:
        document = json.loads(source.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ModelProfileError(f"无法读取模型配置文件：{source}") from exc
    except UnicodeError as exc:
        raise ModelProfileError(f"模型配置文件必须使用 UTF-8 编码：{source}") from exc
    except json.JSONDecodeError as exc:
        raise ModelProfileError(f"模型配置文件 JSON 格式错误（第 {exc.lineno} 行）") from exc

    # JSON 中的布尔值在 Python 中也属于整数类型，因此单独排除。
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
    # 同时记录标识和端点，避免清单中出现含义不明确的重复配置。
    seen = set()
    endpoints: dict[str, str] = {}
    for index, item in enumerate(raw_profiles):
        # label 记录数组下标，校验错误信息可直接定位到具体条目。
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
    # 若声明了默认模型，它必须存在于 profiles 中，防止静默回退到首项。
    if default_id and default_id not in seen:
        raise ModelProfileError(f"default_profile 指向不存在的模型：{default_id}")
    return result, default_id, source


def _validate_profile(item, label: str) -> dict:
    """校验并规范化单个模型配置条目。

    参数：
        item: 从 JSON 中读取的原始配置（应为 dict）。
        label: 错误信息中的位置标签，例如 ``profiles[0]``。

    返回：
        仅包含 ``PROFILE_KEYS`` 且已做类型转换/默认值填充的规范字典：
        timeout_s 为 float、options 为 dict、runtime 为规范化后的运行时配置。

    异常：
        ModelProfileError: 任意字段缺失、类型错误、取值越界、未知字段，
            或适配器专属选项校验失败（由 adapter.validate_options 抛出 ValueError 后包装）。
    """
    # label 包含数组位置，便于用户在清单中定位错误。
    if not isinstance(item, dict):
        raise ModelProfileError(f"{label} 必须是 JSON 对象")
    # 任何不在白名单中的字段都视为拼写错误并拒绝，防止配置被静默忽略。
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
    # 适配器 ID 必须是已注册的适配器名称之一（见 adapters.ADAPTERS）。
    if not isinstance(adapter, str) or adapter not in adapter_names():
        raise ModelProfileError(
            f"{label}.adapter 不受支持：{adapter}；可用适配器：{', '.join(sorted(adapter_names()))}"
        )
    endpoint = _validate_base_url(item.get("base_url"), label)
    timeout = item.get("timeout_s", 3.0)
    # 排除 bool（bool 是 int 子类），并限制超时在 0.1~60 秒。
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0.1 <= timeout <= 60:
        raise ModelProfileError(f"{label}.timeout_s 必须在 0.1 到 60 秒之间")
    expected_version = item.get("expected_model_version", "")
    if not isinstance(expected_version, str):
        raise ModelProfileError(f"{label}.expected_model_version 必须是字符串")
    # on_error 决定模型服务不可用时网关的默认判定：allow 放行（benign）或 block 拦截（sqli）。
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
        # 由具体适配器检查自身选项，公共清单校验只处理共享字段。
        adapter_class(adapter).validate_options(profile)
    except ValueError as exc:
        raise ModelProfileError(f"{label}.{exc}") from exc
    return profile


def _validate_base_url(endpoint, label: str) -> str:
    """校验并规范化模型服务的基础 URL。

    要求：
        - 必须是字符串，去空白并去除末尾斜杠（避免拼接路径时出现 ``//``）；
        - 协议只能是 http 或 https，且必须有主机名；
        - 不允许携带用户名/密码、查询字符串或片段标识；
        - 端口必须合法（访问 ``parsed.port`` 触发 urllib 校验）。

    参数：
        endpoint: 原始 base_url 值。
        label: 错误信息中的位置标签。

    返回：
        去除末尾斜杠后的 URL 字符串。

    异常：
        ModelProfileError: 类型错误或 URL 不符合上述约束。
    """
    # 去掉末尾斜杠，避免后续拼接接口路径时出现双斜杠。
    if not isinstance(endpoint, str):
        raise ModelProfileError(f"{label}.base_url 必须是 http(s) 地址")
    endpoint = endpoint.strip().rstrip("/")
    try:
        parsed = urlsplit(endpoint)
        # 访问 port 属性会触发 urllib 对非法端口的校验。
        _ = parsed.port
    except ValueError as exc:
        raise ModelProfileError(f"{label}.base_url 必须是有效的 http(s) 地址") from exc
    if (parsed.scheme not in ("http", "https") or not parsed.hostname
            or parsed.username or parsed.password or parsed.query or parsed.fragment):
        raise ModelProfileError(f"{label}.base_url 必须是 http(s) 地址")
    return endpoint


def _validate_runtime(runtime, label: str) -> dict:
    """校验并规范化模型服务的运行时配置（启动方式）。

    external:
        模型服务由外部管理，只允许 ``{"kind": "external"}``，返回该规范字典。
    command:
        由项目启动本地进程，允许字段 kind/working_dir/command/env/health_timeout_s，
        校验：
            - working_dir 非空字符串，默认 ".";
            - command 为非空字符串列表（argv 形式，避免 shell 注入）；
            - env 为字符串到字符串的字典；
            - health_timeout_s 为 1~600 秒的数值（默认 120，转换为 float）。

    参数：
        runtime: 原始 runtime 配置值。
        label: 错误信息中的位置标签。

    返回：
        规范化后的运行时配置字典。

    异常：
        ModelProfileError: 任意字段非法或包含未知字段。
    """
    # 外部服务无需由项目启动，命令型运行时则需要明确的启动参数。
    if not isinstance(runtime, dict):
        raise ModelProfileError(f"{label}.runtime 必须是 JSON 对象")
    kind = runtime.get("kind", "external")
    if kind not in RUNTIME_KINDS:
        raise ModelProfileError(f"{label}.runtime.kind 必须是 {' 或 '.join(RUNTIME_KINDS)}")
    if kind == "external":
        # external 类型不允许携带任何额外字段，防止误配置被忽略。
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
    # command 必须以数组给出且每个元素都是非空字符串。
    if (not isinstance(command, list) or not command
            or any(not isinstance(part, str) or not part for part in command)):
        raise ModelProfileError(f"{label}.runtime.command 必须是非空字符串数组")
    env = runtime.get("env", {})
    if not isinstance(env, dict) or any(
        not isinstance(key, str) or not key or not isinstance(value, str) for key, value in env.items()
    ):
        raise ModelProfileError(f"{label}.runtime.env 必须是字符串到字符串的对象")
    health_timeout = runtime.get("health_timeout_s", 120)
    # 排除 bool，健康检查等待时间限制在 1~600 秒。
    if isinstance(health_timeout, bool) or not isinstance(health_timeout, (int, float)) \
            or not 1 <= health_timeout <= 600:
        raise ModelProfileError(f"{label}.runtime.health_timeout_s 必须在 1 到 600 秒之间")
    return {
        "kind": "command",
        "working_dir": working_dir,
        # 复制列表/字典，避免与传入的原始 JSON 对象共享引用。
        "command": list(command),
        "env": dict(env),
        "health_timeout_s": float(health_timeout),
    }


def load_model_profiles(path: Path | None = None) -> tuple[list[dict], Path]:
    """仅加载模型配置列表（忽略默认模型 id）的便捷封装。

    参数：
        path: 配置文件路径；None 时使用默认清单路径。

    返回：
        二元组 ``(profiles, source_path)``。

    异常：
        ModelProfileError: 配置读取或校验失败（由 load_catalog 抛出）。
    """
    # 仅需要配置列表的调用方可以使用此封装，忽略默认模型标识。
    profiles, _default, source = load_catalog(path)
    return profiles, source


def select_profile(profiles: list[dict], profile_id: str = "", default_id: str = "") -> dict:
    """按优先级从配置列表中选择一个模型配置。

    选择顺序：
        1. 若显式指定 ``profile_id``，必须命中，否则抛出 ModelProfileError；
        2. 否则若指定了 ``default_id`` 且存在于列表中，使用它；
        3. 否则取列表第一项；
        4. 列表为空时抛出 ModelProfileError。

    参数：
        profiles: 已校验的模型配置列表。
        profile_id: 调用方显式选择的模型 id（如来自环境变量/设置文件）。
        default_id: 清单中的默认模型 id。

    返回：
        选中的模型配置字典（引用列表中的元素，不做拷贝）。

    异常：
        ModelProfileError: 显式 id 不存在或列表为空。
    """
    # 显式指定的标识不存在时直接报错，避免悄悄选中其他模型。
    if profile_id:
        match = next((item for item in profiles if item["id"] == profile_id), None)
        if match is None:
            raise ModelProfileError(f"模型配置不存在：{profile_id}")
        return match
    # 未指定模型时优先使用清单默认值，最后取列表首项。
    if default_id:
        match = next((item for item in profiles if item["id"] == default_id), None)
        if match is not None:
            return match
    if profiles:
        return profiles[0]
    raise ModelProfileError("模型配置文件中没有可用模型")


# 匹配 ``{env:NAME}`` 或 ``{env:NAME:-默认值}`` 环境变量占位符。
_ENV_PLACEHOLDER_RE = re.compile(r"\{env:([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


def expand_placeholders(value: str, root: Path, working_dir: Path) -> str:
    """将配置字符串中的占位符替换为当前机器上的实际路径或环境变量值。

    支持的占位符：
        ``{root}``        -> 项目根目录；
        ``{working_dir}`` -> 解析后的工作目录；
        ``{models}``      -> 模型权重目录（环境变量 ``MODELS_DIR``，默认 ``<root>/models``）；
        ``{venv_python}`` -> 项目虚拟环境解释器（Windows 为 Scripts/python.exe，POSIX 为 bin/python）；
        ``{env:NAME}``    -> 环境变量 NAME 的值，未设置时抛出 ModelProfileError；
        ``{env:NAME:-默认值}`` -> 未设置或为空时使用默认值（默认值中可继续使用其他占位符）。

    参数：
        value: 可能包含占位符的原始字符串（命令参数、环境变量值、工作目录等）。
        root: 项目根目录。
        working_dir: 工作目录路径。

    返回：
        替换占位符后的字符串。

    异常：
        ModelProfileError: ``{env:NAME}`` 引用的环境变量未设置且没有默认值。
    """
    # 第一轮替换路径类占位符，使 {env:NAME:-{venv_python}} 这类默认值先变成具体路径。
    def replace_paths(text: str) -> str:
        return (
            text.replace("{root}", str(root))
            .replace("{working_dir}", str(working_dir))
            .replace("{models}", str(models_dir(root)))
            .replace("{venv_python}", str(venv_python(root)))
        )

    expanded = replace_paths(value)

    # 展开环境变量占位符；空值视为未设置，与 shell 的 :- 语义一致。
    def replace_env(match: re.Match) -> str:
        name, default = match.group(1), match.group(2)
        current = os.environ.get(name)
        if current is None or current == "":
            if default is None:
                raise ModelProfileError(f"模型运行时配置引用了未设置的环境变量：{name}")
            current = default
        return current

    if "{env:" in expanded:
        expanded = _ENV_PLACEHOLDER_RE.sub(replace_env, expanded)
    # 环境变量的值本身可能包含 {root}/{models} 等占位符，再做一次路径替换。
    return replace_paths(expanded)


def resolve_runtime(profile: dict, root: Path) -> dict:
    """把 ``command`` 型运行时解析为具体的 argv、cwd 与环境变量。

    解析规则：
        - external 类型原样返回 ``{"kind": "external"}``；
        - working_dir 支持占位符，相对路径基于项目根目录解析为绝对路径；
        - command 每一项都展开占位符；首个元素为可执行文件，若为相对路径
          则基于工作目录解析并转为绝对路径；
        - env 中每个值展开占位符；
        - health_timeout_s 保留为 float。

    参数：
        profile: 已校验的模型配置字典。
        root: 项目根目录。

    返回：
        external: ``{"kind": "external"}``；
        command: ``{"kind", "argv", "working_dir", "env", "health_timeout_s"}``。

    异常：
        配置已在校验阶段保证字段完整；路径解析可能由 Path 抛出 OSError。
    """
    runtime = profile.get("runtime") or {"kind": "external"}
    if runtime.get("kind") != "command":
        return {"kind": "external"}
    root = Path(root).resolve()
    # 加载项目 .env（不覆盖已有进程环境变量），供 {env:NAME} 占位符读取模型路径等配置。
    load_dotenv(root=root)
    # 工作目录可使用绝对路径，也可相对于项目根目录。
    raw_dir = expand_placeholders(runtime["working_dir"], root, root)
    working_dir = Path(raw_dir)
    if not working_dir.is_absolute():
        working_dir = (root / working_dir).resolve()
    argv = [expand_placeholders(part, root, working_dir) for part in runtime["command"]]
    # 相对的可执行文件路径按工作目录解析，其余参数保持独立的数组元素。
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
