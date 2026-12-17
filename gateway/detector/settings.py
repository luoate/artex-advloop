"""本地检测器设置文件的共享读写模块。

``.local/detector.json`` 只决定网关运行什么（规则还是模型配置、运行模式、
阈值以及可选的超时覆盖）。模型端点、适配器和运行时配置保存在版本化的
模型配置文件中（config/models.json，由 profiles.py 管理）。

安全约束：所有配置在写入磁盘前都必须经过 ``parse_settings`` 校验，
仅保留白名单字段并转换为固定类型，避免任意字段被持久化。
"""

from __future__ import annotations

import json
from pathlib import Path

# 设置文件相对项目根目录的路径。
SETTINGS_RELATIVE = Path(".local") / "detector.json"
# 未保存本地设置时使用保守的规则检测配置。
DEFAULTS = {
    "detector": "rules",
    "mode": "block",
    "threshold": 0.5,
    "model_id": "",
    "model_timeout_s": None,
}


def settings_path(root: Path | None = None) -> Path:
    """返回检测器设置文件的完整路径。

    参数：
        root: 可选项目根目录；None 时根据本文件位置（<root>/gateway/detector/settings.py）
            向上两级推导出项目根目录。

    返回：
        ``<root>/.local/detector.json`` 路径。
    """
    # 通过模块位置推导默认根目录，也允许调用方显式传入根目录。
    base = Path(root) if root is not None else Path(__file__).resolve().parents[2]
    return base / SETTINGS_RELATIVE


def parse_settings(data) -> dict:
    """校验设置数据并规范化为固定字段与类型。

    校验规则：
        - 顶层必须为 JSON 对象；
        - detector 只能是 ``rules`` 或 ``model``；
        - mode 只能是 ``observe`` 或 ``block``；
        - threshold 为 0~1 的数值（排除 bool）；
        - model_id 为长度不超过 64 的字符串；
        - model_timeout_s 可为 None（不覆盖超时），或 0.1~60 的数值（排除 bool）。

    参数：
        data: 待校验的设置（通常来自 JSON 或 HTTP 请求体）。

    返回：
        规范化后的字典：threshold/model_timeout_s 转为 float（timeout 可为 None）。

    异常：
        ValueError: 任意字段类型或取值不合法。
    """
    # 校验配置结构后返回统一类型的字段，避免把任意输入直接写入磁盘。
    if not isinstance(data, dict):
        raise ValueError("检测器配置必须是 JSON 对象")
    detector = data.get("detector", DEFAULTS["detector"])
    if detector not in ("rules", "model"):
        raise ValueError("detector 必须是 rules 或 model")
    mode = data.get("mode", DEFAULTS["mode"])
    if mode not in ("observe", "block"):
        raise ValueError("mode 必须是 observe 或 block")
    threshold = data.get("threshold", DEFAULTS["threshold"])
    # 排除布尔值，因为 Python 将 bool 视为 int 的子类。
    if isinstance(threshold, bool) or not isinstance(threshold, (int, float)) or not 0 <= threshold <= 1:
        raise ValueError("threshold 必须在 0 到 1 之间")
    model_id = data.get("model_id", DEFAULTS["model_id"])
    if not isinstance(model_id, str) or len(model_id) > 64:
        raise ValueError("model_id 必须是长度不超过 64 的字符串")
    timeout = data.get("model_timeout_s")
    # 空值表示没有单独覆盖超时设置。
    if timeout is not None and (
        isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0.1 <= timeout <= 60
    ):
        raise ValueError("model_timeout_s 必须在 0.1 到 60 秒之间")
    return {
        "detector": detector,
        "mode": mode,
        "threshold": float(threshold),
        "model_id": model_id,
        "model_timeout_s": float(timeout) if timeout is not None else None,
    }


def load_settings(path: Path) -> dict | None:
    """读取并校验设置文件，失败时返回 None。

    文件不存在、不可读、非法 JSON 或字段校验失败都视为「没有有效设置」，
    由调用方（如 gateway_settings）回退到默认值，避免网关因坏配置文件无法启动。

    参数：
        path: 设置文件路径。

    返回：
        规范化后的设置字典；失败时返回 None。
    """
    # 文件不存在、无法解析或字段无效时返回空值，由调用方选择默认配置。
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return None
    try:
        return parse_settings(data)
    except ValueError:
        return None


def save_settings(path: Path, settings: dict) -> None:
    """校验并以原子方式保存设置文件。

    写入流程：先校验并规范化，再写入同目录下的临时文件 ``*.json.tmp``，
    最后用 ``replace`` 原子替换目标文件，避免写入中途异常导致文件损坏；
    父目录不存在时自动创建。

    参数：
        path: 目标设置文件路径。
        settings: 设置字典（会先经过 parse_settings 校验）。

    异常：
        ValueError: settings 字段不合法。
        OSError: 目录创建或文件写入失败。
    """
    # 先校验再写临时文件，写入完成后替换目标文件。
    clean = parse_settings(settings)
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    pending = path.with_suffix(".json.tmp")
    pending.write_text(json.dumps(clean, indent=2) + "\n", encoding="utf-8")
    pending.replace(path)


def gateway_settings(root: Path | None = None) -> dict:
    """加载网关设置，不存在或无效时返回默认值副本。

    参数：
        root: 可选项目根目录；None 时按模块位置推断。

    返回：
        设置字典；每次调用返回独立字典（或 DEFAULTS 的浅拷贝），
        调用方可以安全修改而不会污染全局 DEFAULTS。
    """
    # 返回独立的默认字典，避免调用方修改共享默认值。
    base = Path(root) if root is not None else Path(__file__).resolve().parents[2]
    return load_settings(settings_path(base)) or dict(DEFAULTS)
