# 检测器热加载模块。
# 网关运行期间监控 .local/detector.json 与 config/models.json 的元信息变化，
# 一旦检测器选择、阈值、模式或 HTTP 服务地址发生变化，就重建检测器并原子替换，
# 无需重启网关进程即可无感切换；当前请求使用旧检测器完成，后续请求立即使用新检测器。
from __future__ import annotations

import contextlib
import dataclasses
import threading
from pathlib import Path

from gateway.config import GatewayConfig
from gateway.detector import Detector, RulesDetector
from gateway.detector.adapters import create_detector
from gateway.detector.profiles import (
    ROOT,
    ModelProfileError,
    load_catalog,
    profiles_path,
    select_profile,
)
from gateway.detector.settings import load_settings, settings_path


def build_detector(config: GatewayConfig, root: Path | None = None) -> tuple[Detector, dict | None, str]:
    """根据配置构建检测器实例。

    参数：
        config: 网关配置；使用 ``config.detector`` 区分 rules 与 model，
            并读取 threshold、model_profile。
        root: 项目根目录；None 时使用默认根目录定位 config/models.json。

    返回：
        三元组 ``(detector, profile, model_error)``：
            - detector: 已初始化的检测器（RulesDetector 或 ModelDetector）；
            - profile: 模型检测器使用的完整模型配置字典；规则模式或失败时为 None；
            - model_error: 模型配置加载失败的说明字符串；成功或规则模式时为空串。

    异常：
        不向外抛出配置类异常。当模型配置缺失/非法（ModelProfileError）或
        适配器不可用（ValueError）时，回退到内置规则检测器，并将错误信息
        通过 health 接口暴露，保证网关仍可用。
    """
    if config.detector == "model":
        try:
            # 加载版本化的模型清单（config/models.json），并选择指定或默认模型配置。
            profiles, default_id, _source = load_catalog(profiles_path(root))
            profile = select_profile(profiles, config.model_profile, default_id)
            # 依据 profile 中的 adapter 字段创建对应的模型检测器。
            return create_detector(profile, threshold=config.threshold), profile, ""
        except (ModelProfileError, ValueError) as exc:
            # 模型配置不可用时降级为规则检测器，并记录错误原因供健康检查展示。
            return RulesDetector(threshold=config.threshold), None, str(exc)
    return RulesDetector(threshold=config.threshold), None, ""


def _file_stamp(path: Path) -> tuple[int, int, int] | None:
    """返回文件的 (mtime_ns, ctime_ns, size) 签名；文件不存在或不可读时返回 None。"""
    try:
        stat = path.stat()
    except OSError:
        return None
    return (stat.st_mtime_ns, stat.st_ctime_ns, stat.st_size)


class _DetectorSlot:
    """检测器引用计数槽：在途请求用完旧检测器后才释放其连接资源。"""

    __slots__ = ("detector", "active", "retired")

    def __init__(self, detector):
        self.detector = detector
        self.active = 0
        self.retired = False


class DetectorRuntime:
    """网关检测器运行时：持有当前检测器，并在配置文件变化时热切换。

    线程安全：同步与切换在锁内完成；读取方通过 ``borrow`` 持有检测器引用，
    正在执行的推理不会因热切换被提前关闭连接，旧检测器在最后一个在途请求
    结束后释放其 HTTP 连接池。
    """

    def __init__(self, config: GatewayConfig, root: Path | None = None):
        self.root = Path(root) if root is not None else ROOT
        self.config = config
        self._settings_file = settings_path(self.root)
        self._catalog_file = profiles_path(self.root)
        self._lock = threading.Lock()
        self.detector, self.profile, self.error = build_detector(config, self.root)
        self._slot = _DetectorSlot(self.detector)
        try:
            self.detector.warmup()
        except Exception:  # noqa: BLE001 - 预热失败由检测器内部按 on_error 降级
            pass
        self._signature = self._current_signature()

    @contextlib.contextmanager
    def borrow(self):
        """借出当前检测器引用；归还时若该槽已退役则关闭其连接资源。"""
        with self._lock:
            slot = self._slot
            slot.active += 1
            detector = slot.detector
        try:
            yield detector
        finally:
            retired = None
            with self._lock:
                slot.active -= 1
                if slot.retired and slot.active == 0 and slot.detector is not None:
                    retired = slot.detector
                    slot.detector = None
            if retired is not None:
                try:
                    retired.close()
                except Exception:  # noqa: BLE001 - 释放旧连接失败不影响服务
                    pass

    def _current_signature(self) -> tuple:
        """同时覆盖设置文件与模型清单，任一变化都触发重建。"""
        return (_file_stamp(self._settings_file), _file_stamp(self._catalog_file))

    def _config_from_settings(self) -> GatewayConfig:
        """只从设置文件重建动态字段，保留上游映射等静态配置。"""
        saved = load_settings(self._settings_file)
        # 设置文件缺失或不可读时保留当前动态配置，仅可能因模型清单变化而重建检测器。
        if saved is None:
            return self.config
        return dataclasses.replace(
            self.config,
            mode=saved["mode"],
            threshold=saved["threshold"],
            detector=saved["detector"],
            model_profile=saved["model_id"],
        )

    def sync(self) -> bool:
        """若配置文件有变化则重建并替换检测器，返回是否发生了切换。"""
        retired = None
        with self._lock:
            signature = self._current_signature()
            if signature == self._signature:
                return False
            new_config = self._config_from_settings()
            detector, profile, error = build_detector(new_config, self.root)
            try:
                detector.warmup()
            except Exception:  # noqa: BLE001 - 预热失败不阻止切换，调用时会按 on_error 降级
                pass
            old_detector = self.detector
            old_slot = self._slot
            old_slot.retired = True
            self.config = new_config
            self.detector = detector
            self._slot = _DetectorSlot(detector)
            self.profile = profile
            self.error = error
            self._signature = signature
            if old_detector is not None and old_detector is not detector and old_slot.active == 0:
                retired = old_detector
                old_slot.detector = None
        if retired is not None:
            try:
                retired.close()
            except Exception:  # noqa: BLE001 - 释放旧连接失败不影响新检测器
                pass
        return True

    def close(self) -> None:
        """释放当前检测器的连接资源。"""
        with self._lock:
            try:
                self.detector.close()
            except Exception:  # noqa: BLE001 - 关闭阶段忽略次级错误
                pass
