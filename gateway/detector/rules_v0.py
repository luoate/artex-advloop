"""兼容入口：规则检测器已拆分为按攻击类型注册的 ``gateway.detector.rules`` 包。

SQLi 规则包位于 ``gateway.detector.rules.sqli``，XSS 规则包位于
``gateway.detector.rules.xss``；本模块保留原有导入路径
（``RulesDetector`` / ``RULES`` / ``THRESHOLD`` / ``_match_candidate``）。
"""
from __future__ import annotations

from gateway.detector.rules import RulesDetector, THRESHOLD
from gateway.detector.rules.sqli import RULES, _match_candidate, _quote_imbalance

__all__ = ["RULES", "RulesDetector", "THRESHOLD", "_match_candidate", "_quote_imbalance"]
