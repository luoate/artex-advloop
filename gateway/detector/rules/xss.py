"""XSS 规则包（rules/xss）：识别反射/存储型跨站脚本载荷特征。

规则覆盖技术家族对应的典型构造：
- script：``<script>`` 标签；
- event：事件处理器属性（onerror/onload/onmouseover 等）；
- javascript_uri：``javascript:`` / ``vbscript:`` / ``data:text/html`` 伪协议；
- svg：``<svg>`` 载荷；
- attribute：标签属性闭合/跳出（引号后接事件、src/href/style 等）。

对候选文本分别匹配，权重与评分方式与 SQLi 规则包一致。
"""
from __future__ import annotations

import re

from gateway.detector.base import Candidate, DetectionResult, NormalizedRequest

ATTACK_TYPE = "xss"

# 常见事件处理器名称（小写），用于降低自然语言中 "one=" 之类误报。
_EVENT_NAMES = (
    r"error|load|unload|click|dblclick|mouseover|mouseout|mouseenter|mouseleave|"
    r"mousemove|mousedown|mouseup|focus|blur|submit|reset|change|input|keydown|"
    r"keyup|keypress|pointerdown|pointerup|pointerover|pointerenter|pointerleave|"
    r"animationstart|animationend|animationiteration|transitionend|toggle|scroll|"
    r"wheel|copy|cut|paste|contextmenu|drag|dragstart|dragend|drop|touchstart|"
    r"touchend|touchmove|pageshow|pagehide|beforetoggle|begin|start"
)

# 每条规则：(标签, 权重, 已编译正则)。
RULES: list[tuple[str, float, re.Pattern]] = [
    # 脚本标签（含大小写与空白变体）。
    ("xss_script_tag", 0.95, re.compile(r"<\s*script\b", re.IGNORECASE)),
    # 事件处理器属性：限定常见事件名，避免普通文本误报。
    ("xss_event_handler", 0.90, re.compile(
        r"\bon(?:" + _EVENT_NAMES + r")\s*=", re.IGNORECASE
    )),
    # 任意标签内的事件属性（覆盖较少见的事件名）。
    ("xss_tag_event", 0.88, re.compile(
        r"<[^>]*\bon[a-z][a-z0-9_-]*\s*=", re.IGNORECASE
    )),
    # 伪协议 URI。
    ("xss_javascript_uri", 0.90, re.compile(
        r"\b(?:javascript|vbscript)\s*:|data\s*:\s*text/html", re.IGNORECASE
    )),
    # SVG 载荷。
    ("xss_svg_tag", 0.80, re.compile(r"<\s*svg\b", re.IGNORECASE)),
    # 危险标签。
    ("xss_dangerous_tag", 0.78, re.compile(
        r"<\s*(?:iframe|object|embed|math|marquee|details|form|meta|link|img)\b",
        re.IGNORECASE,
    )),
    # 属性闭合/跳出：引号后接事件或危险属性（不包含普通标签的引号+>结尾）。
    ("xss_attr_breakout", 0.80, re.compile(
        r"[\"']\s*(?:\s+on[a-z]+\s*=|\s*(?:src|href|style|srcdoc)\s*=)",
        re.IGNORECASE,
    )),
    # 常见 DOM sink。
    ("xss_dom_sink", 0.72, re.compile(
        r"document\.(?:cookie|write|writeln|location)|window\.location|"
        r"\binnerhtml\b|\bouterhtml\b|\beval\s*\(",
        re.IGNORECASE,
    )),
]

THRESHOLD = 0.5

# 规则标签到攻击技术家族的映射（按优先级）。
_TAG_FAMILIES = (
    ("script", {"xss_script_tag"}),
    ("javascript_uri", {"xss_javascript_uri"}),
    ("svg", {"xss_svg_tag"}),
    ("attribute", {"xss_attr_breakout"}),
    ("event", {"xss_event_handler", "xss_tag_event", "xss_dangerous_tag", "xss_dom_sink"}),
)


def classify_xss_family(hits: list[str], value: str = "") -> str:
    """根据规则命中（及载荷文本）推断 XSS 技术家族。"""
    hit_set = set(hits or [])
    for family, tags in _TAG_FAMILIES:
        if tags & hit_set:
            return family
    lowered = (value or "").lower().strip()
    if "<script" in lowered:
        return "script"
    if re.search(r"\b(?:javascript|vbscript)\s*:", lowered):
        return "javascript_uri"
    if "<svg" in lowered:
        return "svg"
    if re.match(r"^[\"']", lowered) or re.search(r"[\"']\s*(?:\s+on[a-z]+\s*=|\s*(?:src|href|style|srcdoc)\s*=)", lowered):
        return "attribute"
    if re.search(r"\bon[a-z][a-z0-9_-]*\s*=", lowered):
        return "event"
    return "unknown"


def _match_candidate(candidate: Candidate) -> tuple[list[str], list[float], dict]:
    """对单个候选文本应用 XSS 规则，返回 (hits, weights, evidence)。"""
    # XSS 规则依赖原始字符形态（引号/尖括号），只使用 decoded/raw 文本。
    subjects = {candidate.decoded or "", candidate.raw or ""}
    hits: list[str] = []
    weights: list[float] = []
    evidence: dict = {}
    for tag, weight, pattern in RULES:
        for subject in subjects:
            if subject and pattern.search(subject):
                hits.append(tag)
                weights.append(weight)
                evidence[tag] = candidate.decoded or candidate.raw
                break
    return hits, weights, evidence


def detect_candidates(req: NormalizedRequest, *, detector_name: str, version: str,
                      threshold: float = THRESHOLD) -> DetectionResult:
    """对请求所有候选执行 XSS 规则匹配并汇总。"""
    hits: list[str] = []
    weights: list[float] = []
    evidence: dict = {}
    for candidate in req.candidates:
        candidate_hits, candidate_weights, candidate_evidence = _match_candidate(candidate)
        if not candidate_hits:
            continue
        hits.extend(candidate_hits)
        weights.extend(candidate_weights)
        evidence[candidate.name] = {
            "location": candidate.location,
            "hits": candidate_hits,
            "snippet": candidate_evidence,
        }
    if weights:
        score = min(1.0, max(weights) + 0.05 * (len(weights) - 1))
    else:
        score = 0.0
    return DetectionResult(
        label=ATTACK_TYPE if score >= threshold else "benign",
        score=round(score, 4),
        hits=sorted(set(hits)),
        evidence=evidence,
        detector_name=detector_name,
        detector_version=version,
        attack_type=ATTACK_TYPE,
    )
