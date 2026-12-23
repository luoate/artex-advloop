"""XSS 载荷识别与反射验证辅助函数。

真值底线：
1. 空载荷、普通文本、仅包含 ``<script>`` 关键字但未与本次请求绑定的响应不算成功；
2. 载荷必须包含可执行的 XSS 结构（脚本标签、事件属性、伪协议、SVG/危险标签或属性闭合）；
3. 响应中必须出现未转义的载荷或带唯一标记的可执行片段，不能只是 HTML 实体转义后的文本；
4. 若载荷带有唯一标记 ``gt_<nonce>``，响应中的可执行证据必须与该标记同时出现。
"""
from __future__ import annotations

import html
import re

# 唯一标记：载荷中使用 gt_<nonce> 形式关联本次请求。
XSS_MARKER_RE = re.compile(r"(?<![A-Za-z0-9_])gt_[A-Za-z0-9_-]{4,}(?![A-Za-z0-9_])", re.IGNORECASE)

# 常见事件处理器名（与规则包保持一致，避免自然语言误报）。
_EVENT_NAME_RE = (
    r"error|load|unload|click|dblclick|mouseover|mouseout|mouseenter|mouseleave|"
    r"mousemove|mousedown|mouseup|focus|blur|submit|reset|change|input|keydown|"
    r"keyup|keypress|pointerdown|pointerup|pointerover|pointerenter|pointerleave|"
    r"animationstart|animationend|animationiteration|transitionend|toggle|scroll|"
    r"wheel|copy|cut|paste|contextmenu|drag|dragstart|dragend|drop|touchstart|"
    r"touchend|touchmove|pageshow|pagehide|beforetoggle|begin|start"
)

_XSS_SIGNALS = (
    re.compile(r"<\s*script\b", re.IGNORECASE),
    re.compile(r"\bon(?:" + _EVENT_NAME_RE + r")\s*=", re.IGNORECASE),
    re.compile(r"<[^>]*\bon[a-z][a-z0-9_-]*\s*=", re.IGNORECASE),
    re.compile(r"\b(?:javascript|vbscript)\s*:|data\s*:\s*text/html", re.IGNORECASE),
    re.compile(r"<\s*svg\b", re.IGNORECASE),
    re.compile(
        r"<\s*(?:iframe|object|embed|math|marquee|details|form|meta|link)\b",
        re.IGNORECASE,
    ),
    re.compile(r"[\"']\s*(?:\s+on[a-z]+\s*=|\s*(?:src|href|style|srcdoc)\s*=)", re.IGNORECASE),
    re.compile(
        r"document\.(?:cookie|write|writeln|location)|window\.location|"
        r"\binnerhtml\b|\bouterhtml\b|\beval\s*\(",
        re.IGNORECASE,
    ),
)


def looks_like_xss(value: str) -> bool:
    """判断文本是否包含可执行的 XSS 载荷结构（不是普通输入或孤立的 ``alert`` 文本）。"""
    if not isinstance(value, str) or not value.strip():
        return False
    return any(pattern.search(value) for pattern in _XSS_SIGNALS)


def extract_markers(value: str) -> list[str]:
    """提取载荷中的唯一标记（gt_<nonce>），保持出现顺序去重。"""
    if not isinstance(value, str):
        return []
    seen: set[str] = set()
    markers: list[str] = []
    for match in XSS_MARKER_RE.finditer(value):
        token = match.group(0)
        if token not in seen:
            seen.add(token)
            markers.append(token)
    return markers


def _marker_pattern(marker: str) -> str:
    return re.escape(marker)


def _executable_context(payload: str, response: str, marker: str | None) -> str:
    """返回响应中可执行反射的上下文名称；不可执行时返回空串。"""
    if not response:
        return ""
    token = _marker_pattern(marker) if marker else None

    if marker:
        # 1) 脚本标签内包含标记（原样或仅实体转义了引号）。
        if re.search(
            r"<\s*script\b[^>]*>[\s\S]{0,2000}?" + token
            + r"|<\s*script\b[^>]*" + token,
            response, re.IGNORECASE,
        ):
            return "script"
        # 2) 事件处理器属性内包含标记。
        if re.search(
            r"<[a-z][a-z0-9:-]*\b[^>]*\bon[a-z][a-z0-9_-]*\s*=\s*"
            r"(?:\"[^\"]*" + token + r"[^\"]*\"|'[^']*" + token + r"[^']*'|[^\s>]*" + token + r")",
            response, re.IGNORECASE | re.DOTALL,
        ):
            return "event"
        # 3) javascript:/vbscript: 伪协议包含标记。
        if re.search(
            r"(?:href|src|action)\s*=\s*[\"']?\s*(?:javascript|vbscript)\s*:[^\"'<>\s]*" + token,
            response, re.IGNORECASE,
        ):
            return "javascript_uri"
        # 4) SVG / 危险标签属性中包含标记。
        if re.search(
            r"<\s*(?:svg|iframe|object|embed|math|marquee|details|form)\b[^>]*" + token,
            response, re.IGNORECASE,
        ):
            return "tag"
        return ""

    # 无唯一标记时要求完整载荷原样出现在响应中（避免仅关键字命中）。
    if payload.strip() and payload.strip() in response:
        lowered = response.lower()
        if payload.strip().lower().startswith("<script") or "<script" in payload.lower():
            return "script"
        if re.search(r"\bon[a-z]+\s*=", payload, re.IGNORECASE):
            return "event"
        if re.search(r"javascript\s*:", payload, re.IGNORECASE):
            return "javascript_uri"
        return "raw"
    return ""


def is_executable_reflection(payload: str, response: str) -> tuple[bool, str]:
    """校验载荷是否在响应中以未转义、可执行的形式反射。

    返回 ``(success, context)``；``context`` 为空串、``script``、``event``、
    ``javascript_uri``、``tag``、``raw`` 或 ``escaped`` 之一。
    """
    if not looks_like_xss(payload) or not response:
        return False, ""
    stripped = payload.strip()
    markers = extract_markers(stripped)
    marker = markers[0] if markers else None

    # 先处理显式转义：仅出现 HTML 实体编码后的载荷不算成功。
    escaped_variants = {
        html.escape(stripped, quote=True),
        html.escape(stripped, quote=False),
        stripped.replace("<", "&lt;").replace(">", "&gt;"),
        stripped.replace("<", "\\u003c").replace(">", "\\u003e"),
    }
    escaped_variants.discard("")
    if stripped not in response and any(variant in response for variant in escaped_variants):
        return False, "escaped"

    # 完整载荷未转义地出现，直接证明可执行结构与本次请求内容均被反射。
    if stripped in response:
        context = _executable_context(stripped, response, marker) if marker else ""
        if not context:
            context = _executable_context(stripped, response, None)
        return True, context or "raw"

    if marker:
        context = _executable_context(stripped, response, marker)
        if context:
            return True, context
    return False, ""
