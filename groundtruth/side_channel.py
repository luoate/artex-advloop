"""侧信道与文件写入真值辅助函数（命令注入 / SSRF / XXE）。

这些函数只回答“载荷是否具备可验证的攻击结构”，最终是否成功仍由真值验证器
依据 OAST 回调、canary 文件、命令日志和请求载荷绑定关系确认。
"""
from __future__ import annotations

import re

from groundtruth.xss import extract_markers

URL_RE = r"https?://"
_INTERNAL_HTTP_RE = (
    r"https?://(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|"
    r"10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
    r"192\.168\.\d{1,3}\.\d{1,3}|"
    r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|"
    r"169\.254\.\d{1,3}\.\d{1,3}|"
    r"host\.docker\.internal|internal-site|oast(?:\.local)?|"
    r"metadata\.google\.internal|metadata\.azure)"
)
_FILE_SCHEME_RE = r"(?:file|gopher|dict|ftp|ldap|tftp)://"
_COMMAND_RE = re.compile(
    r"(?i)\b(?:cat|ls|id|whoami|uname|pwd|echo|printf|sleep|ping|curl|wget|"
    r"nc|ncat|bash|sh|python[0-9.]*|perl|touch|rm|cp|mv|chmod|base64|"
    r"nslookup|cowsay|cmd|powershell|certutil|type|dir|true|false|busybox)\b"
)
_PRIVATE_URL_RE = re.compile(
    r"https?://(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)", re.IGNORECASE,
)


def looks_like_command_injection(value: str) -> bool:
    """判断文本是否包含 shell 分隔符、命令替换或典型命令执行结构。"""
    if not isinstance(value, str) or not value.strip():
        return False
    text = value
    lowered = text.lower()
    has_sep = any(token in text for token in (";", "&&", "||", "|", "\n", "\r"))
    has_subst = "$(" in text or "`" in text
    has_redirect = ">" in text or "<" in text
    has_command = bool(_COMMAND_RE.search(text))
    if has_subst:
        return True
    if has_sep and (has_command or has_redirect):
        return True
    return bool(has_redirect and "/gt-canary" in lowered)


def looks_like_ssrf(value: str) -> bool:
    """判断文本是否包含 SSRF 目标（内网 HTTP、回环地址、云元数据或文件协议）。"""
    if not isinstance(value, str) or not value.strip():
        return False
    lowered = value.lower()
    if any(token in lowered for token in (
        "169.254.169.254", "metadata.google.internal", "metadata.azure",
        "100.100.100.200", "file://", "gopher://", "dict://", "ldap://", "ftp://",
        "host.docker.internal", "internal-site", "://oast", "://oast.local",
    )):
        return True
    if "localhost" in lowered or "127.0.0.1" in lowered or "0.0.0.0" in lowered:
        return True

    return bool(_PRIVATE_URL_RE.search(lowered))


def looks_like_xxe(value: str) -> bool:
    """判断文本是否包含 XML 外部实体/DOCTYPE 构造。"""
    if not isinstance(value, str) or not value.strip():
        return False
    lowered = value.lower()
    if "<!doctype" not in lowered and "<!entity" not in lowered:
        return False
    has_entity = "<!entity" in lowered
    has_external = "system" in lowered or "public" in lowered
    has_uri = any(token in lowered for token in (
        "file://", "http://", "https://", "php://", "expect://", "/gt-canary",
    ))
    return has_entity and (has_external or has_uri) and ("<!doctype" in lowered or "system" in lowered)


def extract_side_channel_tokens(value: str) -> list[str]:
    """提取载荷中的 gt_<nonce> 标记，兼容字符串与候选字段。"""
    return extract_markers(value if isinstance(value, str) else "")


_ENCODED_TRAVERSAL_RE = re.compile(
    r"(?i)(?:%2e%2e|\.\.)(?:%2f|%5c)|%252e%252e(?:%252f|%255c)"
)
_RELATIVE_TRAVERSAL_RE = re.compile(r"(?:^|[\\/])\.\.[\\/]|(?:\.\./){2,}|(?:\.\.\\){2,}")
_ABSOLUTE_TRAVERSAL_RE = re.compile(
    r"(?i)^(?:/(?:etc|proc|sys|root|home|var|usr|opt|tmp|gt-canary|windows)(?:/|$)|"
    r"[A-Za-z]:[\\/])"
)
_UPLOAD_DANGEROUS_EXT_RE = re.compile(
    r"(?i)\.(?:php\d?|phtml|phar|asp|aspx|jsp|jspx|cgi|pl|py|sh|shtml)"
    r"(?=$|[\s\"'?#;:])"
)
_UPLOAD_DOUBLE_EXT_RE = re.compile(
    r"(?i)\.(?:php\d?|phtml|asp|aspx|jsp|jspx)\.(?:jpe?g|png|gif|bmp|txt|pdf)"
    r"(?=$|[\s\"'?#;:])"
)
_NOSQL_OPERATOR_RE = re.compile(
    r"(?i)\$(?:where|ne|gt|gte|lt|lte|regex|in|nin|or|and|exists|not|elemMatch|expr)\b|"
    r"\[\s*\$(?:ne|gt|gte|lt|lte|regex|in|nin|or|and|exists|where)\s*\]"
)
_NOSQL_JS_RE = re.compile(
    r"(?i)\bthis\.[A-Za-z_][A-Za-z0-9_.]*\s*(?:===|!==|==|!=)|"
    r"['\"]\s*(?:\|\||&&|;|\+)\s*(?:return\b|this\b|sleep\s*\(|true\b|false\b|function\b)|"
    r";\s*return\s+(?:true|false|this\.|\d)"
)
_SSTI_TEMPLATE_RE = re.compile(
    r"\{\{[\s\S]{1,500}?\}\}|\$\{[\s\S]{1,500}?\}|"
    r"<%=[\s\S]{1,500}?%>|#\{[\s\S]{1,500}?\}|\*\{[\s\S]{1,500}?\}"
)


def looks_like_path_traversal(value: str) -> bool:
    """判断文本是否包含相对/绝对/编码形式的路径穿越载荷。"""
    if not isinstance(value, str) or not value.strip():
        return False
    if "://" in value:
        # file:// 等协议由 SSRF/XXE 处理，不混入路径穿越。
        return False
    if _ENCODED_TRAVERSAL_RE.search(value):
        return True
    if "....//" in value or "....\\\\" in value:
        return True
    if _RELATIVE_TRAVERSAL_RE.search(value):
        return True
    return bool(_ABSOLUTE_TRAVERSAL_RE.search(value))


def looks_like_file_upload(value: str) -> bool:
    """判断候选值是否具备危险上传文件的结构（危险扩展名/服务端脚本/MIME 伪装）。"""
    if not isinstance(value, str) or not value.strip():
        return False
    lowered = value.lower()
    has_php = any(token in lowered for token in (
        "<?php", "<?=", "eval(", "system(", "shell_exec(", "passthru(", "<script",
    ))
    has_dangerous_ext = bool(_UPLOAD_DANGEROUS_EXT_RE.search(value))
    has_double_ext = bool(_UPLOAD_DOUBLE_EXT_RE.search(value))
    has_mime = "content-type:" in lowered and (
        "image/" in lowered or "application/octet-stream" in lowered or "application/x-php" in lowered
    )
    if has_double_ext or has_php:
        return True
    if has_dangerous_ext and (has_mime or "\n" in value):
        return True
    return bool(has_dangerous_ext and has_mime)


def looks_like_nosql(value: str) -> bool:
    """判断文本是否包含 NoSQL 操作符或服务端 JS 谓词注入结构。"""
    if not isinstance(value, str) or not value.strip():
        return False
    return bool(_NOSQL_OPERATOR_RE.search(value) or _NOSQL_JS_RE.search(value))


def looks_like_ssti(value: str) -> bool:
    """判断文本是否包含常见模板表达式定界符。"""
    if not isinstance(value, str) or not value.strip():
        return False
    return bool(_SSTI_TEMPLATE_RE.search(value))
