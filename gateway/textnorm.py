from __future__ import annotations

import re
from urllib.parse import unquote_plus

COMMENT_RE = re.compile(r"/\*.*?\*/|--[^\n]*|#[^\n]*", re.S)
WHITESPACE_RE = re.compile(r"\s+")
STRING_LITERAL_RE = re.compile(r"'(?:[^']|'')*'|\"(?:[^\"]|\"\")*\"", re.S)
NUMBER_LITERAL_RE = re.compile(r"(?<![\w.])-?\d+(?:\.\d+)?(?![\w.])")


def decode_layers(value: str, max_layers: int = 3) -> str:
    """Decode URL encoding repeatedly until stable or max_layers reached."""
    current = value
    for _ in range(max_layers):
        decoded = unquote_plus(current)
        if decoded == current:
            break
        current = decoded
    return current


def compact(value: str) -> str:
    """Lowercase, strip SQL comments and collapse whitespace, keeping literals."""
    lowered = value.lower()
    without_comments = COMMENT_RE.sub(" ", lowered)
    return WHITESPACE_RE.sub(" ", without_comments).strip()


def sql_skeleton(value: str) -> str:
    """Structure-only form: literals become placeholders, suitable for diffing."""
    skeleton = compact(value)
    skeleton = STRING_LITERAL_RE.sub(" ?str ", skeleton)
    skeleton = NUMBER_LITERAL_RE.sub(" ?num ", skeleton)
    return WHITESPACE_RE.sub(" ", skeleton).strip()
