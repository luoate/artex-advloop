# 文本归一化工具模块：为 SQL 注入检测提供解码、压缩和结构骨架提取。
# 被 gateway.normalize（生成候选文本）与 gateway.detector.rules_v0（规则匹配）共用。
# 设计要点：
#   - decode_layers 处理多层 URL 编码，防止攻击者通过双重编码绕过规则；
#   - compact 统一大小写、去除 SQL 注释并折叠空白，保留字符串/数字字面量；
#   - sql_skeleton 将字面量替换为占位符，只保留结构，用于去重和结构比对。
from __future__ import annotations

import re
from urllib.parse import unquote_plus

# 匹配 SQL 注释：块注释 /* ... */、行注释 -- 直至换行、MySQL 风格 # 直至换行。
# re.S 使 "." 可匹配换行，从而支持跨行的块注释。
COMMENT_RE = re.compile(r"/\*.*?\*/|--[^\n]*|#[^\n]*", re.S)
# 匹配任意连续空白字符（空格、制表、换行等）。
WHITESPACE_RE = re.compile(r"\s+")
# 匹配单引号或双引号字符串字面量；支持 SQL 中以两个连续引号转义引号的写法。
STRING_LITERAL_RE = re.compile(r"'(?:[^']|'')*'|\"(?:[^\"]|\"\")*\"", re.S)
# 匹配数字字面量（整数或小数，可带负号）；前后不能紧邻单词字符或小数点，
# 避免把标识符中的数字片段（如 col1、1.2.3）误识别为独立数字。
NUMBER_LITERAL_RE = re.compile(r"(?<![\w.])-?\d+(?:\.\d+)?(?![\w.])")


def decode_layers(value: str, max_layers: int = 3) -> str:
    """反复进行 URL 解码，直到结果不再变化或达到 ``max_layers`` 上限。

    使用 ``unquote_plus`` 会同时把 ``+`` 还原为空格；多层循环可展开类似
    ``%2527`` -> ``%27`` -> ``'`` 的双重/多重编码载荷。

    参数：
        value: 原始候选字符串。
        max_layers: 最大解码层数，默认 3，限制递归深度避免恶意超深编码拖慢检测。

    返回：
        解码后的字符串；若某一层解码结果与输入相同则提前停止。
    """
    current = value
    for _ in range(max_layers):
        decoded = unquote_plus(current)
        # 解码结果未变化说明已无可解码内容，提前退出。
        if decoded == current:
            break
        current = decoded
    return current


def compact(value: str) -> str:
    """转为小写、去除 SQL 注释并折叠空白，同时保留字符串/数字字面量。

    去除注释与压缩空白可以防止攻击者用 ``UN/**/ION`` 或多空格拆分关键字
    绕过正则规则；统一小写便于规则使用小写模式匹配。

    参数：
        value: 待处理文本。

    返回：
        归一化后的紧凑字符串（已去掉首尾空白）。
    """
    lowered = value.lower()
    # 用空格替换注释而不是直接删除，避免把注释两侧的词拼成新词。
    without_comments = COMMENT_RE.sub(" ", lowered)
    return WHITESPACE_RE.sub(" ", without_comments).strip()


def sql_skeleton(value: str) -> str:
    """提取只含结构的 SQL 骨架形式：字面量替换为占位符，适合差异比较。

    先在 ``compact`` 结果上把字符串字面量替换为 ``?str``、数字字面量替换为
    ``?num``，再折叠一次空白（替换占位符可能引入多余空格）。

    参数：
        value: 原始文本。

    返回：
        结构骨架字符串，例如 ``id='1 or 1=1'`` 会变为含 ``?str`` / ``?num`` 的形式。
    """
    skeleton = compact(value)
    # 先替换字符串再替换数字，避免字符串内部的数字被二次替换。
    skeleton = STRING_LITERAL_RE.sub(" ?str ", skeleton)
    skeleton = NUMBER_LITERAL_RE.sub(" ?num ", skeleton)
    return WHITESPACE_RE.sub(" ", skeleton).strip()
