# 本模块实现闭环实验的 payload 确定性变异算子：对 SQLi payload 施加 URL 编码、
# 大小写、注释插入、空白替换、关键字拆分、恒真式替换等变换，用于测试检测器鲁棒性。
# 所有算子均为纯函数、结果可复现；变异后的 payload 是否仍能注入成功必须由调用方
# 重新通过真值判定验证，不能默认等价。
from __future__ import annotations

import random
from urllib.parse import quote

# 用于启发式识别的 SQL 关键字列表（当前仅作语义说明/扩展预留，供后续算子引用）。
KEYWORDS = ("union", "select", "or", "and", "sleep", "information_schema")


def url_encode_once(payload: str) -> str:
    """对 payload 做一次 URL 百分号编码。

    参数：
      payload: 原始 payload 字符串。
    返回：
      编码后的字符串（quote 默认对 / 也编码，因为 safe=""）。
    """
    return quote(payload, safe="")


def url_encode_twice(payload: str) -> str:
    """对 payload 连续做两次 URL 编码，用于模拟双重解码场景。

    参数：
      payload: 原始 payload 字符串。
    返回：
      双重百分号编码后的字符串。
    """
    return quote(quote(payload, safe=""), safe="")


def case_variation(payload: str, rng: random.Random | None = None) -> str:
    """对 payload 中每个字符随机切换大小写。

    参数：
      payload: 原始 payload 字符串。
      rng    : 可选的随机数生成器；缺省使用固定种子 0 的 Random，保证结果确定。
    返回：
      大小写混合后的字符串（仅字母受影响，其他字符原样保留）。
    """
    rng = rng or random.Random(0)
    return "".join(char.upper() if rng.random() < 0.5 else char.lower() for char in payload)


def comment_insert(payload: str) -> str:
    """在首个 union 或 select 关键字中间插入 MySQL 行内注释 /**/。

    例如 select -> sel/**/ect。若两者都不存在则原样返回。
    参数：
      payload: 原始 payload 字符串。
    返回：
      插入注释后的字符串。
    """
    lowered = payload.lower()
    for keyword in ("union", "select"):
        index = lowered.find(keyword)
        if index != -1:
            # 在关键字中段切开，把 /**/ 插入其中以破坏基于连续字面量的匹配。
            split = index + len(keyword) // 2
            return payload[:split] + "/**/" + payload[split:]
    return payload


def whitespace_variation(payload: str) -> str:
    """把 payload 中的空格全部替换为制表符（\\t）。

    参数：
      payload: 原始 payload 字符串。
    返回：
      替换后的字符串。
    """
    return payload.replace(" ", "\t")


def tautology_variants(payload: str) -> list[str]:
    """生成恒真条件的等价写法变体。

    参数：
      payload: 原始 payload 字符串。
    返回：
      列表，首项总是原 payload；若其中含有 1=1，则追加把 1=1 替换为
      2>1 和 'a'='a' 的两个变体。
    """
    variants = [payload]
    if "1=1" in payload:
        variants.append(payload.replace("1=1", "2>1"))
        variants.append(payload.replace("1=1", "'a'='a'"))
    return variants


def keyword_split(payload: str) -> str:
    """把首个 union/select 关键字拆成两段并用 /**/ 连接。

    与 comment_insert 不同，这里保留原关键字大小写：keyword[:2] + "/**/" +
    keyword[2:]，例如 UNION -> UN/**/ION。
    参数：
      payload: 原始 payload 字符串。
    返回：
      拆分后的字符串；未找到关键字时原样返回。
    """
    lowered = payload.lower()
    for keyword in ("union", "select"):
        index = lowered.find(keyword)
        if index != -1:
            return payload[:index] + keyword[:2] + "/**/" + keyword[2:] + payload[index + len(keyword):]
    return payload


def mutate(payload: str, operators: list[str] | None = None) -> list[str]:
    """按给定算子顺序生成确定性变异集合。

    参数：
      payload  : 待变异的原始 SQLi payload。
      operators: 要应用的算子名列表；缺省依次使用 url_encode_once、url_encode_twice、
                 case、comment、whitespace、keyword_split（不含 tautology）。
    返回：
      去重并排序后的变体列表，且总是排除与原 payload 完全相同的项
      （例如不含 1=1 时 tautology 只返回原文，会被过滤掉）。
    异常：
      ValueError: 遇到未知算子名。
    注意：
      本函数不做真值验证；调用方必须对每个变体重新执行注入并确认是否成功。
      排序后返回保证输出顺序稳定，便于复现实验与对比归档。
    """
    operators = operators or [
        "url_encode_once",
        "url_encode_twice",
        "case",
        "comment",
        "whitespace",
        "keyword_split",
    ]
    variants: list[str] = []
    for operator in operators:
        if operator == "url_encode_once":
            variants.append(url_encode_once(payload))
        elif operator == "url_encode_twice":
            variants.append(url_encode_twice(payload))
        elif operator == "case":
            variants.append(case_variation(payload))
        elif operator == "comment":
            variants.append(comment_insert(payload))
        elif operator == "whitespace":
            variants.append(whitespace_variation(payload))
        elif operator == "keyword_split":
            variants.append(keyword_split(payload))
        elif operator == "tautology":
            # tautology 一次产生多个变体，因此用 extend；其余算子各产生一个。
            variants.extend(tautology_variants(payload))
        else:
            raise ValueError(f"unknown mutation operator: {operator}")
    # 过滤掉未发生变化的变体，去重后排序，保证输出稳定且不包含恒等项。
    return sorted(set(variant for variant in variants if variant != payload))
