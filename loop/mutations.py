from __future__ import annotations

import random
from urllib.parse import quote

KEYWORDS = ("union", "select", "or", "and", "sleep", "information_schema")


def url_encode_once(payload: str) -> str:
    return quote(payload, safe="")


def url_encode_twice(payload: str) -> str:
    return quote(quote(payload, safe=""), safe="")


def case_variation(payload: str, rng: random.Random | None = None) -> str:
    rng = rng or random.Random(0)
    return "".join(char.upper() if rng.random() < 0.5 else char.lower() for char in payload)


def comment_insert(payload: str) -> str:
    lowered = payload.lower()
    for keyword in ("union", "select"):
        index = lowered.find(keyword)
        if index != -1:
            split = index + len(keyword) // 2
            return payload[:split] + "/**/" + payload[split:]
    return payload


def whitespace_variation(payload: str) -> str:
    return payload.replace(" ", "\t")


def tautology_variants(payload: str) -> list[str]:
    variants = [payload]
    if "1=1" in payload:
        variants.append(payload.replace("1=1", "2>1"))
        variants.append(payload.replace("1=1", "'a'='a'"))
    return variants


def keyword_split(payload: str) -> str:
    lowered = payload.lower()
    for keyword in ("union", "select"):
        index = lowered.find(keyword)
        if index != -1:
            return payload[:index] + keyword[:2] + "/**/" + keyword[2:] + payload[index + len(keyword):]
    return payload


def mutate(payload: str, operators: list[str] | None = None) -> list[str]:
    """Return deterministic variants. Callers must re-verify with ground truth."""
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
            variants.extend(tautology_variants(payload))
        else:
            raise ValueError(f"unknown mutation operator: {operator}")
    return sorted(set(variant for variant in variants if variant != payload))
