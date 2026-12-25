"""反序列化规则包（rules/deserialization）：识别 Java/PHP/Python/JSON 反序列化载荷。

简单规则聚焦典型序列化魔数、对象构造与常见反序列化利用链关键字，低误报优先。
"""
from __future__ import annotations

import re

from gateway.detector.base import Candidate, DetectionResult, NormalizedRequest

ATTACK_TYPE = "deserialization"

RULES: list[tuple[str, float, re.Pattern]] = [
    # Java 序列化流：Base64（rO0AB...）与十六进制魔数（aced0005）。
    ("deser_java_stream", 0.95, re.compile(
        r"(?:^|[^A-Za-z0-9+/])rO0AB[A-Za-z0-9+/]{6,}={0,2}|"
        r"(?i:(?:^|[^0-9a-f])aced00(?:05|06)(?:[0-9a-f]{2}){2,})",
    )),
    # Java 反序列化入口与常见利用链类名。
    ("deser_java_gadget", 0.93, re.compile(
        r"InvokerTransformer|TemplatesImpl|CommonsCollections[0-9]|"
        r"BadAttributeValueExpException|TransformingComparator|"
        r"JdbcRowSetImpl|JndiDataSourceFactory|ysoserial|"
        r"ObjectInputStream|readObject\s*\(\s*\)|"
        r"org\.apache\.commons\.collections\.functors",
    )),
    # PHP 序列化对象/自定义序列化。
    ("deser_php_object", 0.94, re.compile(
        r'(?:^|[^\w])(?:[OCE]):\d+:"[A-Za-z_\\][A-Za-z0-9_\\]{0,120}":\d+:\{',
    )),
    # Python pickle 常见 Base64 前缀与原始操作码/归约调用。
    ("deser_python_pickle", 0.93, re.compile(
        r"(?:^|[^A-Za-z0-9+/])gAWV[A-Za-z0-9+/]{8,}|"
        r"(?:^|[^A-Za-z0-9+/])gASV[A-Za-z0-9+/]{8,}|"
        r"\x80[\x02-\x05]\x95|"
        r"c(?:__builtin__|posix|os)\n(?:eval|exec|system|popen|__import__)",
    )),
    # Fastjson / Jackson 多态类型注入。
    ("deser_json_polymorphic", 0.94, re.compile(
        r"""["']?@type["']?\s*[:=]\s*["']?(?:java|javax|com|org|sun)\.[A-Za-z0-9_.$]+|"""
        r"""enableDefaultTyping\s*\(|"""
        r""""@type"\s*:\s*"L[A-Za-z0-9_/$;]+;"|"""
        r"""com\.sun\.rowset\.JdbcRowSetImpl""",
        re.IGNORECASE,
    )),
    # .NET 常见反序列化 gadget（BinaryFormatter / ViewState）。
    ("deser_dotnet_gadget", 0.92, re.compile(
        r"TypeConfuseDelegate|ObjectDataProvider|ObjectStateFormatter|"
        r"System\.Windows\.Data\.ObjectDataProvider|"
        r"AAEAAAD/////AQAAAAAAAAAM",
        re.IGNORECASE,
    )),
]

THRESHOLD = 0.5

_TAG_FAMILIES = (
    ("java", {"deser_java_stream", "deser_java_gadget"}),
    ("php", {"deser_php_object"}),
    ("python", {"deser_python_pickle"}),
    ("json", {"deser_json_polymorphic"}),
    ("dotnet", {"deser_dotnet_gadget"}),
)


def classify_deserialization_family(hits: list[str], value: str = "") -> str:
    """根据规则命中与载荷文本推断反序列化技术家族。"""
    hit_set = set(hits or [])
    for family, tags in _TAG_FAMILIES:
        if tags & hit_set:
            return family
    lowered = (value or "").lower()
    if "ro0ab" in lowered or "aced0005" in lowered:
        return "java"
    if re.search(r'(?:^|[^\w])[oce]:\d+:"', lowered):
        return "php"
    if "gawv" in lowered or "gasv" in lowered or "cposix\n" in lowered:
        return "python"
    if "@type" in lowered:
        return "json"
    return "unknown"


def _match_candidate(candidate: Candidate) -> tuple[list[str], list[float], dict]:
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
    """对请求候选执行反序列化规则匹配并汇总。"""
    hits: list[str] = []
    weights: list[float] = []
    evidence: dict = {}
    for candidate in req.candidates:
        candidate_hits, candidate_weights, candidate_evidence = _match_candidate(candidate)
        if not candidate_hits:
            continue
        hits.extend(candidate_hits)
        weights.extend(candidate_weights)
        evidence[candidate.name or candidate.location] = {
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
