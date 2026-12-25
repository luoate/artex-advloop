"""代码执行规则包（rules/code_execution）：识别表达式注入与框架级代码执行载荷。

覆盖 Log4j JNDI 查找、OGNL（Struts2）、SpEL（Spring）、动态 eval 与常见
框架 RCE 特征（ThinkPHP invokefunction、Spring4Shell、Node child_process）。
普通 shell 命令注入由 rules/command_injection 负责。
"""
from __future__ import annotations

import re

from gateway.detector.base import Candidate, DetectionResult, NormalizedRequest

ATTACK_TYPE = "code_execution"

RULES: list[tuple[str, float, re.Pattern]] = [
    # Log4j2 JNDI 注入（含 ${lower:j} 这类简单混淆）。
    ("code_log4j_jndi", 0.96, re.compile(
        r"(?i)(?:\$\{|\$%7b)[^}]{0,80}jndi:(?:ldap|rmi|dns|iiop|https?|ldaps):|"
        r"\$\{[^}]{0,80}\$\{[^}]{0,40}\}[^}]{0,40}(?:ldap|rmi|dns|iiop|https?)://",
    )),
    # OGNL 表达式（Struts2）。
    ("code_ognl", 0.93, re.compile(
        r"%\{[\s\S]{0,300}(?:#_memberAccess|#context\[|#rt\s*=|#a\s*=|#p\s*=|"
        r"@java\.lang\.|\(#_=|new\s+java\.lang\.ProcessBuilder)|"
        r"@java\.lang\.(?:Runtime|ProcessBuilder)@|"
        r"\bognl\.Ognl(?:Context|Runtime)?\b",
        re.IGNORECASE,
    )),
    # SpEL 表达式（Spring）。
    ("code_spel", 0.93, re.compile(
        r"T\s*\(\s*java\.lang\.(?:Runtime|ProcessBuilder|Class|System)\s*\)|"
        r"#\{[^}]{0,200}T\s*\(\s*java\.|"
        r"\$\{[^}]{0,200}T\s*\(\s*java\.",
        re.IGNORECASE,
    )),
    # Java 方法级命令执行。
    ("code_java_exec", 0.92, re.compile(
        r"java\.lang\.Runtime\.getRuntime\s*\(\s*\)\s*\.\s*exec\b|"
        r"new\s+java\.lang\.ProcessBuilder\s*\(|"
        r"Runtime\.getRuntime\s*\(\s*\)\.exec\s*\(",
    )),
    # 动态 eval / 危险函数调用。
    ("code_dynamic_eval", 0.90, re.compile(
        r"(?i)\b(?:eval|assert)\s*\(\s*(?:\$_(?:GET|POST|REQUEST|COOKIE|SERVER)|"
        r"base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin|chr\s*\()|"
        r"\b(?:create_function|preg_replace)\s*\(\s*['\"][^'\"]{0,200}/[a-z]*e[a-z]*['\"]|"
        r"__import__\s*\(\s*['\"]os['\"]\s*\)|"
        r"subprocess\.(?:Popen|check_output|call|run)\s*\(",
    )),
    # 框架级 RCE 特征参数。
    ("code_framework_rce", 0.90, re.compile(
        r"(?i)(?:\binvokefunction\b|\bcall_user_func_array\b|"
        r"class\.module\.classLoader\.resources|"
        r"child_process\.(?:exec|execSync|spawn|spawnSync)\s*\(|"
        r"process\.mainModule\.require\s*\(\s*['\"]child_process['\"]\s*\))",
    )),
]

THRESHOLD = 0.5

_TAG_FAMILIES = (
    ("jndi", {"code_log4j_jndi"}),
    ("ognl", {"code_ognl"}),
    ("spel", {"code_spel"}),
    ("java_exec", {"code_java_exec"}),
    ("dynamic_eval", {"code_dynamic_eval"}),
    ("framework_rce", {"code_framework_rce"}),
)


def classify_code_execution_family(hits: list[str], value: str = "") -> str:
    """根据规则命中与载荷文本推断代码执行技术家族。"""
    hit_set = set(hits or [])
    for family, tags in _TAG_FAMILIES:
        if tags & hit_set:
            return family
    lowered = (value or "").lower()
    if "jndi:" in lowered or "ndi:ldap" in lowered or "ndi:rmi" in lowered:
        return "jndi"
    if "t(java.lang." in lowered:
        return "spel"
    if "@java.lang." in lowered or "ognl" in lowered:
        return "ognl"
    if "invokefunction" in lowered or "call_user_func_array" in lowered:
        return "framework_rce"
    if "getruntime" in lowered or "processbuilder" in lowered:
        return "java_exec"
    if "eval(" in lowered or "assert(" in lowered or "subprocess." in lowered:
        return "dynamic_eval"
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
    """对请求候选执行代码执行规则匹配并汇总。"""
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
