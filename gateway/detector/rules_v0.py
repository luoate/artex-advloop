from __future__ import annotations

import re
import time

from gateway.detector.base import Candidate, DetectionResult, NormalizedRequest
from gateway.textnorm import compact

# Each rule: (tag, weight, compiled pattern). Patterns run against the compacted
# (lowercased, comment-stripped, whitespace-collapsed) candidate value.
RULES: list[tuple[str, float, re.Pattern]] = [
    ("union_select", 0.95, re.compile(
        r"\bunion\b[\s(]*\bselect\b[\s(]+"
        r"(?:\d+|'|\"|null\b|char\s*\(|concat\s*\(|group_concat\s*\(|table_name|column_name|@@|\*)"
    )),
    ("time_based", 0.95, re.compile(r"\b(sleep|benchmark|pg_sleep)\s*\(|waitfor\s+delay")),
    ("error_based", 0.90, re.compile(r"\b(extractvalue|updatexml)\s*\(|\bfloor\s*\(\s*rand\s*\(")),
    ("stacked_query", 0.90, re.compile(r";\s*(drop|update|insert|delete|alter|create|truncate)\b")),
    # The right-hand literal may be unclosed: in `login='<input>'` the input
    # `admin' OR '1'='1` is completed by the query's own trailing quote.
    ("tautology", 0.90, re.compile(
        r"\b(?:or|and)\b\s+(?:"
        r"\d+\s*=\s*\d+"
        r"|'[^']*'\s*=\s*'?[^'\s]*"
        r"|\"[^\"]*\"\s*=\s*\"?[^\"\s]*"
        r"|true\b"
        r")"
    )),
    ("metadata_access", 0.85, re.compile(
        r"information_schema|\bload_file\s*\(|into\s+(out|dump)file"
    )),
    ("boolean_blind", 0.75, re.compile(
        r"\b(and|or)\b\s*\(?\s*\d+\s*=\s*\d+"
        r"|\b(substr|substring|ascii|length|mid|left|right)\s*\("
    )),
    ("numeric_context", 0.70, re.compile(
        r"^\s*-?\d+\s*(?:['\"]|;|--|#|/\*|\b(and|or|union|select)\b)"
    )),
    ("encoding", 0.60, re.compile(r"0x[0-9a-f]{4,}|\bchar\s*\(|\bconcat\s*\(")),
    ("quote_imbalance", 0.60, re.compile(r"__NEVER__")),
    ("comment_terminator", 0.40, re.compile(r"--\s|#|/\*")),
]

THRESHOLD = 0.5


def _quote_imbalance(value: str) -> bool:
    single = value.count("'")
    double = value.count('"')
    return (single % 2 == 1) or (double % 2 == 1)


def _match_candidate(candidate: Candidate) -> tuple[list[str], float, dict]:
    text = candidate.skeleton if candidate.skeleton else candidate.decoded.lower()
    compacted = compact(candidate.decoded)
    # skeleton drops literals for diffing; rules also need the literal-bearing
    # comment-stripped form so patterns like "union select 1" still match.
    subjects = {text, compacted}

    hits: list[str] = []
    weights: list[float] = []
    evidence: dict = {}

    for tag, weight, pattern in RULES:
        if tag == "quote_imbalance":
            if _quote_imbalance(candidate.decoded):
                hits.append(tag)
                weights.append(weight)
                evidence[tag] = candidate.decoded
            continue
        for subject in subjects:
            if pattern.search(subject):
                hits.append(tag)
                weights.append(weight)
                evidence[tag] = candidate.decoded
                break

    return hits, weights, evidence


class RulesDetector:
    name = "rules"

    def __init__(self, version: str = "v0", threshold: float = THRESHOLD):
        self.version = version
        self.threshold = threshold

    def warmup(self) -> None:
        return None

    def detect(self, req: NormalizedRequest) -> DetectionResult:
        started = time.perf_counter()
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

        latency_ms = (time.perf_counter() - started) * 1000
        return DetectionResult(
            label="sqli" if score >= self.threshold else "benign",
            score=round(score, 4),
            hits=sorted(set(hits)),
            evidence=evidence,
            detector_name=self.name,
            detector_version=self.version,
            latency_ms=round(latency_ms, 3),
        )
