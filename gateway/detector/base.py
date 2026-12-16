from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Literal, Protocol


@dataclass(slots=True)
class Candidate:
    location: str
    name: str
    raw: str
    decoded: str
    skeleton: str


@dataclass(slots=True)
class NormalizedRequest:
    request_id: str
    campaign_id: str
    lab_id: str
    method: str
    host: str
    path: str
    query: dict[str, list[str]]
    headers: dict[str, str]
    body: bytes
    candidates: list[Candidate]
    client_ip: str
    timestamp: str


@dataclass(slots=True)
class DetectionResult:
    label: Literal["benign", "sqli"]
    score: float
    hits: list[str] = field(default_factory=list)
    evidence: dict = field(default_factory=dict)
    detector_name: str = ""
    detector_id: str = ""
    detector_version: str = ""
    latency_ms: float = 0.0

    def as_dict(self) -> dict:
        return asdict(self)


class Detector(Protocol):
    name: str
    version: str

    def warmup(self) -> None: ...

    def detect(self, req: NormalizedRequest) -> DetectionResult: ...
