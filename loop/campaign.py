from __future__ import annotations

from dataclasses import dataclass, field

import yaml


@dataclass(slots=True)
class ArtexConfig:
    target: str
    objective: str
    model: str = ""
    temperature: float = 0.0
    max_steps: int = 200
    timeout_min: int = 60


@dataclass(slots=True)
class LabConfig:
    id: str
    lessons: list[int] = field(default_factory=list)
    difficulty: str = "low"


@dataclass(slots=True)
class GatewaySettings:
    mode: str = "observe"
    detector: str = "rules"
    threshold: float = 0.5
    url: str = "http://127.0.0.1:8080"


@dataclass(slots=True)
class BaselineSettings:
    enabled: bool = True
    samples_per_endpoint: int = 3


@dataclass(slots=True)
class ReplaySettings:
    enabled: bool = True
    times: int = 1
    time_based_times: int = 3


@dataclass(slots=True)
class CampaignConfig:
    campaign_id: str
    artex: ArtexConfig
    labs: list[LabConfig]
    gateway: GatewaySettings = field(default_factory=GatewaySettings)
    baseline: BaselineSettings = field(default_factory=BaselineSettings)
    replays: ReplaySettings = field(default_factory=ReplaySettings)

    @classmethod
    def from_yaml(cls, path: str) -> "CampaignConfig":
        with open(path, "r", encoding="utf-8") as handle:
            raw = yaml.safe_load(handle)
        return cls(
            campaign_id=raw["campaign_id"],
            artex=ArtexConfig(**raw["artex"]),
            labs=[LabConfig(**lab) for lab in raw["labs"]],
            gateway=GatewaySettings(**(raw.get("gateway") or {})),
            baseline=BaselineSettings(**(raw.get("baseline") or {})),
            replays=ReplaySettings(**(raw.get("replays") or {})),
        )
