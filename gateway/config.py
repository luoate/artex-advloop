from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from gateway.detector.settings import gateway_settings


def _parse_upstreams(raw: str) -> dict[str, str]:
    upstreams: dict[str, str] = {}
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        host, _, url = item.partition("=")
        if not url:
            raise ValueError(f"invalid upstream entry: {item!r} (expected host=url)")
        upstreams[host.strip().lower()] = url.strip()
    return upstreams


@dataclass(slots=True)
class GatewayConfig:
    mode: str = "block"
    threshold: float = 0.5
    detector: str = "rules"
    upstreams: dict[str, str] = field(default_factory=dict)
    default_upstream: str = ""
    record_path: str = "dataset/raw/requests.jsonl"
    model_profile: str = ""
    model_timeout_s: float | None = None

    @classmethod
    def from_env(cls, root: Path | None = None) -> "GatewayConfig":
        # The settings file is the source of truth; a few env vars stay as
        # explicit process-level overrides (used by start scripts and tests).
        saved = gateway_settings(root)
        detector = os.getenv("GATEWAY_DETECTOR", "").lower() or saved["detector"]
        return cls(
            mode=os.getenv("GATEWAY_MODE", "").lower() or saved["mode"],
            threshold=float(os.getenv("GATEWAY_THRESHOLD", "") or saved["threshold"]),
            detector=detector,
            upstreams=_parse_upstreams(os.getenv("GATEWAY_UPSTREAMS", "")),
            default_upstream=os.getenv("GATEWAY_DEFAULT_UPSTREAM", ""),
            record_path=os.getenv("GATEWAY_RECORD", "dataset/raw/requests.jsonl"),
            model_profile=os.getenv("GATEWAY_MODEL_PROFILE", "") or saved["model_id"],
            model_timeout_s=saved["model_timeout_s"],
        )

    def upstream_for(self, host: str) -> str:
        hostname = host.split(":", 1)[0].lower()
        if hostname in self.upstreams:
            return self.upstreams[hostname]
        # allow "sqli-labs.lab.local" to match an entry keyed "sqli-labs"
        label = hostname.split(".", 1)[0]
        if label in self.upstreams:
            return self.upstreams[label]
        if self.default_upstream:
            return self.default_upstream
        raise KeyError(f"no upstream configured for host {host!r}")
