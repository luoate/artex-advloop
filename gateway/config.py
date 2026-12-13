from __future__ import annotations

import os
from dataclasses import dataclass, field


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
    mode: str = "observe"
    threshold: float = 0.5
    detector: str = "rules"
    upstreams: dict[str, str] = field(default_factory=dict)
    default_upstream: str = ""
    record_path: str = "dataset/raw/requests.jsonl"
    model_url: str = ""
    model_timeout_s: float = 0.05

    @classmethod
    def from_env(cls) -> "GatewayConfig":
        return cls(
            mode=os.getenv("GATEWAY_MODE", "observe").lower(),
            threshold=float(os.getenv("GATEWAY_THRESHOLD", "0.5")),
            detector=os.getenv("GATEWAY_DETECTOR", "rules").lower(),
            upstreams=_parse_upstreams(os.getenv("GATEWAY_UPSTREAMS", "")),
            default_upstream=os.getenv("GATEWAY_DEFAULT_UPSTREAM", ""),
            record_path=os.getenv("GATEWAY_RECORD", "dataset/raw/requests.jsonl"),
            model_url=os.getenv("GATEWAY_MODEL_URL", ""),
            model_timeout_s=float(os.getenv("GATEWAY_MODEL_TIMEOUT_S", "0.05")),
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
