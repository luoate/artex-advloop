from __future__ import annotations

import uvicorn

from gateway.config import GatewayConfig


def main() -> None:
    config = GatewayConfig.from_env()
    uvicorn.run(
        "gateway.proxy:app",
        host="0.0.0.0",
        port=8080,
        log_level="info",
    )


if __name__ == "__main__":
    main()
