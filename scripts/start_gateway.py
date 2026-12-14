from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description="Start one configured Windows gateway process")
    parser.add_argument("project_root")
    parser.add_argument("port", type=int)
    parser.add_argument("listen_host")
    parser.add_argument("mode")
    parser.add_argument("detector")
    parser.add_argument("threshold")
    parser.add_argument("model_url")
    parser.add_argument("model_timeout_s")
    parser.add_argument("upstreams")
    parser.add_argument("default_upstream")
    parser.add_argument("record_path")
    parser.add_argument("stdout_path")
    parser.add_argument("stderr_path")
    args = parser.parse_args()

    root = Path(args.project_root).resolve()
    python = root / ".venv" / "Scripts" / "python.exe"
    if not python.is_file():
        raise FileNotFoundError(f"Gateway Python not found: {python}")

    env = os.environ.copy()
    env.update(
        {
            "GATEWAY_MODE": args.mode,
            "GATEWAY_DETECTOR": args.detector,
            "GATEWAY_THRESHOLD": args.threshold,
            "GATEWAY_MODEL_URL": args.model_url,
            "GATEWAY_MODEL_TIMEOUT_S": args.model_timeout_s,
            "GATEWAY_UPSTREAMS": args.upstreams,
            "GATEWAY_DEFAULT_UPSTREAM": args.default_upstream,
            "GATEWAY_RECORD": args.record_path,
        }
    )

    stdout_path = Path(args.stdout_path)
    stderr_path = Path(args.stderr_path)
    stdout_path.parent.mkdir(parents=True, exist_ok=True)
    stderr_path.parent.mkdir(parents=True, exist_ok=True)
    with stdout_path.open("ab") as stdout, stderr_path.open("ab") as stderr:
        process = subprocess.Popen(
            [
                str(python),
                "-m",
                "uvicorn",
                "gateway.proxy:app",
                "--host",
                args.listen_host,
                "--port",
                str(args.port),
            ],
            cwd=root,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=stdout,
            stderr=stderr,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
    print(process.pid, flush=True)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"gateway launch failed: {exc}", file=sys.stderr)
        raise SystemExit(1)
