#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if (($# == 0)); then set -- status; fi

# Backward-compatible alias; lifecycle handling lives in labs-docker.sh.
exec bash "$ROOT/scripts/labs-docker.sh" vulnado "$@"
