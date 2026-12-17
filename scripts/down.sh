#!/usr/bin/env bash
# ============================================================================
# Linux / macOS 停止入口（薄包装）
# ----------------------------------------------------------------------------
# 调用跨平台启动器 ``python -m advloop down`` 停止控制台、网关、模型、靶场与 ARTEX。
# ============================================================================
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
if [[ -x "$ROOT/.venv/bin/python" ]]; then
  PY="$ROOT/.venv/bin/python"
else
  PY="${PYTHON:-python3}"
fi
exec "$PY" -m advloop down --root "$ROOT" "$@"
