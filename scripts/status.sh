#!/usr/bin/env bash
# ============================================================================
# Linux / macOS 状态查看入口（薄包装）
# ----------------------------------------------------------------------------
# 调用跨平台启动器 ``python -m advloop status`` 查看各服务健康状态。
# ============================================================================
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
if [[ -x "$ROOT/.venv/bin/python" ]]; then
  PY="$ROOT/.venv/bin/python"
else
  PY="${PYTHON:-python3}"
fi
exec "$PY" -m advloop status --root "$ROOT" "$@"
