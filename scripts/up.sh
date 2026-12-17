#!/usr/bin/env bash
# ============================================================================
# Linux / macOS 启动入口（薄包装）
# ----------------------------------------------------------------------------
# 调用跨平台启动器 ``python -m advloop up`` 启动 ARTEX、模型服务、检测网关与控制台。
# 传入 --open 可在启动完成后打开浏览器。
# ============================================================================
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
if [[ -x "$ROOT/.venv/bin/python" ]]; then
  PY="$ROOT/.venv/bin/python"
else
  PY="${PYTHON:-python3}"
fi
exec "$PY" -m advloop up --root "$ROOT" "$@"
