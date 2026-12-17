#!/usr/bin/env bash
# ============================================================================
# Docker 冒烟测试入口（薄包装）
# ----------------------------------------------------------------------------
# 调用跨平台启动器 ``python -m advloop smoke``：启动 SQLi-Labs、gateway 与 dashboard，
# 发送基线与注入请求并校验数据库真值，结束后清理容器。其余参数原样传递（如 --keep）。
# ============================================================================
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
if [[ -x "$ROOT/.venv/bin/python" ]]; then
  PY="$ROOT/.venv/bin/python"
else
  PY="${PYTHON:-python3}"
fi
exec "$PY" -m advloop smoke --root "$ROOT" "$@"
