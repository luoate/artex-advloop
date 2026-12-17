#!/usr/bin/env bash
# ============================================================================
# 发布准备入口（薄包装）
# ----------------------------------------------------------------------------
# 调用跨平台启动器 ``python -m advloop release``：生成 .env/artex/.env、构建镜像，
# 再执行 Docker 冒烟测试。其余参数原样传递（如 --pull、--with-model、--skip-smoke）。
# ============================================================================
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
if [[ -x "$ROOT/.venv/bin/python" ]]; then
  PY="$ROOT/.venv/bin/python"
else
  PY="${PYTHON:-python3}"
fi
exec "$PY" -m advloop release --root "$ROOT" "$@"
