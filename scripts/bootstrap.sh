#!/usr/bin/env bash
# ============================================================================
# Linux / macOS 部署准备入口（薄包装）
# ----------------------------------------------------------------------------
# 调用跨平台启动器 ``python -m advloop bootstrap`` 创建虚拟环境、安装依赖、
# 生成 .env 并可选构建靶场镜像。其余参数原样传递给启动器（如 --skip-lab-images）。
# ============================================================================
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
if [[ -x "$ROOT/.venv/bin/python" ]]; then
  PY="$ROOT/.venv/bin/python"
else
  PY="${PYTHON:-python3}"
fi
exec "$PY" -m advloop bootstrap --root "$ROOT" "$@"
