#!/usr/bin/env bash
# ============================================================================
# Compose 编排文件校验脚本
# ----------------------------------------------------------------------------
# 逐个解析根 compose.yaml、六个靶场与 ARTEX 的 Compose 文件，确认变量展开与语法正确。
# 仅执行 `docker compose config --quiet`，不启动容器、不连接数据库、不使用真实凭据。
# 用法：bash scripts/validate-compose.sh
# ============================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

failures=0

# 根 Compose 与六个靶场不需要必填环境变量。
for file in compose.yaml labs/*/compose.yaml; do
  echo "校验 $file ..."
  if ! docker compose -f "$file" config --quiet; then
    failures=$((failures + 1))
  fi
done

# ARTEX Compose 使用 ${VAR:?} 强制要求密码/令牌/数据目录，这里只提供占位值。
echo "校验 artex/docker-compose.yml ..."
if ! POSTGRES_PASSWORD=ci-placeholder \
     ARTEX_DOCKER_PROXY_TOKEN=ci-placeholder \
     ARTEX_HOST_DATA_DIR=/tmp/artex-ci-data \
     docker compose -f artex/docker-compose.yml config --quiet; then
  failures=$((failures + 1))
fi

if [[ "$failures" -ne 0 ]]; then
  echo "Compose 校验失败：$failures 个文件有误。" >&2
  exit 1
fi
echo "全部 Compose 文件校验通过。"
