#!/usr/bin/env bash
# ============================================================================
# Vulnado 靶场 Docker 生命周期快捷入口（向后兼容别名）
# ----------------------------------------------------------------------------
# 用途：
#   等价于 `scripts/labs-docker.sh vulnado <参数...>`，保留给旧脚本/文档调用；
#   实际构建、启动、停止、重置、状态与日志逻辑全部由 labs-docker.sh 处理，
#   使用 labs/vulnado/compose.yaml 与 Compose 项目名 artex-vulnado。
#
# 用法：
#   scripts/vulnado-docker.sh [build|start|stop|reset|status|logs [行数]]
#   未传入任何动作时默认执行 status（由 labs-docker.sh 解析）。
#
# 执行环境：WSL DockerEngine 内的 bash + Docker CLI；失败时退出码由 labs-docker.sh 透传。
# ============================================================================
set -euo pipefail

# 定位项目根目录（即使脚本被从任意工作目录调用也能找到 labs-docker.sh）。
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# 没有位置参数时默认动作设为 status，再交由 labs-docker.sh 的 ACTION 解析。
if (($# == 0)); then set -- status; fi

# 向后兼容别名；生命周期处理逻辑位于 labs-docker.sh。
# 使用 exec 替换当前进程，直接透传所有参数与退出码。
exec bash "$ROOT/scripts/labs-docker.sh" vulnado "$@"
