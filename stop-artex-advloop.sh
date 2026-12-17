#!/usr/bin/env bash
# ============================================================================
# ARTEX AdvLoop 一键停止入口（Linux / macOS）
# ----------------------------------------------------------------------------
# 与 stop-artex-advloop.bat 对应：调用 scripts/down.sh 停止控制台、模型服务、
# 六个检测网关、Docker 靶场与 ARTEX Compose。额外参数原样传给 scripts/down.sh
# （如 --no-labs、--no-artex）。
# ============================================================================
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

bash "$ROOT/scripts/down.sh" "$@"
stop_result=$?

if [ "$stop_result" -ne 0 ]; then
  echo "部分服务未停止，退出码 $stop_result；请查看 logs/shutdown.log。"
  echo "窗口将在 60 秒后关闭。"
  sleep 60
else
  echo "所有项目服务已停止。"
  sleep 3
fi
exit "$stop_result"
