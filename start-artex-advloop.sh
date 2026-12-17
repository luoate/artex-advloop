#!/usr/bin/env bash
# ============================================================================
# ARTEX AdvLoop 一键启动入口（Linux / macOS）
# ----------------------------------------------------------------------------
# 与 start-artex-advloop.bat 对应：
#   1) 调用 scripts/up.sh 启动 ARTEX、模型服务、检测网关与控制台；
#   2) 启动失败时提示查看 logs/startup.log，停留 60 秒后以原退出码退出；
#   3) 启动成功后等待输入 STOP（忽略大小写）再调用 scripts/down.sh 停止全部服务；
#      输入流结束（EOF）时保持服务继续运行并退出。
# 额外参数原样传给 scripts/up.sh（如 --no-artex、--no-dashboard）。
# ============================================================================
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "正在启动 ARTEX 对抗迭代环境，请稍候..."
bash "$ROOT/scripts/up.sh" --open "$@"
start_result=$?

if [ "$start_result" -ne 0 ]; then
  echo
  echo "启动失败，退出码 $start_result。请查看 logs/startup.log。"
  echo "窗口将在 60 秒后关闭。"
  sleep 60
  exit "$start_result"
fi

echo
echo "所有服务已启动。直接关闭此窗口不会自动停止后台服务。"
echo "输入 STOP 并按回车，停止控制台、模型、网关、靶场和 ARTEX。"

while true; do
  if ! IFS= read -r -p "Type STOP and press Enter to stop all services: " stop_text; then
    echo
    echo "输入已结束，服务继续运行。"
    exit 0
  fi
  # 去掉首尾空白与 Windows 残留回车，再忽略大小写比较 STOP。
  trimmed="${stop_text//$'\r'/}"
  trimmed="${trimmed#"${trimmed%%[![:space:]]*}"}"
  trimmed="${trimmed%"${trimmed##*[![:space:]]}"}"
  lower="$(printf '%s' "$trimmed" | tr '[:upper:]' '[:lower:]')"
  if [ "$lower" = "stop" ]; then
    break
  fi
  echo "未输入 STOP，服务继续运行。"
done

bash "$ROOT/scripts/down.sh"
stop_result=$?
if [ "$stop_result" -ne 0 ]; then
  echo
  echo "停止流程未能完整完成，请查看 logs/shutdown.log。"
  echo "窗口将在 60 秒后关闭。"
  sleep 60
else
  echo
  echo "所有项目服务已停止。"
  sleep 3
fi
exit "$stop_result"
