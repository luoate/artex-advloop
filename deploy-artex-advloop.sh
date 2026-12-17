#!/usr/bin/env bash
# ============================================================================
# ARTEX AdvLoop 一键部署入口（Linux / macOS）
# ----------------------------------------------------------------------------
# 与 deploy-artex-advloop.bat 对应：
#   1) 调用 scripts/bootstrap.sh 创建 .venv、安装依赖、生成 .env、自检并构建靶场镜像；
#   2) 调用 scripts/up.sh 启动 ARTEX、模型服务、检测网关与控制台；
#   3) 失败时提示日志位置并停留，成功时显示控制台地址。
# 额外参数原样传给 scripts/bootstrap.sh（如 --skip-lab-images、--docker-proxy-port 7897）。
# ============================================================================
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "正在部署 ARTEX 对抗迭代环境，请稍候..."
bash "$ROOT/scripts/bootstrap.sh" "$@"
deploy_result=$?

if [ "$deploy_result" -ne 0 ]; then
  echo
  echo "部署失败，退出码 $deploy_result。请查看 logs/deploy.log。"
  echo "窗口将在 30 秒后关闭。"
  sleep 30
  exit "$deploy_result"
fi

bash "$ROOT/scripts/up.sh" --open
deploy_result=$?
if [ "$deploy_result" -ne 0 ]; then
  echo
  echo "部署失败，退出码 $deploy_result。请查看 logs/deploy.log。"
  echo "窗口将在 30 秒后关闭。"
  sleep 30
  exit "$deploy_result"
fi

echo
echo "部署完成。控制台：http://127.0.0.1:8090"
sleep 3
exit 0
