#!/usr/bin/env bash
# ============================================================================
# 在 WSL 内停止项目相关服务（由 stop-all.ps1 调用）
# ----------------------------------------------------------------------------
# 用途：
#   逐项清理 WSL 发行版 DockerEngine 中的本项目服务，尽量继续执行不因单步失败而中断：
#   1) 调用 scripts/gateways.sh stop 停止检测网关；
#   2) 对六个 Docker 靶场逐一调用 labs-docker.sh <lab> stop（停止容器但保留数据卷）；
#   3) 终止已退役的原生启动器可能遗留的 PHP/Node/Java 进程（按端口或命令行精确匹配）；
#   4) 停止系统级 MariaDB 与 PostgreSQL 服务；
#   5) 若 artex/.env 存在，在 artex 目录执行 docker compose down 停止 ARTEX 容器。
#
# 参数：无。
# 执行环境：bash（WSL），可选调用 docker；不要求 root，但停止 mariadb/postgresql 服务通常需要 root/sudo 权限，
# 失败时通过 || true 忽略（例如非 root 或服务未安装）。
#
# 副作用：
#   停止容器与数据库、结束匹配的后台进程；不删除 Docker volume/数据目录。
#   退出码：所有步骤都成功为 0；任一步骤失败（网关/靶场/ARTEX compose）则最终返回 1。
# ============================================================================
# 不使用 set -e：单步失败也要继续清理其余服务，最终用 status 汇总失败状态。
set +e

# 定位项目根目录并切到根目录；无法进入则直接退出 1。
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1
status=0

# 1) 停止 Windows 侧检测网关（通过 gateways.sh 按端口/命令行结束对应进程）。
echo "Stopping detection gateways..."
bash scripts/gateways.sh stop || status=1

# 2) 停止六个 Docker 靶场（compose stop，15 秒超时，保留数据卷）。
echo "Stopping SQLi-Labs, DVWA, DVNA, Juice Shop, bWAPP, and Vulnado..."
for lab in sqli-labs dvna dvwa juice-shop bwapp vulnado; do
  bash "scripts/labs-docker.sh" "$lab" stop || status=1
done
# 清理已退役的原生启动脚本可能留下的进程（若仍在运行）。
# 模式里的方括号避免 pkill 匹配到当前脚本/命令自身；失败（没有匹配进程）用 || true 忽略。
pkill -f '[p]hp -S 0.0.0.0:18080' 2>/dev/null || true
pkill -f '[p]hp -S 0.0.0.0:18081' 2>/dev/null || true
pkill -f '[n]ode -r ./gt-prepend.js server.js' 2>/dev/null || true
pkill -f '[g]t-prepend.js build/app.js' 2>/dev/null || true
pkill -f '[p]hp -S 0.0.0.0:18084' 2>/dev/null || true
pkill -f '[v]ulnado-0.0.1-SNAPSHOT.jar' 2>/dev/null || true

# 3) 停止 WSL 系统级 MariaDB 与 PostgreSQL；服务不存在/非 root 时静默忽略。
echo "Stopping project MariaDB and PostgreSQL..."
service mariadb stop >/dev/null 2>&1 || true
service postgresql stop >/dev/null 2>&1 || true

# 4) 若存在 artex/.env，则停止 ARTEX 的 Compose 服务（docker compose down），并记录失败状态。
if [[ -f "$ROOT/artex/.env" ]]; then
  echo "Stopping ARTEX compose services..."
  (cd "$ROOT/artex" && docker compose down) || status=1
else
  echo "No artex/.env; skipping ARTEX compose services."
fi

exit "$status"
