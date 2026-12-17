#!/usr/bin/env bash
# ============================================================================
# 在 WSL 中原生运行 SQLi-Labs（不使用 Docker），并开启真值 SQL 日志
# ----------------------------------------------------------------------------
# 用途：
#   1) 写入 PHP 配置 99-gt.ini，使所有请求自动 preload labs/sqli-labs/gt-prepend.php：
#      在 PHP 8 上用 mysqli 重新实现已移除的 mysql_* 函数，并在每个新连接上执行
#      SET @gt_req='<X-GT-Request-ID>'，让 MariaDB general_log 可按请求归组 SQL；
#   2) 写入 MariaDB 配置 99-gt.cnf，开启 general_log=1，日志输出到
#      labs/sqli-labs/gt/general.log（宿主与 WSL 共享目录），仅监听 127.0.0.1；
#   3) 确保 root@localhost 可免密登录并初始化 security、challenges 两套数据库；
#   4) 用 PHP 内置服务器监听 0.0.0.0:18080 提供 Lab 页面。
#
# 用法：
#   wsl -d DockerEngine -e bash /mnt/c/.../scripts/setup-sqli-labs-native.sh
#
# 环境变量：
#   PORT             监听端口，默认 18080（对应检测网关 8080）；
#   SQLI_LABS_RESET  设为 1 时强制执行 setup-db.php 与 setup-db-challenge.php 重新建库。
#
# 依赖与前置条件：
#   - WSL 内已安装 php-cli、php-mysql、mariadb-server，以及 curl、awk；
#   - SQLi-Labs 源码位于 labs/sqli-labs/app（包含 Less-1 与 sql-connections，见 labs/README.md）；
#   - 需要 root/sudo 权限写入 /etc/mysql 与重启 MariaDB。
#
# 副作用：
#   - 覆盖写入 PHP 扫描目录下的 99-gt.ini 与 /etc/mysql/mariadb.conf.d/99-gt.cnf；
#   - 重启 MariaDB（中断现有连接）；chmod 777 gt 目录、666 general.log；
#   - 初始化/补种 security 与 challenges 数据库；
#   - 结束后台旧 php -S 进程并启动新实例（日志 /tmp/php-labs.log）。
# ============================================================================
set -euo pipefail

# 项目根目录、应用目录、真值日志目录/文件、preload 脚本与端口。
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP="$ROOT/labs/sqli-labs/app"
GT_DIR="$ROOT/labs/sqli-labs/gt"
LOG="$GT_DIR/general.log"
PREPEND="$ROOT/labs/sqli-labs/gt-prepend.php"
PORT="${PORT:-18080}"

# 前置检查：应用目录中至少存在 Less-1；并创建真值日志目录。
[ -d "$APP/Less-1" ] || { echo "missing $APP/Less-1" >&2; exit 1; }
mkdir -p "$GT_DIR"

# --- PHP：auto_prepend shim（兼容 mysql_* 并为请求打标）---
# 查询 PHP 扩展配置扫描目录（如 /etc/php/8.3/apache2/conf.d 或 cli/conf.d），写入 99-gt.ini。
# auto_prepend_file 让每个 PHP 请求先加载 gt-prepend.php；
# mysqli.default_* 为 shim 中缺省连接参数提供本地 root 凭据。
PHP_INI_DIR="$(php -r 'echo PHP_CONFIG_FILE_SCAN_DIR;')"
cat > "$PHP_INI_DIR/99-gt.ini" <<EOF
auto_prepend_file = $PREPEND
mysqli.default_host = localhost
mysqli.default_user = root
mysqli.default_pw =
EOF

# --- MariaDB：general log 写入共享目录 ---
# 覆写 99-gt.cnf：开启 general_log，输出到 GT_DIR/general.log，仅文件输出，
# 绑定 127.0.0.1 并关闭反向 DNS 解析（skip-name-resolve）以提高本地连接稳定性。
cat > /etc/mysql/mariadb.conf.d/99-gt.cnf <<EOF
[mysqld]
general_log = 1
general_log_file = $LOG
log_output = FILE
bind-address = 127.0.0.1
skip-name-resolve
EOF

# 放开日志目录/文件权限，使 MySQL 用户可写、宿主/容器内组件可读；随后重启 MariaDB 并等待 ping 成功。
chmod 777 "$GT_DIR" 2>/dev/null || true
touch "$LOG" && chmod 666 "$LOG"
chown mysql:mysql "$LOG" 2>/dev/null || true

service mariadb restart
for _ in $(seq 1 20); do mysqladmin ping >/dev/null 2>&1 && break; sleep 1; done

# 确保 root@localhost 可免密登录且拥有全局权限，供 shim 的默认连接配置和脚本建库使用。
mysql -uroot <<'SQL'
CREATE USER IF NOT EXISTS 'root'@'localhost' IDENTIFIED BY '';
GRANT ALL PRIVILEGES ON *.* TO 'root'@'localhost' WITH GRANT OPTION;
FLUSH PRIVILEGES;
SQL

# --- 初始化靶场数据库（除非显式要求重置，否则幂等执行）---
# SQLI_LABS_RESET=1：强制重建 security 与 challenges（会覆盖已有数据）。
# 否则分别探测 security.users / challenges.users 是否存在，缺失时补种对应库。
if [ "${SQLI_LABS_RESET:-0}" = "1" ]; then
    php "$APP/sql-connections/setup-db.php" >/dev/null
    php "$APP/sql-connections/setup-db-challenge.php" >/dev/null
else
    if ! mysql -uroot -N -e "SELECT 1 FROM security.users LIMIT 1" >/dev/null 2>&1; then
        php "$APP/sql-connections/setup-db.php" >/dev/null 2>&1 || true
    fi
    if ! mysql -uroot -N -e "SELECT 1 FROM challenges.users LIMIT 1" >/dev/null 2>&1; then
        php "$APP/sql-connections/setup-db-challenge.php" >/dev/null 2>&1 || true
    fi
fi
# 额外兜底：若 challenges 仍缺失（例如仅执行了 security 初始化），再补种一次。
if ! mysql -uroot -N -e "SELECT 1 FROM challenges.users LIMIT 1" >/dev/null 2>&1; then
    php "$APP/sql-connections/setup-db-challenge.php" >/dev/null 2>&1 || true
fi

# 输出 security.users 行数确认种子数据已就绪，并提示 general log 路径。
COUNT=$(mysql -uroot -N -e "SELECT COUNT(*) FROM security.users" 2>/dev/null || echo 0)
echo "security.users rows: $COUNT"
echo "general log: $LOG"

# --- 启动靶场 HTTP 服务 ---
# 先结束占用该端口的旧 php -S（方括号避免匹配当前脚本），再以 4 个 worker 后台启动并访问 Less-1 探活。
pkill -f "php -S 0.0.0.0:$PORT" 2>/dev/null || true
sleep 1
cd "$APP"
PHP_CLI_SERVER_WORKERS=4 nohup php -S 0.0.0.0:"$PORT" -t "$APP" >/tmp/php-labs.log 2>&1 &
sleep 2
curl -s -o /dev/null -w "lab http %{http_code}\n" "http://127.0.0.1:$PORT/Less-1/?id=1"
echo "log tail:"
tail -n 5 "$LOG" 2>/dev/null || true
