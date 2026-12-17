#!/usr/bin/env bash
# ============================================================================
# 在 WSL 中原生运行 bWAPP（不使用 Docker），并接入请求级真值日志
# ----------------------------------------------------------------------------
# 用途：
#   在 WSL 发行版 DockerEngine 中直接以 PHP 内置服务器运行 labs/bwapp/app，
#   连接共享 MariaDB，并通过 labs/bwapp/gt-prepend.php（复用 SQLi-Labs 的 mysql_* shim）
#   将每个请求携带的 X-GT-Request-ID 写入数据库会话变量 @gt_req，
#   使 MariaDB general_log 能把 SQL 语句归属到网关请求。
#
# 用法：
#   wsl -d DockerEngine -e bash /mnt/c/.../scripts/setup-bwapp-native.sh
#
# 环境变量：
#   BWAPP_PORT   PHP 内置服务器监听端口，默认 18084（对应检测网关 8084）；
#   BWAPP_RESET  设为 1 时先 DROP bWAPP 数据库并重新安装（默认保留已有数据）。
#
# 依赖/前置条件：
#   - WSL 内已安装 MariaDB、PHP CLI、curl、awk 等；
#   - labs/bwapp/app/login.php 已存在（bWAPP 源码已放置到该目录）；
#   - MariaDB general_log 由 setup-sqli-labs-native.sh 统一配置；本脚本只启动服务并确保可使用；
#   - 需要能免密或以 root 执行 mysql（WSL 原生环境默认 root socket 认证）。
#
# 副作用：
#   - 在共享 MariaDB 中创建/授权 bWAPP 数据库用户 bwapp/bwapp（全局权限，供首次安装建库）；
#   - 可能删除并重建 bWAPP 数据库（仅 BWAPP_RESET=1 时）；
#   - 启动后台 php -S 0.0.0.0:18084 进程，日志写入 /tmp/bwapp.log；
#   - 写入 labs/bwapp/session.json 保存 bee/bug low 级别登录 Cookie。
# ============================================================================
set -euo pipefail

# 定位项目根目录与关键路径；端口与数据库凭据可通过环境变量/固定值配置。
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP="$ROOT/labs/bwapp/app"
PORT="${BWAPP_PORT:-18084}"
DB_NAME=bWAPP
DB_USER=bwapp
DB_PASS=bwapp
PREPEND="$ROOT/labs/bwapp/gt-prepend.php"

# 前置检查：应用入口与真值 preload 必须存在，否则无法运行或采集 SQL 日志。
[ -f "$APP/login.php" ] || { echo "missing $APP/login.php" >&2; exit 1; }
[ -f "$PREPEND" ] || { echo "missing $PREPEND" >&2; exit 1; }

# --- 共享 MariaDB（general_log 已由 SQLi-Labs 的安装脚本配置）---
# 尝试启动 mariadb 服务（可能已在运行，失败不退出），并最多等待 20 秒直到 mysqladmin ping 成功。
service mariadb start >/dev/null 2>&1 || true
for _ in $(seq 1 20); do mysqladmin ping >/dev/null 2>&1 && break; sleep 1; done

# 创建本地/回环两个主机的应用账号并授予全局权限（bWAPP 安装过程需要建库建表）。
mysql -uroot <<SQL
CREATE USER IF NOT EXISTS '$DB_USER'@'127.0.0.1' IDENTIFIED BY '$DB_PASS';
CREATE USER IF NOT EXISTS '$DB_USER'@'localhost' IDENTIFIED BY '$DB_PASS';
GRANT ALL PRIVILEGES ON *.* TO '$DB_USER'@'127.0.0.1';
GRANT ALL PRIVILEGES ON *.* TO '$DB_USER'@'localhost';
FLUSH PRIVILEGES;
SQL

# 可选重置：只有显式设置 BWAPP_RESET=1 才删除 bWAPP 数据库。
if [ "${BWAPP_RESET:-0}" = "1" ]; then
    mysql -uroot -e "DROP DATABASE IF EXISTS \`$DB_NAME\`;"
fi

# --- 启动 HTTP 服务；若已有健康实例则复用，避免会话刷新时重复起进程 ---
BASE="http://127.0.0.1:$PORT"
if ! curl -fsS --max-time 2 "$BASE/login.php" >/dev/null 2>&1; then
    # 先结束同一端口的旧 php -S 进程（用 [p] 避免 pkill 匹配到当前脚本命令行自身），再启动新实例。
    pkill -f "[p]hp -S 0.0.0.0:$PORT" 2>/dev/null || true
    sleep 1
    cd "$APP"
    # -d auto_prepend_file：加载共享 mysql_* shim，并由 gt-prepend 为 SQL 会话打上网关请求 ID
    # （与 SQLi-Labs 相同机制：通过 X-GT-Request-ID / SET @gt_req 关联 general_log）。
    # PHP_CLI_SERVER_WORKERS=4 允许 4 个并发 worker；setsid nohup 使进程脱离当前脚本会话后台常驻。
    PHP_CLI_SERVER_WORKERS=4 setsid nohup php -d auto_prepend_file="$PREPEND" \
        -S 0.0.0.0:"$PORT" -t "$APP" >/tmp/bwapp.log 2>&1 < /dev/null &
    sleep 2
else
    echo "[http] existing bWAPP service kept"
fi

# --- 首次运行时安装数据库 ---
# 通过 information_schema 检查 bWAPP.users 表是否存在；不存在则访问 install.php?install=yes 触发建库初始化。
DB_READY=$(mysql -Nse "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='$DB_NAME' AND table_name='users'" 2>/dev/null || echo 0)
if [ "$DB_READY" != "1" ]; then
    curl -s "$BASE/install.php?install=yes" | grep -o "bWAPP has been installed successfully!\|already exists" | head -1 || true
else
    echo "[db] existing bWAPP database kept"
fi

# --- 登录演示账号 bee/bug 并保存 low/medium/high 会话 Cookie ---
# 使用临时 cookie jar 完成 POST 登录，提取 PHPSESSID；失败时输出日志尾部并退出 1。
# 三档共用同一登录会话，仅 Cookie 中的 security_level（0/1/2）不同。
JAR=/tmp/bwapp-cookie.txt
rm -f "$JAR"
curl -s -o /dev/null -c "$JAR" -b "$JAR" -X POST "$BASE/login.php" \
    -d "form=submit&login=bee&password=bug&security_level=0"
SID=$(awk '$6=="PHPSESSID"{print $7}' "$JAR" | tail -1)
if [ -z "$SID" ]; then
    echo "login failed: no PHPSESSID" >&2
    tail -20 /tmp/bwapp.log >&2 || true
    exit 1
fi
# 写入各等级会话文件，供控制台/CLI 发起带认证的基线请求与重放请求。
for pair in low:0 medium:1 high:2; do
    level="${pair%%:*}"
    code="${pair##*:}"
    printf '{"headers": {"Cookie": "PHPSESSID=%s; security_level=%s"}}\n' "$SID" "$code" \
        > "$ROOT/labs/bwapp/session-$level.json"
done
cp "$ROOT/labs/bwapp/session-low.json" "$ROOT/labs/bwapp/session.json"

# --- 验证：访问 SQL 注入第 1 关并检查返回页面与日志 ---
curl -s -o /tmp/bwapp-check.html -w "bwapp http %{http_code}\n" \
    -H "Cookie: PHPSESSID=$SID; security_level=0" \
    "$BASE/sqli_1.php?title=Iron&action=search"
grep -q "Iron Man" /tmp/bwapp-check.html && echo "sqli_1 query ok"
echo "log tail:"
tail -n 4 /tmp/bwapp.log
