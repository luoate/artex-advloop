#!/usr/bin/env bash
# ============================================================================
# 在 WSL 中原生运行 DVWA（不使用 Docker），并接入请求级真值日志
# ----------------------------------------------------------------------------
# 用途：
#   在 WSL 发行版 DockerEngine 中以 php-cli 内置服务器直接运行 labs/dvwa/app，
#   连接共享 MariaDB。由于 Docker Hub 上 DVWA 镜像已不可用且当前网络拉取镜像层被限速，
#   脚本改为原生运行，并通过对 DVWA 源码做幂等插桩实现请求级 SQL 真值：
#   - 在 dvwaDatabaseConnect 中读取 X-GT-Request-ID 并执行 SET @gt_req='<id>'，
#     让 MariaDB general_log 将每条 SQL 归属到网关请求；
#   - 对 high 难度的 SQLi，将 session-input.php 的请求 ID 暂存到 PHP 会话，
#     在随后 /vulnerabilities/sqli/ 页面查询时继续关联到原始网关请求。
#
# 用法：
#   wsl -d DockerEngine -e bash /mnt/c/.../scripts/setup-dvwa-native.sh [all|low|medium|high]
#
# 参数：
#   $1 默认安全级别：all（生成 low/medium/high 三个会话文件，默认级别取 low）、
#      low、medium、high；非法值报 usage 并以 2 退出。
#
# 环境变量：
#   DVWA_PORT   监听端口，默认 18081（对应检测网关 8082）；
#   DVWA_RESET  设为 1 时先 DROP dvwa 数据库并重新执行 setup.php 重置。
#   数据库常量：DB_NAME=dvwa、DB_USER=dvwa、DB_PASS=p@ssw0rd。
#
# 依赖与前置条件：
#   - WSL 内已安装 MariaDB、PHP CLI、python3、curl、sed、awk；
#   - labs/dvwa/app/setup.php 与 config/config.inc.php.dist 存在；
#   - 共享 MariaDB general_log 由 setup-sqli-labs-native.sh 配置。
#
# 副作用：
#   - 创建/授权 dvwa 全局权限用户（setup.php 需要 DROP/CREATE 数据库）；
#   - 首次生成 labs/dvwa/app/config/config.inc.php，并幂等修改
#     dvwa/includes/dvwaPage.inc.php 与 vulnerabilities/sqli/session-input.php；
#   - 启动 php -S 0.0.0.0:18081（日志 /tmp/dvwa.log），写入 labs/dvwa/session-<level>.json。
# ============================================================================
set -euo pipefail

# 项目根目录、应用目录、端口和默认安全级别（all 时实际默认取 low）。
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP="$ROOT/labs/dvwa/app"
PORT="${DVWA_PORT:-18081}"
LEVEL="${1:-all}"
case "$LEVEL" in
    all|low|medium|high) ;;
    *) echo "usage: $0 [all|low|medium|high]" >&2; exit 2 ;;
esac
DEFAULT_LEVEL="$LEVEL"
if [ "$DEFAULT_LEVEL" = "all" ]; then DEFAULT_LEVEL=low; fi
DB_NAME=dvwa
DB_USER=dvwa
DB_PASS='p@ssw0rd'

# 前置检查：DVWA 初始化页面必须存在。
[ -f "$APP/setup.php" ] || { echo "missing $APP/setup.php" >&2; exit 1; }

# --- 共享 MariaDB ---
# 启动服务并等待最多 20 秒直到可连接。
service mariadb start >/dev/null 2>&1 || true
for _ in $(seq 1 20); do mysqladmin ping >/dev/null 2>&1 && break; sleep 1; done

# setup.php 会删除并重建数据库，因此该账号需要全局权限。
mysql -uroot <<SQL
CREATE USER IF NOT EXISTS '$DB_USER'@'127.0.0.1' IDENTIFIED BY '$DB_PASS';
CREATE USER IF NOT EXISTS '$DB_USER'@'localhost' IDENTIFIED BY '$DB_PASS';
GRANT ALL PRIVILEGES ON *.* TO '$DB_USER'@'127.0.0.1';
GRANT ALL PRIVILEGES ON *.* TO '$DB_USER'@'localhost';
FLUSH PRIVILEGES;
SQL

# --- 配置 ---
# 首次运行时从 config.inc.php.dist 生成 config.inc.php：
# 将模板中通过 getenv 读取并带默认值的表达式替换为脚本中确定的主机、库名、账号、密码和默认安全级别。
if [ ! -f "$APP/config/config.inc.php" ]; then
    sed -e "s|getenv('DB_SERVER') ?: '127.0.0.1'|'127.0.0.1'|" \
        -e "s|getenv('DB_DATABASE') ?: 'dvwa'|'$DB_NAME'|" \
        -e "s|getenv('DB_USER') ?: 'dvwa'|'$DB_USER'|" \
        -e "s|getenv('DB_PASSWORD') ?: 'p@ssw0rd'|'$DB_PASS'|" \
        -e "s|getenv('DEFAULT_SECURITY_LEVEL') ?: 'impossible'|'$DEFAULT_LEVEL'|" \
        "$APP/config/config.inc.php.dist" > "$APP/config/config.inc.php"
fi

# --- 真值插桩（统一入口：dvwaDatabaseConnect）---
# 用内嵌 Python 幂等修改 dvwaPage.inc.php：
# 在建立连接的锚点前插入代码，读取网关请求头 X-GT-Request-ID，必要时回退使用
# 高难度交接保存在 $_SESSION['_gt_pending_request_id'] 中的请求 ID，
# 清洗字符后执行 SET @gt_req，将当前连接上的 SQL 与网关请求关联。
# marker 用于避免重复插桩；若已存在 marker，则替换旧注入块；找不到锚点时报错退出。
# 注意：heredoc 中的 Python 字符串即注入内容，未改动其代码逻辑。
python3 - "$APP/dvwa/includes/dvwaPage.inc.php" <<'PY'
import sys

path = sys.argv[1]
src = open(path, encoding="utf-8").read()
marker = "/* gt-marker */"
anchor = "\t\t// MySQL PDO Prepared Statements (for impossible levels)"
if anchor not in src:
    raise SystemExit("anchor not found in dvwaDatabaseConnect")

injected = (
    "\t\t// " + marker + "\n"
    "\t\t$__gt_request_id = $_SERVER['HTTP_X_GT_REQUEST_ID'] ?? '';\n"
    "\t\t$__gt_path = parse_url($_SERVER['REQUEST_URI'] ?? '', PHP_URL_PATH);\n"
    "\t\tif ($__gt_path === '/vulnerabilities/sqli/' && !empty($_SESSION['_gt_pending_request_id'])) {\n"
    "\t\t\t$__gt_request_id = $_SESSION['_gt_pending_request_id'];\n"
    "\t\t\tunset($_SESSION['_gt_pending_request_id']);\n"
    "\t\t}\n"
    "\t\tif ($__gt_request_id !== '') {\n"
    "\t\t\t$__gt = mysqli_real_escape_string($GLOBALS['___mysqli_ston'],\n"
    "\t\t\t\tpreg_replace('/[^A-Za-z0-9._-]/', '', $__gt_request_id));\n"
    "\t\t\t@mysqli_query($GLOBALS['___mysqli_ston'], \"SET @gt_req='\" . $__gt . \"'\");\n"
    "\t\t}\n"
)
marker_line = "\t\t// " + marker
start = src.find(marker_line)
if start >= 0:
    src = src[:start] + injected + src[src.index(anchor, start):]
else:
    src = src.replace(anchor, injected + anchor, 1)
if src != open(path, encoding="utf-8").read():
    open(path, "w", encoding="utf-8").write(src)
    print("[gt] instrumented dvwaDatabaseConnect")
else:
    print("[gt] already instrumented")
PY

# high 难度会把注入提交到仅用于设置会话变量的页面（session-input.php）；
# 需要把随后访问 SQLi 页面时执行的 SQL，归属回最初那个设置会话的网关请求。
# 做法：在 session-input.php 写入 $_SESSION['id'] 之前，把合法的 X-GT-Request-ID
# 暂存到 $_SESSION['_gt_pending_request_id']；dvwaDatabaseConnect 在 /vulnerabilities/sqli/
# 页面检测到该值后取用并清除。marker 保证幂等，避免重复注入。
python3 - "$APP/vulnerabilities/sqli/session-input.php" <<'PY'
import sys

path = sys.argv[1]
src = open(path, encoding="utf-8").read()
marker = "/* gt-request-handoff-marker */"
anchor = "\t$_SESSION[ 'id' ] =  $_POST[ 'id' ];"
if marker not in src:
    if anchor not in src:
        raise SystemExit("anchor not found in session-input.php")
    injected = (
        "\t" + marker + "\n"
        "\tif (!empty($_SERVER['HTTP_X_GT_REQUEST_ID'])) {\n"
        "\t\t$_SESSION['_gt_pending_request_id'] = preg_replace(\n"
        "\t\t\t'/[^A-Za-z0-9._-]/', '', $_SERVER['HTTP_X_GT_REQUEST_ID']);\n"
        "\t}\n"
        + anchor
    )
    src = src.replace(anchor, injected, 1)
    open(path, "w", encoding="utf-8").write(src)
    print("[gt] instrumented high-level request handoff")
else:
    print("[gt] request handoff already instrumented")
PY

# --- 启动 HTTP 服务；若已有健康实例则复用，避免会话刷新时重复起进程 ---
BASE="http://127.0.0.1:$PORT"
if ! curl -fsS --max-time 2 "$BASE/login.php" >/dev/null 2>&1; then
    # 方括号写法：普通字符串模式会匹配到本脚本自身的命令行，从而误杀当前 shell。
    pkill -f "[p]hp -S 0.0.0.0:$PORT" 2>/dev/null || true
    sleep 1
    cd "$APP"
    # 以 4 个 worker 启动 PHP 内置服务器，setsid nohup 使其后台常驻，日志写入 /tmp/dvwa.log。
    PHP_CLI_SERVER_WORKERS=4 setsid nohup php -S 0.0.0.0:"$PORT" -t "$APP" >/tmp/dvwa.log 2>&1 < /dev/null &
    sleep 2
else
    echo "[http] existing DVWA service kept"
fi

# 用于 setup/login 流程的临时 cookie jar。
JAR=/tmp/dvwa-cookie.txt
rm -f "$JAR"

# DVWA 页面上的 token 属性引号风格可能随页面不同而变化（单引号或双引号）。
# 该函数从 HTML 中提取 user_token 值。
token() {
    sed -nE "s/.*name=[\"']user_token[\"'] value=[\"']([A-Za-z0-9]+)[\"'].*/\1/p" | head -1
}

# --- 仅在首次运行时创建数据库；重复启动保留实验数据 ---
if [ "${DVWA_RESET:-0}" = "1" ]; then
    mysql -uroot -e "DROP DATABASE IF EXISTS \`$DB_NAME\`;"
fi
# 查询 information_schema 判断 dvwa.users 表是否存在；不存在则走 setup.php 初始化流程。
DB_READY=$(mysql -Nse "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='$DB_NAME' AND table_name='users'" 2>/dev/null || echo 0)
if [ "$DB_READY" != "1" ]; then
    # 先 GET setup.php 获取 CSRF token，再 POST create_db 触发建库/建表。
    T=$(curl -s -c "$JAR" -b "$JAR" "$BASE/setup.php" | token)
    if [ -z "$T" ]; then
        echo "could not read setup token" >&2
        tail -5 /tmp/dvwa.log
        exit 1
    fi
    curl -s -o /dev/null -c "$JAR" -b "$JAR" -X POST "$BASE/setup.php" \
        -d "create_db=Create / Reset Database&user_token=$T"
else
    echo "[db] existing DVWA database kept"
fi

# --- 登录 ---
# 同样先取 login.php 的 CSRF token，再用 admin/password 登录。
T=$(curl -s -c "$JAR" -b "$JAR" "$BASE/login.php" | token)
curl -s -o /dev/null -c "$JAR" -b "$JAR" -X POST "$BASE/login.php" \
    -d "username=admin&password=password&Login=Login&user_token=$T"

# 提取 PHPSESSID；失败时报错退出。
SID=$(awk '$6=="PHPSESSID"{print $7}' "$JAR" | tail -1)
if [ -z "$SID" ]; then
    echo "login failed: no PHPSESSID" >&2
    exit 1
fi
# 每个安全级别由 DVWA 的 security Cookie 选择。保持统一的靶场目标/服务，
# 同时允许不同安全级别的实验共享同一个 DVWA 实例。
# LEVEL=all 时写出 low/medium/high 三份会话文件；否则只写指定级别。
if [ "$LEVEL" = "all" ]; then
    LEVELS="low medium high"
else
    LEVELS="$LEVEL"
fi
for level in $LEVELS; do
    printf '{"headers": {"Cookie": "PHPSESSID=%s; security=%s"}}\n' "$SID" "$level" \
        > "$ROOT/labs/dvwa/session-$level.json"
done

# --- 验证：使用默认安全级别访问 SQLi 页面并确认 HTTP 状态 ---
curl -s -o /dev/null -w "dvwa http %{http_code}\n" \
    -H "Cookie: PHPSESSID=$SID; security=$DEFAULT_LEVEL" \
    "$BASE/vulnerabilities/sqli/?id=1&Submit=Submit"
echo "DVWA sessions saved for: $LEVELS"
tail -n 3 /tmp/dvwa.log
