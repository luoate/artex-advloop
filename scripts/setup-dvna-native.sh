#!/usr/bin/env bash
# ============================================================================
# 在 WSL 中原生运行 DVNA（不使用 Docker），并接入请求级真值日志
# ----------------------------------------------------------------------------
# 用途：
#   在 WSL 发行版 DockerEngine 中以 Node.js 直接运行 labs/dvna/app/server.js，
#   连接共享 MariaDB。通过 node -r ./gt-prepend.js 预加载真值插桩：
#   从网关转发的 X-GT-Request-ID 提取请求 ID，用 AsyncLocalStorage 贯穿异步调用链，
#   并在 mysql2 执行真实查询前执行 SET @gt_req='<id>'，使 MariaDB general_log
#   能按请求归组 SQL 语句。
#
# 用法：
#   wsl -d DockerEngine -e bash /mnt/c/.../scripts/setup-dvna-native.sh
#
# 环境变量：
#   DVNA_PORT   应用监听端口，默认 18082（对应检测网关 8081）；
#   DVNA_RESET  设为 1 时先 DROP dvna 数据库并重新初始化表结构（默认保留数据）。
#   运行期固定使用：MYSQL_HOST=127.0.0.1、MYSQL_PORT=3306、MYSQL_USER/MYSQL_PASSWORD=dvna、
#   MYSQL_DATABASE=dvna、APP_LISTEN=0.0.0.0、NODE_ENV=development。
#
# 依赖与前置条件：
#   - WSL 内已安装 MariaDB、Node.js、npm、rsync、curl；
#   - labs/dvna/app/server.js、package.json 以及 gt-shims.js/gt-prepend.js/gt-seed.js 存在；
#   - 共享 MariaDB 的 general_log 已由 setup-sqli-labs-native.sh 配置；
#   - 通过 registry.npmmirror.com 安装 npm 依赖（bcryptjs 等），需要网络可达。
#
# 副作用：
#   - 创建/授权 dvna 数据库用户（仅限 dvna.*）；
#   - 将应用源码同步到 WSL ext4 的 /opt/artex-labs/dvna-app，依赖安装到 /opt/artex-labs/dvna/node_modules；
#   - 生成 bcrypt/libxmljs shim，运行 gt-seed.js 写入管理员账号；
#   - 启动后台 node 进程（/tmp/dvna.log），并写入 labs/dvna/session.json 会话 Cookie。
# ============================================================================
set -euo pipefail

# 项目根目录、应用源码目录、端口与数据库连接常量。
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP="$ROOT/labs/dvna/app"
PORT="${DVNA_PORT:-18082}"
DB_NAME=dvna
DB_USER=dvna
DB_PASS=dvna

# 前置检查：DVNA 入口文件必须存在。
[ -f "$APP/server.js" ] || { echo "missing $APP/server.js" >&2; exit 1; }

# --- 共享 MariaDB（general_log 已由 SQLi-Labs 的安装脚本配置）---
# 启动服务并等待最多 20 秒直至可连接。
service mariadb start >/dev/null 2>&1 || true
for _ in $(seq 1 20); do mysqladmin ping >/dev/null 2>&1 && break; sleep 1; done

# 可选重置数据库。
if [ "${DVNA_RESET:-0}" = "1" ]; then
    mysql -uroot -e "DROP DATABASE IF EXISTS \`$DB_NAME\`;"
fi

# 建库、建用户并仅授予 dvna 库权限（127.0.0.1 与 localhost 两种主机匹配）。
mysql -uroot <<SQL
CREATE DATABASE IF NOT EXISTS \`$DB_NAME\` CHARACTER SET utf8mb4;
CREATE USER IF NOT EXISTS '$DB_USER'@'127.0.0.1' IDENTIFIED BY '$DB_PASS';
CREATE USER IF NOT EXISTS '$DB_USER'@'localhost' IDENTIFIED BY '$DB_PASS';
GRANT ALL PRIVILEGES ON \`$DB_NAME\`.* TO '$DB_USER'@'127.0.0.1';
GRANT ALL PRIVILEGES ON \`$DB_NAME\`.* TO '$DB_USER'@'localhost';
FLUSH PRIVILEGES;
SQL

# --- 从 WSL ext4 磁盘运行 ---
# 应用被复制到 /mnt/c 之外：9p 文件系统上 npm 会截断大文件，
# 而且正在使用的 node_modules 树甚至无法删除。
RUN_DIR=/opt/artex-labs/dvna-app
mkdir -p "$RUN_DIR"
# 同步源码（删除目标端多余文件，排除 node_modules 与日志），再复制真值插桩脚本到运行目录。
rsync -a --delete --exclude node_modules --exclude '*.log' "$APP/" "$RUN_DIR/"
cp -f "$ROOT/labs/dvna/gt-shims.js" "$RUN_DIR/gt-shims.js"
cp -f "$ROOT/labs/dvna/gt-prepend.js" "$RUN_DIR/gt-prepend.js"
cp -f "$ROOT/labs/dvna/gt-seed.js" "$RUN_DIR/gt-seed.js"

# 依赖目录独立放在 /opt/artex-labs/dvna：统一安装 package.json 依赖，并额外补装 bcryptjs@2.4.3
# （bcrypt 原生模块无法编译时，gt-shims 会用 bcryptjs 提供兼容实现）。
# 使用 npmmirror 镜像加速，--ignore-scripts 避免触发原生编译脚本。
MODULES_DIR=/opt/artex-labs/dvna
mkdir -p "$MODULES_DIR"
cp -f "$APP/package.json" "$MODULES_DIR/package.json"
if [ ! -d "$MODULES_DIR/node_modules/express" ]; then
    ( cd "$MODULES_DIR" && npm install --ignore-scripts --no-audit --no-fund \
        --registry=https://registry.npmmirror.com )
fi
if [ ! -d "$MODULES_DIR/node_modules/bcryptjs" ]; then
    ( cd "$MODULES_DIR" && npm install --no-save --ignore-scripts --no-audit --no-fund \
        --registry=https://registry.npmmirror.com bcryptjs@2.4.3 >/dev/null )
fi

# 在运行目录中用软链接指向共享 node_modules，并执行 gt-shims.js 生成 bcrypt/libxmljs 兼容包。
cd "$RUN_DIR"
rm -rf node_modules
ln -s "$MODULES_DIR/node_modules" node_modules
node gt-shims.js

# 导出数据库与应用运行参数：监听 0.0.0.0 以便 WSL/宿主网关访问，覆盖 APP_PORT 为 18082。
export MYSQL_HOST=127.0.0.1 MYSQL_PORT=3306 MYSQL_USER="$DB_USER" MYSQL_PASSWORD="$DB_PASS" MYSQL_DATABASE="$DB_NAME"
export APP_PORT="$PORT" APP_LISTEN=0.0.0.0 NODE_ENV=development

# 运行种子脚本：同步模型表结构并创建/更新 admin@example.com 管理员账号（密码 admin123）。
node gt-seed.js

# 结束旧的 DVNA 进程（若存在），等待 1 秒后启动新实例。
pkill -f "node -r ./gt-prepend.js server.js" 2>/dev/null || true
sleep 1
# setsid：脱离当前 wsl bash 会话，否则脚本退出时进程会被回收。
setsid nohup node -r ./gt-prepend.js server.js >/tmp/dvna.log 2>&1 < /dev/null &
sleep 4

# 探活登录页面，输出 HTTP 状态码。
curl -s -o /dev/null -w "dvna http %{http_code}\n" "http://127.0.0.1:$PORT/login"

# SQL 注入端点要求已登录会话。保存登录 Cookie，供控制台和 CLI 发送
# 认证后的基线请求与重放请求。
COOKIE_JAR=/tmp/dvna-cookie.txt
rm -f "$COOKIE_JAR"
curl -s -o /dev/null -c "$COOKIE_JAR" -b "$COOKIE_JAR" \
    -X POST "http://127.0.0.1:$PORT/login" \
    -d "username=admin@example.com&password=admin123"
SESSION=$(awk '$6=="connect.sid"{print $7}' "$COOKIE_JAR" | tail -1)
if [ -n "$SESSION" ]; then
    printf '{"headers": {"Cookie": "connect.sid=%s"}}\n' "$SESSION" \
        > "$ROOT/labs/dvna/session.json"
    echo "session cookie saved"
else
    echo "warning: could not capture session cookie" >&2
fi

echo "log tail:"
tail -n 6 /tmp/dvna.log
