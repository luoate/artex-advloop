#!/usr/bin/env bash
# ============================================================================
# 在 WSL 中原生运行 OWASP Vulnado（Spring Boot + PostgreSQL），并记录请求级真值
# ----------------------------------------------------------------------------
# 用途：
#   在 WSL 发行版 DockerEngine 中直接安装/使用 JDK 11、Maven、PostgreSQL 16，
#   将 labs/vulnado/app 构建为 Spring Boot jar，配置 PostgreSQL
#   log_statement='all' 把全部 SQL 语句写入 labs/vulnado/gt/postgres.log，
#   然后以后台 Java 进程运行 Vulnado（端口 18085，对应检测网关 8085）。
#   日志行前缀包含会话/应用信息，配合应用侧请求标记实现请求级 SQL 真值。
#
# 用法：
#   wsl -d DockerEngine -e bash /mnt/c/.../scripts/setup-vulnado-native.sh
#
# 环境变量：
#   VULNADO_PORT   应用监听端口，默认 18085；
#   VULNADO_RESET  传给应用（默认 0）：设为 1 时应用启动会重置/恢复种子数据。
#   数据库常量：DB_NAME=DB_USER=DB_PASS=vulnado。
#   运行期导出：PGHOST=127.0.0.1:5432、PGDATABASE、PGUSER、PGPASSWORD、SERVER_PORT、VULNADO_RESET。
#
# 依赖与前置条件：
#   - WSL 内具备 root/sudo 权限；若缺少 java/mvn/psql，脚本会通过 apt-get 安装
#     openjdk-11-jdk、maven、postgresql（需要网络与可用 apt 源）；
#   - labs/vulnado/app/pom.xml 存在；
#   - Python/辅助组件不使用 Docker。
#
# 副作用：
#   - 可能通过 apt 安装软件包；
#   - 写入 /etc/postgresql/<ver>/main/conf.d/99-gt.conf 并重启 PostgreSQL；
#   - 创建/更新角色 vulnado 与数据库 vulnado；
#   - 将源码 rsync 到 /opt/artex-labs/vulnado-build 并执行 Maven 构建；
#   - 结束后台旧 Vulnado 进程并启动新 jar（日志 /tmp/vulnado.log）。
# ============================================================================
set -euo pipefail

# 项目根目录、应用源码目录、端口、真值日志目录与构建产物路径。
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP="$ROOT/labs/vulnado/app"
PORT="${VULNADO_PORT:-18085}"
GT_DIR="$ROOT/labs/vulnado/gt"
LOG="$GT_DIR/postgres.log"
# 构建在 WSL ext4 上进行，避免 /mnt/c 9p 上 Maven/target 写入问题；jar 名由 pom.xml 决定。
BUILD_DIR=/opt/artex-labs/vulnado-build
JAR="$BUILD_DIR/target/vulnado-0.0.1-SNAPSHOT.jar"
DB_NAME=vulnado
DB_USER=vulnado
DB_PASS=vulnado

# 前置检查：Maven 工程描述文件必须存在。
[ -f "$APP/pom.xml" ] || { echo "missing $APP/pom.xml" >&2; exit 1; }

# --- 工具链：JDK 11 + Maven + PostgreSQL 16 ---
# 若任一命令缺失则使用 apt-get 非交互安装；DEBIAN_FRONTEND=noninteractive 避免安装过程弹窗。
# apt 输出只保留尾部若干行，避免日志刷屏；apt update 失败不终止（|| true），让后续安装给出明确错误。
if ! command -v java >/dev/null 2>&1 || ! command -v mvn >/dev/null 2>&1 || ! command -v psql >/dev/null 2>&1; then
  echo "installing openjdk-11-jdk maven postgresql..."
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq 2>&1 | tail -2 || true
  apt-get install -y -qq openjdk-11-jdk maven postgresql 2>&1 | tail -3
fi
# 取已安装的最高版本 PostgreSQL 目录名（如 16），后续配置路径依赖它。
PG_VERSION="$(ls /usr/lib/postgresql | sort -V | tail -1)"
[ -n "$PG_VERSION" ] || { echo "postgresql server not found" >&2; exit 1; }

# --- PostgreSQL 真值日志 + 数据库/角色 ---
# 准备日志目录并放开权限（PostgreSQL 与宿主侧读取）；写入 conf.d 配置：
# - logging_collector=on 将 stderr 日志收集到 GT_DIR/postgres.log；
# - log_statement='all' 记录所有 SQL（包括简单查询/绑定参数），用于与网关请求关联；
# - log_line_prefix 包含时间、进程号、应用名，便于解析；关闭轮转以避免日志文件被切走。
mkdir -p "$GT_DIR"
chmod 777 "$GT_DIR" 2>/dev/null || true
cat > "/etc/postgresql/$PG_VERSION/main/conf.d/99-gt.conf" <<CONF
log_destination = 'stderr'
logging_collector = on
log_directory = '$GT_DIR'
log_filename = 'postgres.log'
log_truncate_on_rotation = on
log_rotation_age = 0
log_rotation_size = 0
log_line_prefix = '%m [%p] %a '
log_statement = 'all'
CONF
# 重启 PostgreSQL 并等待最多 20 次（每次 0.5 秒）直到 pg_isready；随后确保日志可读并触发日志轮转。
service postgresql restart >/dev/null 2>&1
for _ in $(seq 1 20); do su postgres -c "pg_isready -q" >/dev/null 2>&1 && break; sleep 0.5; done
touch "$LOG" && chmod 666 "$LOG" 2>/dev/null || true
su postgres -c "psql -tAc \"SELECT pg_rotate_logfile()\"" >/dev/null || true

# 通过 DO 块幂等创建/更新 vulnado 登录角色；再在数据库不存在时用 createdb 创建并由该角色拥有。
cat > /tmp/vulnado-role.sql <<SQL
DO \$\$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='$DB_USER') THEN
    CREATE ROLE $DB_USER LOGIN PASSWORD '$DB_PASS';
  ELSE
    ALTER ROLE $DB_USER WITH LOGIN PASSWORD '$DB_PASS';
  END IF;
END \$\$;
SQL
su postgres -c "psql -v ON_ERROR_STOP=1 -f /tmp/vulnado-role.sql" >/dev/null
if ! su postgres -c "psql -tAc \"SELECT 1 FROM pg_database WHERE datname='$DB_NAME'\"" | grep -q 1; then
  su postgres -c "createdb -O $DB_USER $DB_NAME"
fi

# --- 从仓库源码构建到 WSL ext4（target/ 不入库）---
# 同步源码（排除 target），当 jar 不存在或 src/pom.xml 比 jar 更新时执行 Maven 打包。
mkdir -p "$BUILD_DIR"
rsync -a --delete --exclude target "$APP/" "$BUILD_DIR/"
if [ ! -f "$JAR" ] || [ -n "$(find "$APP/src" "$APP/pom.xml" -newer "$JAR" -print -quit 2>/dev/null)" ]; then
  echo "building Vulnado..."
  # 构建失败时输出 /tmp/vulnado-build.log 末尾 40 行并以 1 退出。
  if ! (cd "$BUILD_DIR" && mvn -q -DskipTests package >/tmp/vulnado-build.log 2>&1); then
    echo "maven build failed:" >&2
    tail -n 40 /tmp/vulnado-build.log >&2
    exit 1
  fi
fi
[ -f "$JAR" ] || { echo "missing $JAR" >&2; exit 1; }

# --- 启动应用；已有数据会保留，重置启动（VULNADO_RESET=1）则恢复种子数据 ---
# 先结束旧的 jar 进程（方括号避免匹配脚本自身），导出 PostgreSQL 与应用环境变量后后台启动。
pkill -f '[v]ulnado-0.0.1-SNAPSHOT.jar' 2>/dev/null || true
sleep 1
cd "$BUILD_DIR"
export PGHOST=127.0.0.1:5432 PGDATABASE="$DB_NAME" PGUSER="$DB_USER" PGPASSWORD="$DB_PASS" SERVER_PORT="$PORT"
export VULNADO_RESET="${VULNADO_RESET:-0}"
setsid nohup java -jar "$JAR" >/tmp/vulnado.log 2>&1 < /dev/null &
# 最多等待 60 秒探测 /login 端口是否开始响应（只要 HTTP 状态码不是 000 即可，登录页可能返回 200/302）。
BASE="http://127.0.0.1:$PORT"
code=000
for _ in $(seq 1 60); do
  code="$(curl -s -o /dev/null -m 2 -w '%{http_code}' "$BASE/login" || true)"
  [ "$code" != "000" ] && break
  sleep 1
done
echo "vulnado http $code on port $PORT"
if [ "$code" = "000" ]; then
  echo "vulnado did not become ready; log tail:" >&2
  tail -n 40 /tmp/vulnado.log >&2 || true
  exit 1
fi

# --- 验证登录功能：POST 演示账号 rick/!GetSchwifty!，检查响应中包含 token ---
if curl -s -m 10 -H 'Content-Type: application/json' \
    -d '{"username":"rick","password":"!GetSchwifty!"}' "$BASE/login" | grep -q token; then
  echo "vulnado login ok"
else
  echo "warning: login did not return a token" >&2
fi
echo "postgres truth log: $LOG"
tail -n 4 /tmp/vulnado.log
