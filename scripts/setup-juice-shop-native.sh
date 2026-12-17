#!/usr/bin/env bash
# ============================================================================
# 在 WSL 中原生运行 OWASP Juice Shop（不使用 Docker），并记录每个请求的 SQL 真值
# ----------------------------------------------------------------------------
# 用途：
#   以官方 Linux Release 包（v17.3.0，Node 18）提供的 node_modules 为依赖基础，
#   将仓库内的应用源码 labs/juice-shop/app 同步到 WSL ext4 的 /opt/artex-labs/juice-shop，
#   通过 node -r ./gt-prepend.js 预加载真值插桩，把 X-GT-Request-ID 与 Sequelize
#   执行的每条数据 SQL 关联，追加写入 labs/juice-shop/gt/queries.jsonl。
#   相比 SQL 数据库 general log，Juice Shop 使用 SQLite，因此由 JS 层直接记录查询。
#
# 用法：
#   wsl -d DockerEngine -e bash /mnt/c/.../scripts/setup-juice-shop-native.sh
#
# 环境变量：
#   JUICE_SHOP_PORT     监听端口，默认 18083（对应检测网关 8083）；
#   JUICE_SHOP_VERSION  版本号，默认 17.3.0；
#   JUICE_SHOP_NODE     官方 Node 18 可执行文件路径，默认 /opt/artex-labs/node18/bin/node；
#   JUICE_SHOP_NODE_URL Node 18 下载地址（默认 npmmirror 镜像）；
#   JUICE_SHOP_RESET    设为 1 时删除 SQLite 数据库，下次启动重新初始化种子数据。
#   运行期导出：PORT、GT_SQL_LOG、NODE_ENV=production、JUICE_SHOP_RESET。
#
# 依赖与前置条件：
#   - WSL 内已安装 curl、tar（xz 支持）、rsync；
#   - labs/juice-shop/gt-prepend.js 存在，labs/juice-shop/app/build/app.js 已构建；
#   - 首次运行需要网络下载 Node 18 与 release 包（可复用 /opt/artex-labs/downloads 缓存）。
#
# 副作用：
#   - 在 /opt/artex-labs 安装 Node 18、解压 release 包、同步源码与插桩脚本；
#   - 清空 labs/juice-shop/gt/queries.jsonl 并设置权限 666；
#   - 结束旧的 Juice Shop 进程并启动后台新进程（日志 /tmp/juice-shop.log）。
# ============================================================================
set -euo pipefail

# 路径与版本配置；日志目录 gt 位于仓库内便于控制台读取，运行目录与下载缓存位于 WSL ext4 /opt。
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORT="${JUICE_SHOP_PORT:-18083}"
VERSION="${JUICE_SHOP_VERSION:-17.3.0}"
LOG_DIR="$ROOT/labs/juice-shop/gt"
LOG="$LOG_DIR/queries.jsonl"
PREPEND="$ROOT/labs/juice-shop/gt-prepend.js"
NODE_BIN="${JUICE_SHOP_NODE:-/opt/artex-labs/node18/bin/node}"
RUN_DIR=/opt/artex-labs/juice-shop
RELEASE_ROOT=/opt/artex-labs/juice-shop-release
DOWNLOAD_DIR=/opt/artex-labs/downloads
TARBALL="$DOWNLOAD_DIR/juice-shop-${VERSION}_node18_linux_x64.tgz"
RELEASE_URL="https://github.com/juice-shop/juice-shop/releases/download/v${VERSION}/juice-shop-${VERSION}_node18_linux_x64.tgz"

# 前置检查：真值 preload 脚本必须存在。
[ -f "$PREPEND" ] || { echo "missing $PREPEND" >&2; exit 1; }

# Release 包内的原生模块（libxmljs、sqlite3）是按官方 Node 18 ABI（108）编译的。
# Ubuntu 自带的 node 包 ABI 可能不同，因此使用安装在 /opt 下的官方 Node 18 二进制。
# 若目标 Node 不存在，则从 npmmirror 下载 Node 18.20.4 Linux x64 压缩包并解压到 /opt/artex-labs/node18。
if [ ! -x "$NODE_BIN" ]; then
  mkdir -p /opt/artex-labs
  NODE_URL="${JUICE_SHOP_NODE_URL:-https://npmmirror.com/mirrors/node/v18.20.4/node-v18.20.4-linux-x64.tar.xz}"
  echo "installing Node 18 runtime from $NODE_URL..."
  curl -sS -L --retry 3 -m 300 -o /opt/artex-labs/node18.tar.xz "$NODE_URL"
  rm -rf /opt/artex-labs/node18 /opt/artex-labs/node18tmp
  mkdir -p /opt/artex-labs/node18tmp
  tar xJf /opt/artex-labs/node18.tar.xz -C /opt/artex-labs/node18tmp --strip-components=1
  mv /opt/artex-labs/node18tmp /opt/artex-labs/node18
  rm -f /opt/artex-labs/node18.tar.xz
fi

# 应用源码位于仓库内；node_modules 来自已有运行目录或官方 Linux release 包
# （原生模块针对 Node 18 编译）。
SRC="$ROOT/labs/juice-shop/app"
[ -f "$SRC/build/app.js" ] || { echo "missing $SRC/build/app.js" >&2; exit 1; }
RELEASE_DIR="$RELEASE_ROOT/juice-shop_${VERSION}"

# 从 WSL ext4 磁盘运行；/mnt/c 的 9p 文件系统无法可靠承载 node_modules。
# 若运行目录和 release 目录都没有 node_modules，则准备下载 release 压缩包（已有缓存则直接复用）并解压。
mkdir -p "$RUN_DIR"
if [ ! -d "$RUN_DIR/node_modules" ] && [ ! -d "$RELEASE_DIR/node_modules" ]; then
  mkdir -p "$DOWNLOAD_DIR" "$RELEASE_ROOT"
  if [ ! -f "$TARBALL" ]; then
    echo "downloading Juice Shop ${VERSION} release bundle..."
    curl -L --retry 3 -m 600 -o "$TARBALL" "$RELEASE_URL"
  fi
  tar xzf "$TARBALL" -C "$RELEASE_ROOT"
fi

# 同步应用源码到运行目录（删除多余文件、排除 node_modules 与 gt-prepend.js），
# 再复用 release 中的 node_modules（软链接），最后覆盖复制最新 gt-prepend.js。
echo "syncing Juice Shop source into $RUN_DIR..."
rsync -a --delete --exclude node_modules --exclude gt-prepend.js "$SRC/" "$RUN_DIR/"
if [ ! -e "$RUN_DIR/node_modules" ]; then
  if [ -d "$RELEASE_DIR/node_modules" ]; then
    ln -s "$RELEASE_DIR/node_modules" "$RUN_DIR/node_modules"
  else
    echo "missing node_modules in $RUN_DIR and $RELEASE_DIR" >&2
    exit 1
  fi
fi
cp -f "$PREPEND" "$RUN_DIR/gt-prepend.js"
# SQLite 数据库位于运行目录 data/juiceshop.sqlite；JUICE_SHOP_RESET=1 或数据库不存在时标记重置，
# 让应用启动时按 reset 逻辑重新初始化数据库。
DB_FILE="$RUN_DIR/data/juiceshop.sqlite"
if [ "${JUICE_SHOP_RESET:-0}" = "1" ]; then
  rm -f "$DB_FILE" "$DB_FILE-journal" "$DB_FILE-wal" "$DB_FILE-shm"
fi
if [ ! -f "$DB_FILE" ]; then
  JUICE_SHOP_RESET=1
else
  JUICE_SHOP_RESET=0
fi

# 准备真值 SQL 日志文件：创建目录、touch 后放开写权限，并清空历史内容（每次启动重新记录）。
mkdir -p "$LOG_DIR"
touch "$LOG"
chmod 666 "$LOG" 2>/dev/null || true
: > "$LOG"

# --- 启动应用（PORT 由 build/server.js 直接读取）---
# 先停止旧的 Juice Shop 进程（方括号避免匹配脚本自身），再导出运行环境变量并后台启动。
pkill -f '[g]t-prepend.js build/app.js' 2>/dev/null || true
sleep 1
cd "$RUN_DIR"
export PORT="$PORT" GT_SQL_LOG="$LOG" NODE_ENV=production JUICE_SHOP_RESET
# setsid：脱离当前 wsl bash 会话，否则进程会在脚本退出时被回收。
setsid nohup "$NODE_BIN" -r ./gt-prepend.js build/app.js >/tmp/juice-shop.log 2>&1 < /dev/null &

# 最多等待 90 秒，轮询商品搜索接口直到返回 HTTP 200。
for _ in $(seq 1 90); do
  code="$(curl -s -o /dev/null -m 2 -w '%{http_code}' "http://127.0.0.1:$PORT/rest/products/search?q=apple" || true)"
  [ "$code" = "200" ] && break
  sleep 1
done
# 最终探测一次；非 200 时输出应用日志尾部并以 1 退出。
code="$(curl -s -o /dev/null -m 3 -w '%{http_code}' "http://127.0.0.1:$PORT/rest/products/search?q=apple" || true)"
echo "juice-shop http $code on port $PORT"
if [ "$code" != "200" ]; then
  echo "juice-shop did not become ready; log tail:" >&2
  tail -n 40 /tmp/juice-shop.log >&2 || true
  exit 1
fi

echo "sql truth log: $LOG"
tail -n 6 /tmp/juice-shop.log
