#!/usr/bin/env bash
# Native (no-Docker) OWASP Juice Shop in WSL with per-request SQL truth logging.
#   wsl -d DockerEngine -e bash /mnt/c/.../scripts/setup-juice-shop-native.sh
#
# Uses the official Linux release bundle (v17.3.0, Node 18) only for its
# node_modules; the app source itself is kept in labs/juice-shop/app and synced
# to /opt/artex-labs/juice-shop on start.
set -euo pipefail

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

[ -f "$PREPEND" ] || { echo "missing $PREPEND" >&2; exit 1; }

# The release's native modules (libxmljs, sqlite3) are compiled for the
# official Node 18 ABI (108). Ubuntu's node package here reports a different
# ABI, so use an official Node 18 binary installed under /opt.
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

# App source lives in the repo; node_modules comes from an existing runtime or
# the official Linux release bundle (native modules are compiled for Node 18).
SRC="$ROOT/labs/juice-shop/app"
[ -f "$SRC/build/app.js" ] || { echo "missing $SRC/build/app.js" >&2; exit 1; }
RELEASE_DIR="$RELEASE_ROOT/juice-shop_${VERSION}"

# Run from the WSL ext4 disk; /mnt/c 9p cannot host node_modules reliably.
mkdir -p "$RUN_DIR"
if [ ! -d "$RUN_DIR/node_modules" ] && [ ! -d "$RELEASE_DIR/node_modules" ]; then
  mkdir -p "$DOWNLOAD_DIR" "$RELEASE_ROOT"
  if [ ! -f "$TARBALL" ]; then
    echo "downloading Juice Shop ${VERSION} release bundle..."
    curl -L --retry 3 -m 600 -o "$TARBALL" "$RELEASE_URL"
  fi
  tar xzf "$TARBALL" -C "$RELEASE_ROOT"
fi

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
DB_FILE="$RUN_DIR/data/juiceshop.sqlite"
if [ "${JUICE_SHOP_RESET:-0}" = "1" ]; then
  rm -f "$DB_FILE" "$DB_FILE-journal" "$DB_FILE-wal" "$DB_FILE-shm"
fi
if [ ! -f "$DB_FILE" ]; then
  JUICE_SHOP_RESET=1
else
  JUICE_SHOP_RESET=0
fi

mkdir -p "$LOG_DIR"
touch "$LOG"
chmod 666 "$LOG" 2>/dev/null || true
: > "$LOG"

# --- start the app (PORT is read directly by build/server.js) ---
pkill -f '[g]t-prepend.js build/app.js' 2>/dev/null || true
sleep 1
cd "$RUN_DIR"
export PORT="$PORT" GT_SQL_LOG="$LOG" NODE_ENV=production JUICE_SHOP_RESET
# setsid: detach from the wsl bash session, otherwise the process is reaped
# when this script exits.
setsid nohup "$NODE_BIN" -r ./gt-prepend.js build/app.js >/tmp/juice-shop.log 2>&1 < /dev/null &

for _ in $(seq 1 90); do
  code="$(curl -s -o /dev/null -m 2 -w '%{http_code}' "http://127.0.0.1:$PORT/rest/products/search?q=apple" || true)"
  [ "$code" = "200" ] && break
  sleep 1
done
code="$(curl -s -o /dev/null -m 3 -w '%{http_code}' "http://127.0.0.1:$PORT/rest/products/search?q=apple" || true)"
echo "juice-shop http $code on port $PORT"
if [ "$code" != "200" ]; then
  echo "juice-shop did not become ready; log tail:" >&2
  tail -n 40 /tmp/juice-shop.log >&2 || true
  exit 1
fi

echo "sql truth log: $LOG"
tail -n 6 /tmp/juice-shop.log
