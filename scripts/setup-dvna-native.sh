#!/usr/bin/env bash
# Native (no-Docker) DVNA on the shared MariaDB, with request-level ground truth.
#   wsl -d DockerEngine -e bash /mnt/c/.../scripts/setup-dvna-native.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP="$ROOT/labs/dvna/app"
PORT="${DVNA_PORT:-18082}"
DB_NAME=dvna
DB_USER=dvna
DB_PASS=dvna

[ -f "$APP/server.js" ] || { echo "missing $APP/server.js" >&2; exit 1; }

# --- shared MariaDB (general_log already configured by the SQLi-Labs setup) ---
service mariadb start >/dev/null 2>&1 || true
for _ in $(seq 1 20); do mysqladmin ping >/dev/null 2>&1 && break; sleep 1; done

if [ "${DVNA_RESET:-0}" = "1" ]; then
    mysql -uroot -e "DROP DATABASE IF EXISTS \`$DB_NAME\`;"
fi

mysql -uroot <<SQL
CREATE DATABASE IF NOT EXISTS \`$DB_NAME\` CHARACTER SET utf8mb4;
CREATE USER IF NOT EXISTS '$DB_USER'@'127.0.0.1' IDENTIFIED BY '$DB_PASS';
CREATE USER IF NOT EXISTS '$DB_USER'@'localhost' IDENTIFIED BY '$DB_PASS';
GRANT ALL PRIVILEGES ON \`$DB_NAME\`.* TO '$DB_USER'@'127.0.0.1';
GRANT ALL PRIVILEGES ON \`$DB_NAME\`.* TO '$DB_USER'@'localhost';
FLUSH PRIVILEGES;
SQL

# --- run from the WSL ext4 disk ---
# The app is copied off /mnt/c: npm truncates large files on 9p and the
# node_modules tree there could not even be removed while in use.
RUN_DIR=/opt/artex-labs/dvna-app
mkdir -p "$RUN_DIR"
rsync -a --delete --exclude node_modules --exclude '*.log' "$APP/" "$RUN_DIR/"
cp -f "$ROOT/labs/dvna/gt-shims.js" "$RUN_DIR/gt-shims.js"
cp -f "$ROOT/labs/dvna/gt-prepend.js" "$RUN_DIR/gt-prepend.js"
cp -f "$ROOT/labs/dvna/gt-seed.js" "$RUN_DIR/gt-seed.js"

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

cd "$RUN_DIR"
rm -rf node_modules
ln -s "$MODULES_DIR/node_modules" node_modules
node gt-shims.js

export MYSQL_HOST=127.0.0.1 MYSQL_PORT=3306 MYSQL_USER="$DB_USER" MYSQL_PASSWORD="$DB_PASS" MYSQL_DATABASE="$DB_NAME"
export APP_PORT="$PORT" APP_LISTEN=0.0.0.0 NODE_ENV=development

node gt-seed.js

pkill -f "node -r ./gt-prepend.js server.js" 2>/dev/null || true
sleep 1
# setsid: detach from the wsl bash session, otherwise the process is reaped
# when this script exits.
setsid nohup node -r ./gt-prepend.js server.js >/tmp/dvna.log 2>&1 < /dev/null &
sleep 4

curl -s -o /dev/null -w "dvna http %{http_code}\n" "http://127.0.0.1:$PORT/login"

# The SQLi endpoint requires a logged-in session. Save the cookie so the
# console and the CLI can send authenticated baselines and replays.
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
