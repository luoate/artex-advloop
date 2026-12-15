#!/usr/bin/env bash
# Native (no-Docker) bWAPP on the shared MariaDB, with request-level ground truth.
#   wsl -d DockerEngine -e bash /mnt/c/.../scripts/setup-bwapp-native.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP="$ROOT/labs/bwapp/app"
PORT="${BWAPP_PORT:-18084}"
DB_NAME=bWAPP
DB_USER=bwapp
DB_PASS=bwapp
PREPEND="$ROOT/labs/bwapp/gt-prepend.php"

[ -f "$APP/login.php" ] || { echo "missing $APP/login.php" >&2; exit 1; }
[ -f "$PREPEND" ] || { echo "missing $PREPEND" >&2; exit 1; }

# --- shared MariaDB (general_log is configured by the SQLi-Labs setup) ---
service mariadb start >/dev/null 2>&1 || true
for _ in $(seq 1 20); do mysqladmin ping >/dev/null 2>&1 && break; sleep 1; done

mysql -uroot <<SQL
CREATE USER IF NOT EXISTS '$DB_USER'@'127.0.0.1' IDENTIFIED BY '$DB_PASS';
CREATE USER IF NOT EXISTS '$DB_USER'@'localhost' IDENTIFIED BY '$DB_PASS';
GRANT ALL PRIVILEGES ON *.* TO '$DB_USER'@'127.0.0.1';
GRANT ALL PRIVILEGES ON *.* TO '$DB_USER'@'localhost';
FLUSH PRIVILEGES;
SQL

if [ "${BWAPP_RESET:-0}" = "1" ]; then
    mysql -uroot -e "DROP DATABASE IF EXISTS \`$DB_NAME\`;"
fi

# --- serve; reuse a healthy instance so session refreshes don't duplicate it ---
BASE="http://127.0.0.1:$PORT"
if ! curl -fsS --max-time 2 "$BASE/login.php" >/dev/null 2>&1; then
    pkill -f "[p]hp -S 0.0.0.0:$PORT" 2>/dev/null || true
    sleep 1
    cd "$APP"
    # -d auto_prepend_file: the shared mysql_* shim also tags the SQL session
    # with the gateway request id (same mechanism as SQLi-Labs).
    PHP_CLI_SERVER_WORKERS=4 setsid nohup php -d auto_prepend_file="$PREPEND" \
        -S 0.0.0.0:"$PORT" -t "$APP" >/tmp/bwapp.log 2>&1 < /dev/null &
    sleep 2
else
    echo "[http] existing bWAPP service kept"
fi

# --- install database on first run ---
DB_READY=$(mysql -Nse "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='$DB_NAME' AND table_name='users'" 2>/dev/null || echo 0)
if [ "$DB_READY" != "1" ]; then
    curl -s "$BASE/install.php?install=yes" | grep -o "bWAPP has been installed successfully!\|already exists" | head -1 || true
else
    echo "[db] existing bWAPP database kept"
fi

# --- login (bee/bug, low security level 0) ---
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
printf '{"headers": {"Cookie": "PHPSESSID=%s; security_level=0"}}\n' "$SID" \
    > "$ROOT/labs/bwapp/session.json"

# --- verify ---
curl -s -o /tmp/bwapp-check.html -w "bwapp http %{http_code}\n" \
    -H "Cookie: PHPSESSID=$SID; security_level=0" \
    "$BASE/sqli_1.php?title=Iron&action=search"
grep -q "Iron Man" /tmp/bwapp-check.html && echo "sqli_1 query ok"
echo "log tail:"
tail -n 4 /tmp/bwapp.log
