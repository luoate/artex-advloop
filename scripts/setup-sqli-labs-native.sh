#!/usr/bin/env bash
# Native (no-Docker) SQLi-Labs with ground-truth logging, for WSL.
#   wsl -d DockerEngine -e bash /mnt/c/.../scripts/setup-sqli-labs-native.sh
#
# Prereqs: php-cli php-mysql mariadb-server, and SQLi-Labs source at
# labs/sqli-labs/app (see labs/README.md).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP="$ROOT/labs/sqli-labs/app"
GT_DIR="$ROOT/labs/sqli-labs/gt"
LOG="$GT_DIR/general.log"
PREPEND="$ROOT/labs/sqli-labs/gt-prepend.php"
PORT="${PORT:-18080}"

[ -d "$APP/Less-1" ] || { echo "missing $APP/Less-1" >&2; exit 1; }
mkdir -p "$GT_DIR"

# --- PHP: auto_prepend shim (mysql_* compat + request tagging) ---
PHP_INI_DIR="$(php -r 'echo PHP_CONFIG_FILE_SCAN_DIR;')"
cat > "$PHP_INI_DIR/99-gt.ini" <<EOF
auto_prepend_file = $PREPEND
mysqli.default_host = localhost
mysqli.default_user = root
mysqli.default_pw =
EOF

# --- MariaDB: general log into the shared folder ---
cat > /etc/mysql/mariadb.conf.d/99-gt.cnf <<EOF
[mysqld]
general_log = 1
general_log_file = $LOG
log_output = FILE
bind-address = 127.0.0.1
skip-name-resolve
EOF

chmod 777 "$GT_DIR" 2>/dev/null || true
touch "$LOG" && chmod 666 "$LOG"
chown mysql:mysql "$LOG" 2>/dev/null || true

service mariadb restart
for _ in $(seq 1 20); do mysqladmin ping >/dev/null 2>&1 && break; sleep 1; done

mysql -uroot <<'SQL'
CREATE USER IF NOT EXISTS 'root'@'localhost' IDENTIFIED BY '';
GRANT ALL PRIVILEGES ON *.* TO 'root'@'localhost' WITH GRANT OPTION;
FLUSH PRIVILEGES;
SQL

# --- Seed the lab databases (idempotent unless an explicit reset was requested) ---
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
if ! mysql -uroot -N -e "SELECT 1 FROM challenges.users LIMIT 1" >/dev/null 2>&1; then
    php "$APP/sql-connections/setup-db-challenge.php" >/dev/null 2>&1 || true
fi

COUNT=$(mysql -uroot -N -e "SELECT COUNT(*) FROM security.users" 2>/dev/null || echo 0)
echo "security.users rows: $COUNT"
echo "general log: $LOG"

# --- Serve the lab ---
pkill -f "php -S 0.0.0.0:$PORT" 2>/dev/null || true
sleep 1
cd "$APP"
PHP_CLI_SERVER_WORKERS=4 nohup php -S 0.0.0.0:"$PORT" -t "$APP" >/tmp/php-labs.log 2>&1 &
sleep 2
curl -s -o /dev/null -w "lab http %{http_code}\n" "http://127.0.0.1:$PORT/Less-1/?id=1"
echo "log tail:"
tail -n 5 "$LOG" 2>/dev/null || true
