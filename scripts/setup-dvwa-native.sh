#!/usr/bin/env bash
# Native (no-Docker) DVWA on the shared MariaDB, with request-level ground truth.
#   wsl -d DockerEngine -e bash /mnt/c/.../scripts/setup-dvwa-native.sh [low|medium|high]
#
# DVWA's image on Docker Hub is dead and the layer download is throttled here, so
# the source runs directly under php-cli's built-in server.
set -euo pipefail

ROOT=/mnt/c/Users/admin/Desktop/artex-advloop
APP="$ROOT/labs/dvwa/app"
PORT="${DVWA_PORT:-18081}"
LEVEL="${1:-low}"
DB_NAME=dvwa
DB_USER=dvwa
DB_PASS='p@ssw0rd'

[ -f "$APP/setup.php" ] || { echo "missing $APP/setup.php" >&2; exit 1; }

# --- shared MariaDB ---
service mariadb start >/dev/null 2>&1 || true
for _ in $(seq 1 20); do mysqladmin ping >/dev/null 2>&1 && break; sleep 1; done

# setup.php drops and recreates the database, so the account needs global rights.
mysql -uroot <<SQL
CREATE USER IF NOT EXISTS '$DB_USER'@'127.0.0.1' IDENTIFIED BY '$DB_PASS';
CREATE USER IF NOT EXISTS '$DB_USER'@'localhost' IDENTIFIED BY '$DB_PASS';
GRANT ALL PRIVILEGES ON *.* TO '$DB_USER'@'127.0.0.1';
GRANT ALL PRIVILEGES ON *.* TO '$DB_USER'@'localhost';
FLUSH PRIVILEGES;
SQL

# --- config ---
if [ ! -f "$APP/config/config.inc.php" ]; then
    sed -e "s|getenv('DB_SERVER') ?: '127.0.0.1'|'127.0.0.1'|" \
        -e "s|getenv('DB_DATABASE') ?: 'dvwa'|'$DB_NAME'|" \
        -e "s|getenv('DB_USER') ?: 'dvwa'|'$DB_USER'|" \
        -e "s|getenv('DB_PASSWORD') ?: 'p@ssw0rd'|'$DB_PASS'|" \
        -e "s|getenv('DEFAULT_SECURITY_LEVEL') ?: 'impossible'|'$LEVEL'|" \
        "$APP/config/config.inc.php.dist" > "$APP/config/config.inc.php"
fi

# --- ground-truth instrumentation (one place: dvwaDatabaseConnect) ---
python3 - "$APP/dvwa/includes/dvwaPage.inc.php" <<'PY'
import sys

path = sys.argv[1]
src = open(path, encoding="utf-8").read()
marker = "/* gt-marker */"

if marker not in src:
    anchor = "\t\t// MySQL PDO Prepared Statements (for impossible levels)"
    if anchor not in src:
        raise SystemExit("anchor not found in dvwaDatabaseConnect")
    injected = (
        "\t\t// " + marker + "\n"
        "\t\tif (!empty($_SERVER['HTTP_X_GT_REQUEST_ID'])) {\n"
        "\t\t\t$__gt = mysqli_real_escape_string($GLOBALS['___mysqli_ston'],\n"
        "\t\t\t\tpreg_replace('/[^A-Za-z0-9._-]/', '', $_SERVER['HTTP_X_GT_REQUEST_ID']));\n"
        "\t\t\t@mysqli_query($GLOBALS['___mysqli_ston'], \"SET @gt_req='\" . $__gt . \"'\");\n"
        "\t\t}\n"
        + anchor
    )
    src = src.replace(anchor, injected, 1)
    open(path, "w", encoding="utf-8").write(src)
    print("[gt] instrumented dvwaDatabaseConnect")
else:
    print("[gt] already instrumented")
PY

# --- serve ---
# Bracketed pattern: a plain pattern would also match this script's own
# command line and kill the shell.
pkill -f "[p]hp -S 0.0.0.0:$PORT" 2>/dev/null || true
sleep 1
cd "$APP"
PHP_CLI_SERVER_WORKERS=4 setsid nohup php -S 0.0.0.0:"$PORT" -t "$APP" >/tmp/dvwa.log 2>&1 < /dev/null &
sleep 2

BASE="http://127.0.0.1:$PORT"
JAR=/tmp/dvwa-cookie.txt
rm -f "$JAR"

# DVWA renders token attributes with either quote style depending on the page.
token() {
    sed -nE "s/.*name=[\"']user_token[\"'] value=[\"']([A-Za-z0-9]+)[\"'].*/\1/p" | head -1
}

# --- create database via setup.php ---
T=$(curl -s -c "$JAR" -b "$JAR" "$BASE/setup.php" | token)
if [ -z "$T" ]; then
    echo "could not read setup token" >&2
    tail -5 /tmp/dvwa.log
    exit 1
fi
curl -s -o /dev/null -c "$JAR" -b "$JAR" -X POST "$BASE/setup.php" \
    -d "create_db=Create / Reset Database&user_token=$T"

# --- login ---
T=$(curl -s -c "$JAR" -b "$JAR" "$BASE/login.php" | token)
curl -s -o /dev/null -c "$JAR" -b "$JAR" -X POST "$BASE/login.php" \
    -d "username=admin&password=password&Login=Login&user_token=$T"

# --- security level ---
curl -s -o /dev/null -c "$JAR" -b "$JAR" "$BASE/security.php" -d "security=$LEVEL&seclev_submit=Submit"

SID=$(awk '$6=="PHPSESSID"{print $7}' "$JAR" | tail -1)
if [ -z "$SID" ]; then
    echo "login failed: no PHPSESSID" >&2
    exit 1
fi
# One session file per security level: each level is a separate dataset, and a
# medium run must not clobber the low run's credentials.
printf '{"headers": {"Cookie": "PHPSESSID=%s; security=%s"}}\n' "$SID" "$LEVEL" \
    > "$ROOT/labs/dvwa/session-$LEVEL.json"

# --- verify ---
curl -s -o /dev/null -w "dvwa http %{http_code}\n" \
    -H "Cookie: PHPSESSID=$SID; security=$LEVEL" \
    "$BASE/vulnerabilities/sqli/?id=1&Submit=Submit"
echo "security=$LEVEL session saved"
tail -n 3 /tmp/dvwa.log
