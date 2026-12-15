#!/usr/bin/env bash
# Native (no-Docker) DVWA on the shared MariaDB, with request-level ground truth.
#   wsl -d DockerEngine -e bash /mnt/c/.../scripts/setup-dvwa-native.sh [all|low|medium|high]
#
# DVWA's image on Docker Hub is dead and the layer download is throttled here, so
# the source runs directly under php-cli's built-in server.
set -euo pipefail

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
        -e "s|getenv('DEFAULT_SECURITY_LEVEL') ?: 'impossible'|'$DEFAULT_LEVEL'|" \
        "$APP/config/config.inc.php.dist" > "$APP/config/config.inc.php"
fi

# --- ground-truth instrumentation (one place: dvwaDatabaseConnect) ---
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

# High difficulty submits the injection to a session-setting page; attribute
# the SQL from the subsequent SQLi page back to that original gateway request.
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

# --- serve; reuse a healthy instance so session refreshes don't duplicate it ---
BASE="http://127.0.0.1:$PORT"
if ! curl -fsS --max-time 2 "$BASE/login.php" >/dev/null 2>&1; then
    # Bracketed pattern: a plain pattern would also match this script's own
    # command line and kill the shell.
    pkill -f "[p]hp -S 0.0.0.0:$PORT" 2>/dev/null || true
    sleep 1
    cd "$APP"
    PHP_CLI_SERVER_WORKERS=4 setsid nohup php -S 0.0.0.0:"$PORT" -t "$APP" >/tmp/dvwa.log 2>&1 < /dev/null &
    sleep 2
else
    echo "[http] existing DVWA service kept"
fi

JAR=/tmp/dvwa-cookie.txt
rm -f "$JAR"

# DVWA renders token attributes with either quote style depending on the page.
token() {
    sed -nE "s/.*name=[\"']user_token[\"'] value=[\"']([A-Za-z0-9]+)[\"'].*/\1/p" | head -1
}

# --- create the database only on first run; repeated starts preserve lab data ---
if [ "${DVWA_RESET:-0}" = "1" ]; then
    mysql -uroot -e "DROP DATABASE IF EXISTS \`$DB_NAME\`;"
fi
DB_READY=$(mysql -Nse "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='$DB_NAME' AND table_name='users'" 2>/dev/null || echo 0)
if [ "$DB_READY" != "1" ]; then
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

# --- login ---
T=$(curl -s -c "$JAR" -b "$JAR" "$BASE/login.php" | token)
curl -s -o /dev/null -c "$JAR" -b "$JAR" -X POST "$BASE/login.php" \
    -d "username=admin&password=password&Login=Login&user_token=$T"

SID=$(awk '$6=="PHPSESSID"{print $7}' "$JAR" | tail -1)
if [ -z "$SID" ]; then
    echo "login failed: no PHPSESSID" >&2
    exit 1
fi
# Each level is selected by its DVWA security cookie. Keep one canonical
# target/service while allowing campaigns of different levels to coexist.
if [ "$LEVEL" = "all" ]; then
    LEVELS="low medium high"
else
    LEVELS="$LEVEL"
fi
for level in $LEVELS; do
    printf '{"headers": {"Cookie": "PHPSESSID=%s; security=%s"}}\n' "$SID" "$level" \
        > "$ROOT/labs/dvwa/session-$level.json"
done

# --- verify ---
curl -s -o /dev/null -w "dvwa http %{http_code}\n" \
    -H "Cookie: PHPSESSID=$SID; security=$DEFAULT_LEVEL" \
    "$BASE/vulnerabilities/sqli/?id=1&Submit=Submit"
echo "DVWA sessions saved for: $LEVELS"
tail -n 3 /tmp/dvwa.log
