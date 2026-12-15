#!/usr/bin/env bash
# Native (no-Docker) OWASP Vulnado (Spring Boot + PostgreSQL), with per-request
# ground truth from PostgreSQL log_statement='all'.
#   wsl -d DockerEngine -e bash /mnt/c/.../scripts/setup-vulnado-native.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP="$ROOT/labs/vulnado/app"
PORT="${VULNADO_PORT:-18085}"
GT_DIR="$ROOT/labs/vulnado/gt"
LOG="$GT_DIR/postgres.log"
BUILD_DIR=/opt/artex-labs/vulnado-build
JAR="$BUILD_DIR/target/vulnado-0.0.1-SNAPSHOT.jar"
DB_NAME=vulnado
DB_USER=vulnado
DB_PASS=vulnado

[ -f "$APP/pom.xml" ] || { echo "missing $APP/pom.xml" >&2; exit 1; }

# --- toolchain: JDK 11 + Maven + PostgreSQL 16 ---
if ! command -v java >/dev/null 2>&1 || ! command -v mvn >/dev/null 2>&1 || ! command -v psql >/dev/null 2>&1; then
  echo "installing openjdk-11-jdk maven postgresql..."
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq 2>&1 | tail -2 || true
  apt-get install -y -qq openjdk-11-jdk maven postgresql 2>&1 | tail -3
fi
PG_VERSION="$(ls /usr/lib/postgresql | sort -V | tail -1)"
[ -n "$PG_VERSION" ] || { echo "postgresql server not found" >&2; exit 1; }

# --- PostgreSQL truth logging + database/role ---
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
service postgresql restart >/dev/null 2>&1
for _ in $(seq 1 20); do su postgres -c "pg_isready -q" >/dev/null 2>&1 && break; sleep 0.5; done
touch "$LOG" && chmod 666 "$LOG" 2>/dev/null || true
su postgres -c "psql -tAc \"SELECT pg_rotate_logfile()\"" >/dev/null || true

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

# --- build from repo source into WSL ext4 (target/ is not committed) ---
mkdir -p "$BUILD_DIR"
rsync -a --delete --exclude target "$APP/" "$BUILD_DIR/"
if [ ! -f "$JAR" ] || [ -n "$(find "$APP/src" "$APP/pom.xml" -newer "$JAR" -print -quit 2>/dev/null)" ]; then
  echo "building Vulnado..."
  if ! (cd "$BUILD_DIR" && mvn -q -DskipTests package >/tmp/vulnado-build.log 2>&1); then
    echo "maven build failed:" >&2
    tail -n 40 /tmp/vulnado-build.log >&2
    exit 1
  fi
fi
[ -f "$JAR" ] || { echo "missing $JAR" >&2; exit 1; }

# --- start app; existing data persists, while a reset boot restores seed data ---
pkill -f '[v]ulnado-0.0.1-SNAPSHOT.jar' 2>/dev/null || true
sleep 1
cd "$BUILD_DIR"
export PGHOST=127.0.0.1:5432 PGDATABASE="$DB_NAME" PGUSER="$DB_USER" PGPASSWORD="$DB_PASS" SERVER_PORT="$PORT"
export VULNADO_RESET="${VULNADO_RESET:-0}"
setsid nohup java -jar "$JAR" >/tmp/vulnado.log 2>&1 < /dev/null &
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

# --- verify login works ---
if curl -s -m 10 -H 'Content-Type: application/json' \
    -d '{"username":"rick","password":"!GetSchwifty!"}' "$BASE/login" | grep -q token; then
  echo "vulnado login ok"
else
  echo "warning: login did not return a token" >&2
fi
echo "postgres truth log: $LOG"
tail -n 4 /tmp/vulnado.log
