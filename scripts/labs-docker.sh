#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LAB_ID="${1:-}"
ACTION="${2:-status}"
COMPOSE_FILE="$ROOT/labs/$LAB_ID/compose.yaml"
PROJECT="artex-$LAB_ID"
MIGRATIONS="$ROOT/.local/migrations"
PROXY_URL="${DOCKER_BUILD_PROXY:-$(docker info --format '{{.HTTPProxy}}' 2>/dev/null || true)}"

case "$LAB_ID" in
  sqli-labs) MYSQL_DUMP="$MIGRATIONS/sqli-labs-security-pre-docker.sql"; READY_PATH="/Less-1/?id=1" ;;
  dvna) MYSQL_DUMP="$MIGRATIONS/dvna-pre-docker.sql"; READY_PATH="/login" ;;
  dvwa) MYSQL_DUMP="$MIGRATIONS/dvwa-pre-docker.sql"; READY_PATH="/login.php" ;;
  bwapp) MYSQL_DUMP="$MIGRATIONS/bwapp-pre-docker.sql"; READY_PATH="/login.php" ;;
  juice-shop) SQLITE_DUMP="$MIGRATIONS/juiceshop-pre-docker.sqlite"; READY_PATH="/rest/products/search?q=apple" ;;
  vulnado) READY_PATH="/client/login.html" ;;
  *) echo "unsupported lab id: $LAB_ID" >&2; exit 2 ;;
esac

if [[ ! -f "$COMPOSE_FILE" ]]; then
  echo "missing Compose file: $COMPOSE_FILE" >&2
  exit 1
fi

compose() {
  docker compose --project-name "$PROJECT" --file "$COMPOSE_FILE" "$@"
}

build_app() {
  local proxy_args=()
  if [[ -n "$PROXY_URL" ]]; then
    proxy_args=(--build-arg "HTTP_PROXY=$PROXY_URL" --build-arg "HTTPS_PROXY=$PROXY_URL" --build-arg "NO_PROXY=localhost,127.0.0.1,db,internal-site")
  fi
  if [[ "$LAB_ID" == vulnado ]]; then
    DOCKER_BUILDKIT=1 compose build "${proxy_args[@]}" vulnado
    return
  fi

  local base_args=()
  local build_status=0
  if [[ "$LAB_ID" == juice-shop ]]; then
    local archive_name="juice-shop-17.3.0_node18_linux_x64.tgz"
    local cache_archive="$MIGRATIONS/$archive_name"
    local context_archive="$ROOT/labs/juice-shop/docker/$archive_name"
    local archive_hash="acc8c4289763d7bd6d9554ccbfbd8513b2bc93b0f61d3db2e0c0a708dd932469"
    mkdir -p "$MIGRATIONS" "$ROOT/labs/juice-shop/docker"
    if [[ ! -s "$cache_archive" ]]; then
      local native_archive="/opt/artex-labs/downloads/$archive_name"
      if [[ -s "$native_archive" ]]; then
        cp "$native_archive" "$cache_archive"
      else
        local curl_proxy=()
        if [[ -n "$PROXY_URL" ]]; then curl_proxy=(--proxy "$PROXY_URL"); fi
        curl -fL --retry 3 --max-time 600 "${curl_proxy[@]}" \
          "https://github.com/juice-shop/juice-shop/releases/download/v17.3.0/$archive_name" \
          -o "$cache_archive"
      fi
    fi
    echo "$archive_hash  $cache_archive" | sha256sum -c - >/dev/null
    cp "$cache_archive" "$context_archive"

    local source_image="node:18.20.4-bookworm-slim@sha256:f6c7e369acbef53d868ea2bda4a6e3bf4c2cdeda683f12a989211d0fbec7f8c4"
    local local_base="artex-local/node-base:18.20.4"
    if ! docker image inspect "$source_image" >/dev/null 2>&1; then
      docker pull "$source_image"
    fi
    if ! docker image inspect "$local_base" >/dev/null 2>&1; then
      docker image tag "$source_image" "$local_base"
    fi
    base_args+=(--build-arg "NODE_BASE=$local_base")
  fi

  local app_proxy_args=()
  if [[ -n "$PROXY_URL" ]]; then
    app_proxy_args=(--build-arg "HTTP_PROXY=$PROXY_URL" --build-arg "HTTPS_PROXY=$PROXY_URL" --build-arg "NO_PROXY=localhost,127.0.0.1,db")
  fi
  DOCKER_BUILDKIT=1 compose build \
    "${app_proxy_args[@]}" \
    "${base_args[@]}" \
    app || build_status=$?

  if [[ "$LAB_ID" == juice-shop ]]; then
    rm -f "$context_archive"
  fi
  return "$build_status"
}

prepare_gt_directory() {
  mkdir -p "$ROOT/labs/$LAB_ID/gt"
  chmod 777 "$ROOT/labs/$LAB_ID/gt" 2>/dev/null || true
}

restore_mysql_snapshot_once() {
  local marker="$MIGRATIONS/.${LAB_ID}-docker-migrated"
  mkdir -p "$MIGRATIONS"
  if [[ -f "$marker" ]]; then
    echo "Native database snapshot was already handled for $LAB_ID."
    return
  fi

  if [[ -n "${MYSQL_DUMP:-}" && -s "$MYSQL_DUMP" ]]; then
    echo "Importing the pre-Docker $LAB_ID database snapshot."
    compose exec -T db sh -c 'exec mariadb -uroot -p"$MARIADB_ROOT_PASSWORD"' < "$MYSQL_DUMP"
  else
    echo "No native database snapshot found for $LAB_ID; the lab will seed a fresh database."
  fi
  date -Is > "$marker"
}

seed_sqli_labs_if_needed() {
  if ! compose exec -T db sh -c 'mariadb -usqli -psqli -Nse "SELECT 1 FROM security.users LIMIT 1"' >/dev/null 2>&1; then
    echo "Creating the SQLi-Labs security database seed."
    compose run --rm --no-deps --workdir /var/www/html/sql-connections --entrypoint php app setup-db.php >/dev/null
  fi
  if ! compose exec -T db sh -c 'mariadb -usqli -psqli -Nse "SELECT 1 FROM challenges.users LIMIT 1"' >/dev/null 2>&1; then
    echo "Creating the SQLi-Labs challenge database seed."
    compose run --rm --no-deps --workdir /var/www/html/sql-connections --entrypoint php app setup-db-challenge.php >/dev/null
  fi
}

prepare_juice_data_once() {
  local volume="artex-juice-shop-data"
  local marker="$MIGRATIONS/.juice-shop-docker-migrated"
  mkdir -p "$MIGRATIONS"

  if ! docker volume inspect "$volume" >/dev/null 2>&1; then
    docker volume create "$volume" >/dev/null
  fi

  docker run --rm --network none --user 0:0 \
    -v "$volume:/data" \
    --entrypoint /bin/sh \
    artex/juice-shop:17.3.0-pilot \
    -c 'chown -R node:node /data'

  if [[ ! -f "$marker" && -s "$SQLITE_DUMP" ]]; then
    echo "Importing the pre-Docker Juice Shop SQLite database."
    docker run --rm --network none --user 0:0 \
      -v "$volume:/data" \
      -v "$SQLITE_DUMP:/migration/juiceshop.sqlite:ro" \
      --entrypoint /bin/sh \
      artex/juice-shop:17.3.0-pilot \
      -c 'cp /migration/juiceshop.sqlite /data/juiceshop.sqlite && chown node:node /data/juiceshop.sqlite'
  fi
  if [[ ! -f "$marker" ]]; then date -Is > "$marker"; fi
}

wait_ready() {
  local code=000
  for _ in $(seq 1 120); do
    code="$(curl -sS -o /dev/null -m 3 -w '%{http_code}' "http://127.0.0.1:${PORT:-18080}${READY_PATH}" || true)"
    if [[ "$code" == 200 ]]; then
      echo "$LAB_ID Docker service is ready at http://127.0.0.1:${PORT:-18080}${READY_PATH}"
      return 0
    fi
    sleep 1
  done
  echo "$LAB_ID did not become ready (HTTP $code). Container status:" >&2
  compose ps >&2 || true
  compose logs --tail 60 >&2 || true
  return 1
}

refresh_dvna_session() {
  local jar sid
  jar="$(mktemp)"
  curl -sS -o /dev/null -c "$jar" -b "$jar" -X POST \
    "http://127.0.0.1:18082/login" \
    -d 'username=admin@example.com&password=admin123'
  sid="$(awk '$6=="connect.sid"{print $7}' "$jar" | tail -1)"
  rm -f "$jar"
  if [[ -z "$sid" ]]; then echo "DVNA login did not return a session cookie." >&2; return 1; fi
  printf '{"headers": {"Cookie": "connect.sid=%s"}}\n' "$sid" > "$ROOT/labs/dvna/session.json"
}

dvwa_token() {
  sed -nE "s/.*name=[\"']user_token[\"'] value=[\"']([A-Za-z0-9]+)[\"'].*/\1/p" | head -1
}

refresh_dvwa_sessions() {
  local jar token sid
  jar="$(mktemp)"
  if ! compose exec -T db sh -c 'mariadb -udvwa -p"$MARIADB_PASSWORD" -Nse "SELECT 1 FROM dvwa.users LIMIT 1"' >/dev/null 2>&1; then
    token="$(curl -sS -c "$jar" -b "$jar" http://127.0.0.1:18081/setup.php | dvwa_token)"
    if [[ -z "$token" ]]; then echo "DVWA setup page did not return its CSRF token." >&2; return 1; fi
    curl -sS -o /dev/null -c "$jar" -b "$jar" -X POST http://127.0.0.1:18081/setup.php \
      -d "create_db=Create / Reset Database&user_token=$token"
  fi

  token="$(curl -sS -c "$jar" -b "$jar" http://127.0.0.1:18081/login.php | dvwa_token)"
  curl -sS -o /dev/null -c "$jar" -b "$jar" -X POST http://127.0.0.1:18081/login.php \
    -d "username=admin&password=password&Login=Login&user_token=$token"
  sid="$(awk '$6=="PHPSESSID"{print $7}' "$jar" | tail -1)"
  rm -f "$jar"
  if [[ -z "$sid" ]]; then echo "DVWA login did not return a session cookie." >&2; return 1; fi
  for level in low medium high; do
    printf '{"headers": {"Cookie": "PHPSESSID=%s; security=%s"}}\n' "$sid" "$level" \
      > "$ROOT/labs/dvwa/session-$level.json"
  done
}

refresh_bwapp_session() {
  local jar sid
  if ! compose exec -T db sh -c 'mariadb -ubwapp -p"$MARIADB_PASSWORD" -Nse "SELECT 1 FROM bWAPP.users LIMIT 1"' >/dev/null 2>&1; then
    curl -fsS -o /dev/null 'http://127.0.0.1:18084/install.php?install=yes'
  fi
  jar="$(mktemp)"
  curl -sS -o /dev/null -c "$jar" -b "$jar" -X POST http://127.0.0.1:18084/login.php \
    -d 'form=submit&login=bee&password=bug&security_level=0'
  sid="$(awk '$6=="PHPSESSID"{print $7}' "$jar" | tail -1)"
  rm -f "$jar"
  if [[ -z "$sid" ]]; then echo "bWAPP login did not return a session cookie." >&2; return 1; fi
  printf '{"headers": {"Cookie": "PHPSESSID=%s; security_level=0"}}\n' "$sid" \
    > "$ROOT/labs/bwapp/session.json"
}

start_services() {
  local port
  case "$LAB_ID" in
    sqli-labs) PORT=18080 ;;
    dvna) PORT=18082 ;;
    dvwa) PORT=18081 ;;
    bwapp) PORT=18084 ;;
    juice-shop) PORT=18083 ;;
    vulnado) PORT=18085 ;;
  esac
  prepare_gt_directory
  build_app
  if [[ "$LAB_ID" == vulnado ]]; then
    compose up -d --wait --wait-timeout 150
    wait_ready
    return
  fi
  if [[ "$LAB_ID" == juice-shop ]]; then
    prepare_juice_data_once
  else
    compose up -d --wait --wait-timeout 90 db
    restore_mysql_snapshot_once
    if [[ "$LAB_ID" == sqli-labs ]]; then seed_sqli_labs_if_needed; fi
  fi
  compose up -d --wait --wait-timeout 180 app ingress
  case "$LAB_ID" in
    dvna) refresh_dvna_session ;;
    dvwa) refresh_dvwa_sessions ;;
    bwapp) refresh_bwapp_session ;;
  esac
  wait_ready
}

case "$ACTION" in
  build)
    build_app
    ;;
  start)
    start_services
    ;;
  stop)
    compose stop --timeout 15
    ;;
  reset)
    if [[ "$LAB_ID" == juice-shop ]]; then
      compose down --remove-orphans
      docker volume rm artex-juice-shop-data >/dev/null 2>&1 || true
    else
      compose down --volumes --remove-orphans
    fi
    start_services
    ;;
  status)
    compose ps
    ;;
  logs)
    compose logs --tail "${3:-80}"
    ;;
  *)
    echo "usage: $0 {sqli-labs|dvna|dvwa|juice-shop|bwapp|vulnado} {build|start|stop|reset|status|logs [lines]}" >&2
    exit 2
    ;;
esac
