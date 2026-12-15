#!/usr/bin/env bash
set +e

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1
status=0

echo "Stopping detection gateways..."
bash scripts/gateways.sh stop || status=1

echo "Stopping SQLi-Labs, DVWA, DVNA, Juice Shop, bWAPP, and Vulnado..."
for lab in sqli-labs dvna dvwa juice-shop bwapp vulnado; do
  bash "scripts/labs-docker.sh" "$lab" stop || status=1
done
# Stop any leftover processes from the retired native launchers.
pkill -f '[p]hp -S 0.0.0.0:18080' 2>/dev/null || true
pkill -f '[p]hp -S 0.0.0.0:18081' 2>/dev/null || true
pkill -f '[n]ode -r ./gt-prepend.js server.js' 2>/dev/null || true
pkill -f '[g]t-prepend.js build/app.js' 2>/dev/null || true
pkill -f '[p]hp -S 0.0.0.0:18084' 2>/dev/null || true
pkill -f '[v]ulnado-0.0.1-SNAPSHOT.jar' 2>/dev/null || true

echo "Stopping project MariaDB and PostgreSQL..."
service mariadb stop >/dev/null 2>&1 || true
service postgresql stop >/dev/null 2>&1 || true

if [[ -f "$ROOT/artex/.env" ]]; then
  echo "Stopping ARTEX compose services..."
  (cd "$ROOT/artex" && docker compose down) || status=1
else
  echo "No artex/.env; skipping ARTEX compose services."
fi

exit "$status"
