#!/usr/bin/env bash
# Start / stop the three detection gateways with one mode switch.
#   GATEWAY_MODE=block scripts/gateways.sh restart
#   GATEWAY_MODE=observe scripts/gateways.sh restart
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
PY="$ROOT/.venv/Scripts/python.exe"
STATE_DIR="$ROOT/logs/gateways"
PID_DIR="$STATE_DIR/pids"
MODE="${GATEWAY_MODE:-block}"
mkdir -p "$STATE_DIR" "$PID_DIR"

port_config() {
  case "$1" in
    8080) printf '%s\n' "0.0.0.0|sqli-labs=http://127.0.0.1:18080,dvna=http://127.0.0.1:18082|http://127.0.0.1:18080" ;;
    8081) printf '%s\n' "127.0.0.1|dvna=http://127.0.0.1:18082|http://127.0.0.1:18082" ;;
    8082) printf '%s\n' "127.0.0.1|dvwa=http://127.0.0.1:18081|http://127.0.0.1:18081" ;;
    *) echo "unsupported gateway port: $1" >&2; return 1 ;;
  esac
}

listen_pids() {
  powershell -NoProfile -Command \
    "\$pids = Get-NetTCPConnection -LocalPort $1 -State Listen -ErrorAction SilentlyContinue | Select-Object -ExpandProperty OwningProcess -Unique; \$pids | ForEach-Object { \$_ }" \
    2>/dev/null | tr -d '\r'
}

start_port() {
  local port="$1" host upstreams default pidfile
  IFS='|' read -r host upstreams default <<< "$(port_config "$port")"
  pidfile="$PID_DIR/$port.pid"
  if [[ -f "$pidfile" ]] && kill -0 "$(cat "$pidfile")" 2>/dev/null; then
    echo "gateway $port already running (pid $(cat "$pidfile"))"
    return 0
  fi
  nohup env \
    GATEWAY_MODE="$MODE" \
    GATEWAY_THRESHOLD="${GATEWAY_THRESHOLD:-0.5}" \
    GATEWAY_UPSTREAMS="$upstreams" \
    GATEWAY_DEFAULT_UPSTREAM="$default" \
    GATEWAY_RECORD="${GATEWAY_RECORD:-dataset/raw/requests.jsonl}" \
    "$PY" -m uvicorn gateway.proxy:app --host "$host" --port "$port" \
    >> "$STATE_DIR/$port.log" 2>&1 &
  echo $! > "$pidfile"
  echo "started gateway $port on $host (mode=$MODE, pid=$(cat "$pidfile"))"
}

stop_port() {
  local port="$1" pidfile="$PID_DIR/$1.pid" pid
  if [[ -f "$pidfile" ]]; then
    pid="$(cat "$pidfile")"
    MSYS_NO_PATHCONV=1 taskkill /F /T /PID "$pid" >/dev/null 2>&1 || true
    rm -f "$pidfile"
  fi
  # Also clear anything still bound to the port (handles manually started ones).
  for pid in $(listen_pids "$port"); do
    powershell -NoProfile -Command "Stop-Process -Id $pid -Force -ErrorAction SilentlyContinue" >/dev/null 2>&1 || true
  done
  echo "stopped gateway $port"
}

health_port() {
  local body
  body="$(curl -s -m 3 "http://127.0.0.1:$1/__gt/health" || true)"
  if [[ -n "$body" ]]; then
    echo "gateway $1: $body"
  else
    echo "gateway $1: down"
  fi
}

case "${1:-status}" in
  start)
    for port in 8080 8081 8082; do start_port "$port"; done
    ;;
  stop)
    for port in 8080 8081 8082; do stop_port "$port"; done
    ;;
  restart)
    for port in 8080 8081 8082; do stop_port "$port"; done
    sleep 1
    for port in 8080 8081 8082; do start_port "$port"; done
    ;;
  status)
    for port in 8080 8081 8082; do health_port "$port"; done
    ;;
  *)
    echo "usage: GATEWAY_MODE=observe|block $0 {start|stop|restart|status}" >&2
    exit 2
    ;;
esac
