#!/usr/bin/env bash
# Start / stop the detection gateways.
# Detector, mode, threshold and model profile are read by the gateway process
# from .local/detector.json and config/models.json; the GATEWAY_* variables
# below are optional process-level overrides.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
PY="$ROOT/.venv/Scripts/python.exe"
STATE_DIR="$ROOT/logs/gateways"
PID_DIR="$STATE_DIR/pids"
mkdir -p "$STATE_DIR" "$PID_DIR"

port_config() {
  case "$1" in
    8080) printf '%s\n' "0.0.0.0|sqli-labs=http://127.0.0.1:18080,dvna=http://127.0.0.1:18082|http://127.0.0.1:18080" ;;
    8081) printf '%s\n' "0.0.0.0|dvna=http://127.0.0.1:18082|http://127.0.0.1:18082" ;;
    8082) printf '%s\n' "0.0.0.0|dvwa=http://127.0.0.1:18081|http://127.0.0.1:18081" ;;
    8083) printf '%s\n' "0.0.0.0|juice-shop=http://127.0.0.1:18083|http://127.0.0.1:18083" ;;
    8084) printf '%s\n' "0.0.0.0|bwapp=http://127.0.0.1:18084|http://127.0.0.1:18084" ;;
    8085) printf '%s\n' "0.0.0.0|vulnado=http://127.0.0.1:18085|http://127.0.0.1:18085" ;;
    *) echo "unsupported gateway port: $1" >&2; return 1 ;;
  esac
}

listen_pids() {
  powershell.exe -NoProfile -Command \
    "\$pids = Get-NetTCPConnection -LocalPort $1 -State Listen -ErrorAction SilentlyContinue | Select-Object -ExpandProperty OwningProcess -Unique; \$pids | ForEach-Object { \$_ }" \
    2>/dev/null | tr -d '\r'
}

start_port() {
  local port="$1" host upstreams default existing windows_root windows_state pid record
  IFS='|' read -r host upstreams default <<< "$(port_config "$port")"
  existing="$(listen_pids "$port")"
  if [[ -n "$existing" ]]; then
    echo "gateway $port already listening (Windows pid $existing)"
    return 0
  fi
  if command -v wslpath >/dev/null 2>&1; then
    windows_root="$(wslpath -w "$ROOT" | tr -d '\r')"
    windows_state="$(wslpath -w "$STATE_DIR" | tr -d '\r')"
  else
    windows_root="$(cygpath -w "$ROOT" | tr -d '\r')"
    windows_state="$(cygpath -w "$STATE_DIR" | tr -d '\r')"
  fi
  record="${GATEWAY_RECORD:-dataset/raw/requests.jsonl}"
  pid="$("$PY" "$windows_root/scripts/start_gateway.py" \
    "$windows_root" "$port" "$host" \
    "$upstreams" "$default" "$record" \
    "$windows_state/$port.out.log" "$windows_state/$port.err.log" \
    2>&1 | tr -d '\r')" || { echo "failed to launch gateway $port: $pid" >&2; return 1; }
  pid="$(printf '%s\n' "$pid" | tail -n 1)"
  if [[ ! "$pid" =~ ^[0-9]+$ ]]; then
    echo "gateway $port launcher returned an invalid Windows PID: $pid" >&2
    return 1
  fi
  echo "$pid" > "$PID_DIR/$port.pid"
  echo "started gateway $port on $host (pid=$pid)"
}
stop_port() {
  local port="$1" pidfile="$PID_DIR/$1.pid" pid attempt remaining
  rm -f "$pidfile"
  # Old pidfiles may contain WSL PIDs; stop by the Windows socket owner because
  # this gateway runs through the Windows virtual environment.
  for pid in $(listen_pids "$port"); do
    powershell.exe -NoProfile -Command \
      "\$process = Get-CimInstance Win32_Process -Filter 'ProcessId = $pid'; if (\$process -and \$process.CommandLine -match 'gateway\.proxy:app') { Stop-Process -Id $pid -Force -ErrorAction Stop } else { throw 'Port $port is owned by an unexpected process' }" \
      >/dev/null 2>&1 || { echo "failed to stop gateway $port (PID $pid)" >&2; return 1; }
  done
  for attempt in {1..40}; do
    remaining="$(listen_pids "$port")"
    [[ -z "$remaining" ]] && break
    sleep 0.25
  done
  if [[ -n "$(listen_pids "$port")" ]]; then
    echo "gateway $port is still listening after stop" >&2
    return 1
  fi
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
    for port in 8080 8081 8082 8083 8084 8085; do start_port "$port"; done
    ;;
  stop)
    for port in 8080 8081 8082 8083 8084 8085; do stop_port "$port"; done
    ;;
  restart)
    for port in 8080 8081 8082 8083 8084 8085; do stop_port "$port"; done
    sleep 1
    for port in 8080 8081 8082 8083 8084 8085; do start_port "$port"; done
    ;;
  status)
    for port in 8080 8081 8082 8083 8084 8085; do health_port "$port"; done
    ;;
  *)
    echo "usage: $0 {start|stop|restart|status}" >&2
    exit 2
    ;;
esac
