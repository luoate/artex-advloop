#!/usr/bin/env bash
# ============================================================================
# 检测网关启动/停止/重启/状态脚本（在 WSL 内运行，面向 Windows 侧网关进程）
# ----------------------------------------------------------------------------
# 用途：
#   管理 8080-8086 七个检测网关进程（8086 为远程靶场动态上游网关）。网关实际通过项目 Windows 虚拟环境
#   .venv/Scripts/python.exe 运行 uvicorn 的 gateway.proxy:app，由
#   scripts/start_gateway.py 在 Windows 侧拉起，以便监听 Windows 回环地址供控制台访问。
#
# 参数：
#   $1 为动作：start | stop | restart | status（缺省为 status）。
#
# 依赖与前置条件：
#   - 在 WSL 内执行（可调用 wslpath 或 cygpath 将项目路径转换为 Windows 路径）；
#   - powershell.exe 可访问（用于查询端口监听进程及按命令行停止进程）；
#   - 项目 .venv 已创建、scripts/start_gateway.py 可用；
#   - curl 用于健康检查。
#
# 配置与覆盖：
#   检测器类型、模式、阈值和模型 profile 由网关进程从 .local/detector.json
#   和 config/models.json 读取；下方提及的 GATEWAY_* 变量是可选进程级覆盖。
#   常用变量：GATEWAY_MODE、GATEWAY_DETECTOR、GATEWAY_THRESHOLD、GATEWAY_MODEL_PROFILE、
#   GATEWAY_RECORD（请求记录 JSONL 路径，默认 dataset/raw/requests.jsonl）。
#
# 端口与上游映射：
#   8080 -> sqli-labs(127.0.0.1:18080) / 另一上游 dvna(127.0.0.1:18082)，默认 sqli-labs
#   8081 -> dvna(127.0.0.1:18082)
#   8082 -> dvwa(127.0.0.1:18081)
#   8083 -> juice-shop(127.0.0.1:18083)
#   8084 -> bwapp(127.0.0.1:18084)
#   8085 -> vulnado(127.0.0.1:18085)
#   8086 -> remote（远程靶场动态上游，读取 .local/remote-upstream.json）
#
# 副作用：
#   创建 logs/gateways 与 logs/gateways/pids，写入各端口 PID 与 out/err 日志；
#   start/stop/restart/status 任一步失败会以非零退出码结束（set -euo pipefail）。
# ============================================================================
set -euo pipefail

# 定位项目根目录（脚本所在 scripts 目录的上一级），并切到根目录确保相对路径一致。
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
# 使用 Windows 侧虚拟环境 Python，确保与 start_gateway.py 的预期一致。
PY="$ROOT/.venv/Scripts/python.exe"
# 网关状态目录：保存每个端口 PID 文件与 stdout/stderr 日志。
STATE_DIR="$ROOT/logs/gateways"
PID_DIR="$STATE_DIR/pids"
mkdir -p "$STATE_DIR" "$PID_DIR"

# 根据端口返回该网关的配置，格式为 "监听地址|上游映射|默认上游"。
# 上游映射使用 name=url 形式，多个上游以逗号分隔，由网关按 Host/路径规则转发到对应靶场容器入口。
port_config() {
  case "$1" in
    8080) printf '%s\n' "0.0.0.0|sqli-labs=http://127.0.0.1:18080,dvna=http://127.0.0.1:18082|http://127.0.0.1:18080" ;;
    8081) printf '%s\n' "0.0.0.0|dvna=http://127.0.0.1:18082|http://127.0.0.1:18082" ;;
    8082) printf '%s\n' "0.0.0.0|dvwa=http://127.0.0.1:18081|http://127.0.0.1:18081" ;;
    8083) printf '%s\n' "0.0.0.0|juice-shop=http://127.0.0.1:18083|http://127.0.0.1:18083" ;;
    8084) printf '%s\n' "0.0.0.0|bwapp=http://127.0.0.1:18084|http://127.0.0.1:18084" ;;
    8085) printf '%s\n' "0.0.0.0|vulnado=http://127.0.0.1:18085|http://127.0.0.1:18085" ;;
    8086) printf '%s\n' "0.0.0.0|remote=http://127.0.0.1:18086|http://127.0.0.1:18086" ;;
    *) echo "unsupported gateway port: $1" >&2; return 1 ;;
  esac
}

# 通过 PowerShell 查询 Windows 上监听指定端口的进程 PID 列表。
# 输出经 tr -d '\r' 去掉 Windows 换行中的回车符，便于 Bash 逐行比较；查询失败时静默返回空。
listen_pids() {
  powershell.exe -NoProfile -Command \
    "\$pids = Get-NetTCPConnection -LocalPort $1 -State Listen -ErrorAction SilentlyContinue | Select-Object -ExpandProperty OwningProcess -Unique; \$pids | ForEach-Object { \$_ }" \
    2>/dev/null | tr -d '\r'
}

# 启动单个端口对应的网关：
# - 解析 port_config 得到监听地址、上游映射、默认上游；
# - 若该端口已有监听进程（Windows PID），视为已启动并直接返回 0（幂等）；
# - 用 wslpath（或 cygpath 回退）将 WSL 路径转换为 Windows 路径，因为 Windows Python 需要 Windows 路径；
# - 调用 start_gateway.py 传入项目根、端口、监听地址、上游、默认上游、请求记录路径及日志路径；
# - 从输出最后一行解析 Windows PID 并写入 pids/<port>.pid；失败时输出错误并返回 1。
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
  # 默认将网关请求记录写入 dataset/raw/requests.jsonl，可通过 GATEWAY_RECORD 覆盖。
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
# 停止单个端口对应的网关：
# - 先删除旧 PID 文件；
# - 由于 PID 文件可能是旧版本写入的 WSL PID，这里不依赖 PID 文件，而是按 Windows 端口监听者
#   定位进程，并核对命令行匹配 gateway\.proxy:app 后强制结束（防止误杀其他程序）；
# - 最多轮询 40 次（每次 0.25 秒）等待端口释放，仍被占用则返回 1。
stop_port() {
  local port="$1" pidfile="$PID_DIR/$1.pid" pid attempt remaining
  rm -f "$pidfile"
  # 旧 PID 文件可能保存的是 WSL PID；由于该网关实际运行在 Windows 虚拟环境中，
  # 这里改为按 Windows 端口监听者定位并停止进程，避免 PID 命名空间不一致。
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

# 查询网关健康接口 /__gt/health；3 秒内无响应则输出 down。
health_port() {
  local body
  body="$(curl -s -m 3 "http://127.0.0.1:$1/__gt/health" || true)"
  if [[ -n "$body" ]]; then
    echo "gateway $1: $body"
  else
    echo "gateway $1: down"
  fi
}

# 动作分发：未提供参数时默认执行 status；restart 先全部停止、等待 1 秒再全部启动。
case "${1:-status}" in
  start)
    for port in 8080 8081 8082 8083 8084 8085 8086; do start_port "$port"; done
    ;;
  stop)
    for port in 8080 8081 8082 8083 8084 8085 8086; do stop_port "$port"; done
    ;;
  restart)
    for port in 8080 8081 8082 8083 8084 8085 8086; do stop_port "$port"; done
    sleep 1
    for port in 8080 8081 8082 8083 8084 8085 8086; do start_port "$port"; done
    ;;
  status)
    for port in 8080 8081 8082 8083 8084 8085 8086; do health_port "$port"; done
    ;;
  *)
    echo "usage: $0 {start|stop|restart|status}" >&2
    exit 2
    ;;
esac
