#!/usr/bin/env bash
# ============================================================================
# 为 WSL 内的 dockerd 配置宿主侧 HTTP/HTTPS 代理（如 Clash/V2Ray）
# ----------------------------------------------------------------------------
# 用途：
#   Docker Hub 直连被限速或不可达时，让 Docker 守护进程通过宿主机运行在
#   0.0.0.0:<PORT> 的代理拉取镜像。脚本在托管 Docker 的 WSL 发行版内运行：
#     1) 从默认路由取得 Windows 宿主在 WSL 侧的网关 IP；
#     2) 先用 curl 经该代理访问 https://registry-1.docker.io/v2/ 验证代理可达；
#     3) 写入 systemd drop-in 配置 /etc/systemd/system/docker.service.d/http-proxy.conf；
#     4) 执行 systemctl daemon-reload + restart docker 使配置生效。
#
# 用法：
#   wsl -d DockerEngine -e bash /mnt/c/.../scripts/setup-docker-proxy.sh 7897
#
# 参数：
#   $1 宿主代理端口，默认 7897（Clash 常用混合端口）。
#
# 依赖与注意事项：
#   - 需在 WSL 内以 root/sudo 权限运行（写入 /etc/systemd 并重启 docker）；
#   - 宿主代理必须监听 0.0.0.0 且允许局域网/WSL 连接，不能只监听 127.0.0.1；
#   - WSL 网关 IP 在发行版重启后可能变化，若拉取再次失败需要重新运行本脚本；
#   - 代理不可达时脚本以 1 退出且不会修改 Docker 配置；
#   - 副作用：重启 Docker 守护进程会短暂中断正在运行的容器（由 systemd 管理）。
# ============================================================================
set -euo pipefail

# 代理端口与宿主网关 IP（ip route 默认路由的下一跳即 Windows 宿主在 WSL 虚拟网络中的地址）。
PORT="${1:-7897}"
HOST_IP="$(ip route | awk '/default/{print $3; exit}')"
# systemd 的 docker.service drop-in 配置文件路径。
CONF=/etc/systemd/system/docker.service.d/http-proxy.conf

# 预检：经候选代理访问 Docker Registry v2 端点；5 秒超时，失败时提示检查监听地址与防火墙后退出。
if ! curl -s -o /dev/null -m 5 -x "http://${HOST_IP}:${PORT}" https://registry-1.docker.io/v2/; then
    echo "proxy http://${HOST_IP}:${PORT} not reachable from WSL" >&2
    echo "check that the proxy listens on 0.0.0.0 and allows LAN connections" >&2
    exit 1
fi

# 写入 systemd drop-in：为 docker.service 设置 HTTP_PROXY/HTTPS_PROXY，并把本机与宿主 IP 加入 NO_PROXY。
mkdir -p "$(dirname "$CONF")"
cat > "$CONF" <<EOF
[Service]
Environment="HTTP_PROXY=http://${HOST_IP}:${PORT}"
Environment="HTTPS_PROXY=http://${HOST_IP}:${PORT}"
Environment="NO_PROXY=localhost,127.0.0.1,::1,${HOST_IP}"
EOF

# 重新加载 systemd 配置并重启 Docker；等待 4 秒后通过 docker info 确认守护进程恢复。
systemctl daemon-reload
systemctl restart docker
sleep 4
echo "docker proxy -> http://${HOST_IP}:${PORT}"
docker info >/dev/null && echo "docker is back up"
