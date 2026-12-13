#!/usr/bin/env bash
# Point dockerd at a host-side proxy (Clash/V2Ray etc.) so image pulls work.
# Run inside the WSL distro that hosts Docker:
#   wsl -d DockerEngine -e bash /mnt/c/.../scripts/setup-docker-proxy.sh 7897
#
# The WSL gateway IP changes when the distro restarts, so re-run if pulls break.
set -euo pipefail

PORT="${1:-7897}"
HOST_IP="$(ip route | awk '/default/{print $3; exit}')"
CONF=/etc/systemd/system/docker.service.d/http-proxy.conf

if ! curl -s -o /dev/null -m 5 -x "http://${HOST_IP}:${PORT}" https://registry-1.docker.io/v2/; then
    echo "proxy http://${HOST_IP}:${PORT} not reachable from WSL" >&2
    echo "check that the proxy listens on 0.0.0.0 and allows LAN connections" >&2
    exit 1
fi

mkdir -p "$(dirname "$CONF")"
cat > "$CONF" <<EOF
[Service]
Environment="HTTP_PROXY=http://${HOST_IP}:${PORT}"
Environment="HTTPS_PROXY=http://${HOST_IP}:${PORT}"
Environment="NO_PROXY=localhost,127.0.0.1,::1,${HOST_IP}"
EOF

systemctl daemon-reload
systemctl restart docker
sleep 4
echo "docker proxy -> http://${HOST_IP}:${PORT}"
docker info >/dev/null && echo "docker is back up"
