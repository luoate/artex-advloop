#!/usr/bin/env bash
# ============================================================================
# 通过 Docker Hub 镜像加速站拉取镜像并恢复原始标签
# ----------------------------------------------------------------------------
# 用途：
#   当直连 Docker Hub 被限速或不可达时，先从镜像站（默认 docker.1ms.run）拉取
#   <mirror>/<image>，再 docker tag 回原始名称
#   <image>，让后续 compose/Dockerfile 仍按原始镜像名使用本地镜像。
#
# 用法：
#   ./scripts/pull-mirror.sh <image[:tag]> [mirror]
#   示例：./scripts/pull-mirror.sh vulnerables/web-dvwa:latest
#
# 参数：
#   $1  原始镜像名（可带 tag；不写 tag 时默认 latest），必填；
#   $2  镜像站域名，默认 docker.1ms.run。
#
# 依赖与环境：
#   Docker CLI 可连接当前 Docker 守护进程；通常在 WSL DockerEngine 中执行。
#   若 Docker 守护进程本身无法访问镜像站，需要同时配置宿主代理（setup-docker-proxy.sh）。
#
# 副作用：
#   Docker 本地镜像库会新增 <mirror>/<image> 与 <image> 两个标签引用；不改动已有运行中容器。
#   拉取失败时因 set -euo pipefail 直接返回非零退出码。
# ============================================================================
set -euo pipefail

# 读取原始镜像名（缺失时报 usage）；镜像站可被第二个参数覆盖。
IMAGE="${1:?usage: pull-mirror.sh <image[:tag]> [mirror]}"
MIRROR="${2:-docker.1ms.run}"

# 从镜像站拉取；Docker 会按 Docker Hub 镜像站路径规则解析 library/ 等命名空间。
echo "pulling ${MIRROR}/${IMAGE}"
docker pull "${MIRROR}/${IMAGE}"
# 打回原始镜像标签，后续配置无需感知镜像站前缀。
docker tag "${MIRROR}/${IMAGE}" "${IMAGE}"
echo "tagged ${IMAGE}"
