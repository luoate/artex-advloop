#!/usr/bin/env bash
# Pull an image through a Docker Hub mirror and tag it with its original name.
# Usage: ./scripts/pull-mirror.sh <image[:tag]> [mirror]
#   ./scripts/pull-mirror.sh vulnerables/web-dvwa:latest
set -euo pipefail

IMAGE="${1:?usage: pull-mirror.sh <image[:tag]> [mirror]}"
MIRROR="${2:-docker.1ms.run}"

echo "pulling ${MIRROR}/${IMAGE}"
docker pull "${MIRROR}/${IMAGE}"
docker tag "${MIRROR}/${IMAGE}" "${IMAGE}"
echo "tagged ${IMAGE}"
