#!/usr/bin/env bash
# The compose stack's farm-guard (compose/bootstrap/guard.sh) with the Linux
# kernel's forwarding, NAT and bridge: in a container whose network namespace
# stands for the Docker host. Nothing of this machine's firewall is touched.
# usage: run.sh [IMAGE with nft, ip, ping, wget and busybox httpd]   Exit 77 = skipped.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
DEPLOY=$(cd "$HERE/../.." && pwd)
IMAGE=${1:-rsh-deploy-nettest:local}
skip() { echo "SKIPPED: $*"; exit 77; }
# shellcheck source=../build-proxy.sh
. "$HERE/../build-proxy.sh"
command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1 || skip "Docker not available"
docker image inspect "$IMAGE" >/dev/null 2>&1 ||
  docker build -q ${BUILD_PROXY[@]+"${BUILD_PROXY[@]}"} -t "$IMAGE" -f "$DEPLOY/tools/nettest.Dockerfile" "$DEPLOY/tools" >/dev/null 2>&1 ||
  skip "cannot build $IMAGE (offline?)"
docker run --rm --name "rsh-deploy-farmguard-$$" --network none --init \
  --cap-add NET_ADMIN --cap-add SYS_ADMIN --security-opt apparmor=unconfined \
  --sysctl net.ipv4.ip_forward=1 \
  -v "$DEPLOY/compose/bootstrap/guard.sh:/guard.sh:ro" -v "$HERE/in-container.sh:/test.sh:ro" \
  --entrypoint /bin/sh "$IMAGE" /test.sh
