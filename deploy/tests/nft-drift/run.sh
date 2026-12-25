#!/usr/bin/env bash
# tools/nft-drift.sh on the generated rulesets, in a container of its own
# network namespace (nothing of the host's firewall is touched).
# usage: run.sh [IMAGE with nft, ip and ping]   Exit 77 = skipped.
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
docker run --rm --name "rsh-deploy-nftdrift-$$" --network none \
  --cap-add NET_ADMIN --cap-add SYS_ADMIN --security-opt apparmor=unconfined \
  -v "$DEPLOY:/deploy:ro" --entrypoint /bin/sh "$IMAGE" /deploy/tests/nft-drift/in-container.sh
