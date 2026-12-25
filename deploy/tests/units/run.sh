#!/usr/bin/env bash
# The systemd units the roles render, read by systemd itself:
# `systemd-analyze verify` (every unit) and `security --offline=yes` (the
# services that face hostile input), in the pinned Debian test image with no
# network. The units come from deploy/tests/config/run.sh (RSH_UNITS_OUT).
#
#   deploy/tests/units/run.sh UNITS_DIR
# Exit 77 = skipped.
set -euo pipefail

UNITS=${1:?usage: run.sh UNITS_DIR}
IMAGE=${RSH_DEPLOY_TARGET_IMAGE:-rsh-deploy-target:trixie}
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
DEPLOY=$(cd "$HERE/../.." && pwd)

skip() { echo "$*"; exit 77; }
# shellcheck source=../build-proxy.sh
. "$HERE/../build-proxy.sh"
[ -n "$(find "$UNITS" -maxdepth 1 -name '*.service' 2>/dev/null)" ] || skip "no rendered units (config-render did not run)"
docker info >/dev/null 2>&1 || skip "Docker not available"
if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  [ "${RSH_DEPLOY_NO_PULL:-0}" = 1 ] && skip "image $IMAGE absent"
  docker build -q ${BUILD_PROXY[@]+"${BUILD_PROXY[@]}"} -t "$IMAGE" -f "$DEPLOY/ansible/tests/target.Dockerfile" "$DEPLOY/ansible/tests" >/dev/null ||
    skip "cannot build $IMAGE (offline?)"
fi

docker run --rm --name "rsh-deploy-units-$$" --network none --memory 512m --ulimit core=1:1 \
  -v "$(cd "$UNITS" && pwd):/units:ro" -v "$HERE/in-container.sh:/in-container.sh:ro" \
  "$IMAGE" bash /in-container.sh
