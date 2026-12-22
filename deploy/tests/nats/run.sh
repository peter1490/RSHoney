#!/usr/bin/env bash
# What a farm node's NATS credential can and cannot do, against a real
# nats-server with the shipped configuration: compose's and dev's (one node), and
# accounts for two nodes as deploy/tools/nats-accounts.py writes them
# (attacks.py). Exit 77 = skipped.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
DEPLOY=$(cd "$HERE/../.." && pwd)
# The image of deploy/compose and deploy/dev.
IMG="nats:2.15.3-alpine@sha256:558394a23dd3c36f2d3a64b51865fd09908010e80a542cea5e75c2af543ed62a"

skip() { echo "SKIP: $*"; exit 77; }
command -v python3 >/dev/null 2>&1 || skip "python3 not found"
{ command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; } || skip "Docker not available"
if ! docker image inspect "$IMG" >/dev/null 2>&1; then
  { [ "${RSH_DEPLOY_NO_PULL:-0}" != 1 ] && docker pull -q "$IMG" >/dev/null; } || skip "image $IMG not available"
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/rsh-deploy-nats.XXXXXX")
name="rsh-deploy-nats-$$"
trap 'docker rm -f "$name" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
chmod 755 "$work"

# probe CONFDIR two|single
probe() {
  local conf=$1 mode=$2 port=
  chmod -R go+rX "$conf"
  docker run -d --name "$name" --memory 512m --pids-limit 256 --ulimit core=1:1 --cap-drop ALL \
    --security-opt no-new-privileges --read-only --tmpfs /data -p 127.0.0.1::4222 -v "$conf:/etc/nats:ro" \
    -e NATS_PLATFORM_USER=platform -e NATS_PLATFORM_PASSWORD=illustrative-pw \
    -e NATS_FARM_USER=farm -e NATS_FARM_PASSWORD=illustrative-pw \
    -e NATS_FARM_PASSWORD_A=illustrative-pw -e NATS_FARM_PASSWORD_B=illustrative-pw \
    "$IMG" --config /etc/nats/nats.conf >/dev/null
  port=$(docker port "$name" 4222/tcp | head -n 1 | sed 's/.*://')
  for _ in $(seq 50); do
    docker logs "$name" 2>&1 | grep -q "Server is ready" && break
    sleep 0.2
  done
  timeout 120 python3 -B "$HERE/attacks.py" "$port" "$mode" || { docker logs "$name" 2>&1 | tail -n 20; return 1; }
  docker rm -f "$name" >/dev/null
}

rc=0
for stack in compose/config dev/nats; do
  echo "## $stack (one node)"
  mkdir -p "$work/${stack%/*}"
  cp "$DEPLOY/$stack/nats.conf" "$DEPLOY/$stack/nats-accounts.conf" "$work/${stack%/*}/"
  probe "$work/${stack%/*}" single || rc=1
  docker rm -f "$name" >/dev/null 2>&1 || true
done

echo "## two nodes"
mkdir "$work/two"
cp "$DEPLOY/compose/config/nats.conf" "$work/two/"
python3 -B "$DEPLOY/tools/nats-accounts.py" a b >"$work/two/nats-accounts.conf"
probe "$work/two" two || rc=1
exit $rc
