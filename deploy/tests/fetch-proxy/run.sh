#!/usr/bin/env bash
# The fetch proxy refuses what it must: the role's files are rendered with
# Ansible, then the real tinyproxy runs with them and with the generated zone
# ruleset in a container with its own network namespace (in-container.sh).
# Exit 77 = skipped.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
DEPLOY=$(cd "$HERE/../.." && pwd)
ANSIBLE_IMAGE=${RSH_DEPLOY_ANSIBLE_IMAGE:-rsh-deploy-tools/ansible:local}
TARGET_IMAGE=${RSH_DEPLOY_TARGET_IMAGE:-rsh-deploy-target:trixie}

skip() { echo "SKIP: $*"; exit 77; }
{ command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; } || skip "Docker not available"

build() { # image dockerfile
  docker image inspect "$1" >/dev/null 2>&1 && return 0
  [ "${RSH_DEPLOY_NO_PULL:-0}" = 1 ] && return 1
  docker build -q ${RSH_DEPLOY_HTTPS_PROXY:+--build-arg "http_proxy=$RSH_DEPLOY_HTTPS_PROXY" --build-arg "https_proxy=$RSH_DEPLOY_HTTPS_PROXY"} \
    -t "$1" -f "$2" "$(dirname "$2")" >/dev/null
}
build "$ANSIBLE_IMAGE" "$DEPLOY/tools/ansible-tools.Dockerfile" || skip "cannot build $ANSIBLE_IMAGE"
build "$TARGET_IMAGE" "$DEPLOY/ansible/tests/target.Dockerfile" || skip "cannot build $TARGET_IMAGE"

OUT=$(mktemp -d "${TMPDIR:-/tmp}/rsh-deploy-fetch.XXXXXX")
trap 'rm -rf "$OUT"' EXIT

docker run --rm --name "rsh-deploy-fetch-render-$$" --network none --memory 1g \
  --user "$(id -u):$(id -g)" -e HOME=/tmp -e ANSIBLE_CONFIG=/deploy/ansible/ansible.cfg \
  -v "$DEPLOY:/deploy:ro" -v "$OUT:/out" -w /deploy/ansible "$ANSIBLE_IMAGE" \
  ansible-playbook -i localhost, /deploy/tests/config/render.yml \
  -e rsh_host=localhost -e rsh_role=fetch_proxy -e rsh_render_dir=/out \
  -e 'ansible_python_interpreter={{ ansible_playbook_python }}' \
  -e '{"fetch_proxy_deny_cidrs": ["8.8.8.0/24", "2001:4860::/32"]}' >"$OUT/render.log" 2>&1 ||
  { cat "$OUT/render.log"; echo "FAIL rendering the fetch_proxy role"; exit 1; }
cp "$DEPLOY/ansible/roles/fetch_proxy/files/filter" "$OUT/filter"

# Where the Docker host's kernel has IPv6 off, the sysctls do not exist and
# runc refuses the container that names them.
ipv6=()
if docker run --rm --network none --entrypoint test "$TARGET_IMAGE" -d /proc/sys/net/ipv6; then
  ipv6=(--sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.default.disable_ipv6=0)
fi

docker run --rm --name "rsh-deploy-fetch-proxy-$$" --network none --memory 512m --pids-limit 256 \
  --ulimit core=1:1 --cap-add NET_ADMIN --device /dev/net/tun \
  ${ipv6[@]+"${ipv6[@]}"} \
  -v "$OUT:/render:ro" -v "$HERE/in-container.sh:/test.sh:ro" \
  -v "$DEPLOY/ansible/inventories/prod/zone-rules/z2_fetch_egress.nft:/zone.nft:ro" \
  --entrypoint bash "$TARGET_IMAGE" /test.sh
