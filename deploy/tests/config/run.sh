#!/usr/bin/env bash
# Renders every configuration deploy/ ships and has the real binaries parse it
# (check.py, in a throw-away container without network).
#
#   deploy/tests/config/run.sh
#   RSH_UNITS_OUT=DIR deploy/tests/config/run.sh   # also writes the rendered units
#
# The sensor cloud-init documents are rendered first, with the pinned OpenTofu
# (cloudinit/main.tf: local modules only, so without network).
#
# Binaries: see ../bins.sh. They run in a Linux container and, for two key
# commands, on this machine. Where this machine cannot run Linux binaries
# (macOS), name its own build of rsh-edge and rsh-api in RSH_HOST_BIN_DIR.
# Images: the Ansible tools image (built when absent)
# and OpenTofu (pulled by digest when absent).
# Exit 0: all pass. 77: cannot run here (Docker, cargo or the image missing).
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
DEPLOY=$(cd "$HERE/../.." && pwd)
REPO=$(cd "$DEPLOY/.." && pwd)
IMAGE=${RSH_DEPLOY_ANSIBLE_IMAGE:-rsh-deploy-tools/ansible:local}
# Same pin as validate.sh.
IMG_TOFU="ghcr.io/opentofu/opentofu:1.13.11@sha256:5223c0208298aa2af371ed072cb2401b60823c5508e56060d0b89d60c19a691f"
IMG_KUSTOMIZE="registry.k8s.io/kustomize/kustomize:v5.8.3@sha256:429eda4a1c76a7de458d0c4ca3ded9b5d764899ff6bdaeccc1d98b1b6ee873e4"

skip() { echo "SKIP: $*"; exit 77; }
# shellcheck source=../build-proxy.sh
. "$HERE/../build-proxy.sh"

docker info >/dev/null 2>&1 || skip "Docker not available"
if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  [ "${RSH_DEPLOY_NO_PULL:-0}" = 1 ] && skip "image $IMAGE absent"
  docker build -q ${BUILD_PROXY[@]+"${BUILD_PROXY[@]}"} -f "$DEPLOY/tools/ansible-tools.Dockerfile" -t "$IMAGE" "$DEPLOY/tools" >/dev/null ||
    skip "cannot build $IMAGE (offline?)"
fi

for image in "$IMG_TOFU" "$IMG_KUSTOMIZE"; do
  if ! docker image inspect "$image" >/dev/null 2>&1; then
    [ "${RSH_DEPLOY_NO_PULL:-0}" = 1 ] && skip "image $image absent"
    docker pull -q "$image" >/dev/null || skip "cannot pull $image (offline?)"
  fi
done

# shellcheck source=../bins.sh
. "$HERE/../bins.sh"
HOST_BIN=${RSH_HOST_BIN_DIR:-$BIN}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT # it holds throw-away private keys
"$HOST_BIN/rsh-edge" genkey "$work/farm.key" >/dev/null
farm_public_key=$("$HOST_BIN/rsh-edge" pubkey "$work/farm.key")
control_public_key=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n' >"$work/signing.key" &&
  RSH_API_SIGNING_KEY_FILE="$work/signing.key" "$HOST_BIN/rsh-api" --print-signing-key |
  python3 -I -c 'import json,sys; print(json.load(sys.stdin)["public_key"])')
docker run --rm --name "rsh-deploy-config-tofu-$$" --network none --memory 1g --entrypoint sh \
  -e TF_IN_AUTOMATION=1 -e TF_VAR_farm_public_key="$farm_public_key" \
  -e TF_VAR_control_public_key="$control_public_key" \
  -v "$DEPLOY/tofu:/src/tofu:ro" -v "$HERE/cloudinit:/src/tests/config/cloudinit:ro" "$IMG_TOFU" -ec '
    mkdir -p /tmp/w/tests/config && cp -r /src/tofu /tmp/w/tofu && cp -r /src/tests/config/cloudinit /tmp/w/tests/config/
    cd /tmp/w/tests/config/cloudinit
    tofu init -backend=false -input=false -no-color >&2
    tofu apply -auto-approve -input=false -no-color >&2
    tofu output -json
  ' >"$work/cloudinit.json" 2>"$work/tofu.log" || { cat "$work/tofu.log" >&2; exit 1; }
chmod 644 "$work/cloudinit.json"

# What each overlay deploys, patches included.
mkdir "$work/k8s"
for env in dev prod; do
  docker run --rm --name "rsh-deploy-config-kustomize-$env-$$" --network none --memory 512m \
    --cap-drop ALL --ulimit core=1:1 -v "$DEPLOY/k8s:/k8s:ro" "$IMG_KUSTOMIZE" \
    build "/k8s/overlays/$env" >"$work/k8s/$env.yaml"
done
chmod -R go+rX "$work/k8s"

# Root in the container (the roles and the init job set owners and modes), with
# only what that needs; nothing is written outside it.
units=()
if [ -n "${RSH_UNITS_OUT:-}" ]; then
  mkdir -p "$RSH_UNITS_OUT"
  units=(-v "$(cd "$RSH_UNITS_OUT" && pwd):/units-out")
fi

docker run --rm --name "rsh-deploy-config-check-$$" --network none --memory 2g --pids-limit 512 \
  --user 0:0 --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER \
  --cap-add SETUID --cap-add SETGID --security-opt no-new-privileges \
  -v "$REPO/deploy:/repo/deploy:ro" -v "$REPO/crates:/repo/crates:ro" -v "$REPO/profiles:/repo/profiles:ro" \
  -v "$REPO/twins:/repo/twins:ro" \
  -v "$BIN:/bin-rsh:ro" \
  -v "$work/cloudinit.json:/cloudinit.json:ro" -v "$work/k8s:/k8s-rendered:ro" \
  ${units[@]+"${units[@]}"} --ulimit core=1:1 \
  "$IMAGE" python3 -B /repo/deploy/tests/config/check.py
