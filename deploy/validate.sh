#!/usr/bin/env bash
# deploy/validate.sh — every offline check of the deployment code, one at a
# time, one line per check: PASS, FAIL or SKIP (with the reason).
#
#   deploy/validate.sh            run everything available
#   deploy/validate.sh --strict   a SKIP counts as a failure (CI with Docker);
#                                 role-convergence and backup-restore, not set
#                                 up in CI, are left out
#   deploy/validate.sh --list     list the checks
#   deploy/validate.sh CHECK...   run only these checks
#
# config-render, runbooks and seed-job run the real binaries: from $RSH_BIN_DIR (a cargo
# target/debug directory) when set, otherwise they are built with cargo. On macOS
# give Linux binaries there and this machine's own in $RSH_HOST_BIN_DIR.
# RSH_DEPLOY_NO_PRIVILEGED=1 skips the checks that start privileged containers
# or add SYS_ADMIN: twin-egress, nft-drift, farm-guard, and role-convergence
# (which also mounts the Docker socket).
# RSH_DEPLOY_HTTPS_PROXY / RSH_DEPLOY_CA_BUNDLE: the HTTPS proxy (as a
# container sees it) and CA file for `tofu init`, where there is no direct
# access to the provider registry. The proxy is given to image builds too.
#
# Needs bash and Python 3.11+ (no third-party package). Container checks use
# small pinned tool images, one at a time, with no network (--network none)
# except `tofu init`, which downloads the pinned provider plugins once into
# the Docker volume rsh-deploy-tofu-plugins. Without Docker they are skipped.
# Nothing here talks to a provider API or needs a credential.
#
# Exit status: 0 when nothing failed, 1 otherwise. Logs of failed checks are
# printed; RSH_DEPLOY_VERBOSE=1 prints every log.
set -uo pipefail

DEPLOY=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$DEPLOY/.." && pwd)

# Pinned tool images (the digests are what is verified, the tags are labels).
IMG_TOFU="ghcr.io/opentofu/opentofu:1.13.11@sha256:5223c0208298aa2af371ed072cb2401b60823c5508e56060d0b89d60c19a691f"
IMG_CONFTEST="openpolicyagent/conftest:v0.71.1@sha256:0e77cdf7c1fcde035f3c579e4aaa6664ee2a8be5777eaa9af9f520cdd02280c0"
IMG_KUBECONFORM="ghcr.io/yannh/kubeconform:v0.8.0-alpine@sha256:6b90a5f23d846140ce0194fe050b1995e546eba938f3a6bf10c039dd5e24588f"
IMG_KUSTOMIZE="registry.k8s.io/kustomize/kustomize:v5.8.3@sha256:429eda4a1c76a7de458d0c4ca3ded9b5d764899ff6bdaeccc1d98b1b6ee873e4"
IMG_HADOLINT="hadolint/hadolint:v2.16.1@sha256:e34c5043282e5d76212d5aff8e0cf002fb9348d6ccf19bd487b4a4675a16ff6d"
# Built locally from deploy/tools/*.Dockerfile.
IMG_NETTEST="rsh-deploy-nettest:local"          # ~30 MB, built on demand
IMG_ANSIBLE="rsh-deploy-tools/ansible:local"    # ~1 GB, never built here
TOFU_CACHE_VOLUME="rsh-deploy-tofu-plugins"

STRICT=0
VERBOSE=${RSH_DEPLOY_VERBOSE:-0}
# shellcheck source=tests/build-proxy.sh
. "$DEPLOY/tests/build-proxy.sh"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/rsh-deploy-validate.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
PASS=0; FAIL=0; SKIP=0
declare -a SUMMARY=()

CHECKS=(
  zone-model zone-unit-tests zone-conformance zone-negative-fixtures
  nft-syntax nft-drift farm-guard twin-egress twin-slots
  tofu-fmt tofu-validate-test
  k8s-render k8s-schemas k8s-zone-conformance
  policy-unit-tests policy-k8s policy-zonerules policy-tofu policy-ansible
  shell-syntax dockerfile-lint build-proxy
  config-render systemd-units docker-daemon fetch-proxy alert-rules runbooks
  nats-permissions ansible-lint role-convergence backup-restore rotate-bundle-key seed-job
)
[ ! -f "$DEPLOY/ansible/tests/kill-switch-test.sh" ] || CHECKS+=(kill-switch)
# Checks left out of a --strict run: CI does not build or pull the images they
# need, or cannot run them as root on Linux (README.md, "Tests and evidence").
# Naming one runs it.
UNPROVEN=(role-convergence backup-restore twin-slots)

have_docker() { command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; }
have_image() { docker image inspect "$1" >/dev/null 2>&1; }
python_ok() { command -v python3 >/dev/null 2>&1 && python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)'; }

# Pulls a pinned tool image if it is missing (registry access only).
need_image() {
  have_image "$1" && return 0
  [ "${RSH_DEPLOY_NO_PULL:-0}" = 1 ] && return 1
  docker pull -q "$1" >/dev/null 2>&1
}

record() { # status name detail
  local line
  line=$(printf '%-4s  %-24s %s' "$1" "$2" "$3")
  echo "$line"
  SUMMARY+=("$line")
  case "$1" in PASS) PASS=$((PASS + 1)) ;; FAIL) FAIL=$((FAIL + 1)) ;; SKIP) SKIP=$((SKIP + 1)) ;; esac
}

# run_check NAME DETAIL COMMAND...   (exit 0 PASS, 77 SKIP, else FAIL)
run_check() {
  local name=$1 detail=$2; shift 2
  local log="$WORK/$name.log" rc
  # Each check runs in a subshell: `skip` and failures end the check only.
  ( "$@" ) >"$log" 2>&1; rc=$?
  if [ $rc = 0 ]; then
    record PASS "$name" "$detail"
  elif [ $rc = 77 ]; then
    record SKIP "$name" "$(tail -n 1 "$log")"
  else
    record FAIL "$name" "$detail (exit $rc)"
    sed 's/^/      | /' "$log" | tail -n 40
  fi
  [ "$VERBOSE" = 1 ] && [ $rc = 0 ] && sed 's/^/      | /' "$log"
  return 0
}

skip() { echo "$*"; exit 77; }   # only ever called inside a check's subshell

# ----------------------------------------------------------------- zone model
c_zone_model() { python_ok || skip "Python 3.11+ not found"; python3 "$DEPLOY/zones/zonectl.py" check-model; }
c_zone_unit_tests() { python_ok || skip "Python 3.11+ not found"; python3 -m unittest discover -s "$DEPLOY/zones/tests"; }
c_zone_conformance() { python_ok || skip "Python 3.11+ not found"; python3 "$DEPLOY/zones/zonectl.py" check; }
c_zone_negative_fixtures() {
  python_ok || skip "Python 3.11+ not found"
  python3 "$DEPLOY/zones/zonectl.py" check-fixture "$DEPLOY"/zones/tests/fixtures/bad-*.yaml
  [ $? = 1 ]   # 1 = every bad fixture was caught; 3 = one slipped through
}

# ----------------------------------------------------------------- host rulesets
ensure_nettest() {
  have_image "$IMG_NETTEST" && return 0
  [ "${RSH_DEPLOY_NO_PULL:-0}" = 1 ] && return 1
  docker build -q ${BUILD_PROXY[@]+"${BUILD_PROXY[@]}"} -t "$IMG_NETTEST" -f "$DEPLOY/tools/nettest.Dockerfile" "$DEPLOY/tools" >/dev/null 2>&1
}
c_nft_syntax() {
  have_docker || skip "Docker not available"
  ensure_nettest || skip "cannot build $IMG_NETTEST (offline?)"
  docker run --rm --name "rsh-deploy-nftcheck-$$" --network none --cap-add NET_ADMIN \
    -v "$DEPLOY:/deploy:ro" "$IMG_NETTEST" -c '
      rc=0
      for f in /deploy/ansible/inventories/*/zone-rules/*.nft /deploy/ansible/roles/twin_host/files/*.nft; do
        if nft -c -f "$f"; then echo "ok $f"; else echo "FAIL $f"; rc=1; fi
      done
      exit $rc'
}
c_nft_drift() {
  [ "${RSH_DEPLOY_NO_PRIVILEGED:-0}" != 1 ] || skip "RSH_DEPLOY_NO_PRIVILEGED=1: needs SYS_ADMIN in a container"
  have_docker || skip "Docker not available"
  ensure_nettest || skip "cannot build $IMG_NETTEST (offline?)"
  "$DEPLOY/tests/nft-drift/run.sh" "$IMG_NETTEST"
}
c_farm_guard() {
  [ "${RSH_DEPLOY_NO_PRIVILEGED:-0}" != 1 ] || skip "RSH_DEPLOY_NO_PRIVILEGED=1: needs SYS_ADMIN in a container"
  have_docker || skip "Docker not available"
  ensure_nettest || skip "cannot build $IMG_NETTEST (offline?)"
  "$DEPLOY/tests/farm-guard/run.sh" "$IMG_NETTEST"
}
c_twin_egress() {
  [ "${RSH_DEPLOY_NO_PRIVILEGED:-0}" != 1 ] || skip "RSH_DEPLOY_NO_PRIVILEGED=1: needs a privileged container"
  have_docker || skip "Docker not available"
  ensure_nettest || skip "cannot build $IMG_NETTEST (offline?)"
  "$DEPLOY/ansible/tests/twin-egress-test.sh" "$IMG_NETTEST"
}

# ----------------------------------------------------------------- OpenTofu
c_tofu_fmt() {
  have_docker || skip "Docker not available"
  need_image "$IMG_TOFU" || skip "image $IMG_TOFU not available"
  docker run --rm --name "rsh-deploy-tofu-fmt-$$" --network none --entrypoint tofu \
    -v "$DEPLOY/tofu:/tofu:ro" -w /tofu "$IMG_TOFU" fmt -check -recursive -diff .
}
c_tofu_validate_test() {
  have_docker || skip "Docker not available"
  need_image "$IMG_TOFU" || skip "image $IMG_TOFU not available"
  docker volume create "$TOFU_CACHE_VOLUME" >/dev/null
  # `tofu init` is the one step that needs the network. Behind an HTTPS proxy,
  # name it (as a container sees it) and the CA it re-signs with.
  local net=()
  [ -z "${RSH_DEPLOY_HTTPS_PROXY:-}" ] || net+=(-e "HTTPS_PROXY=$RSH_DEPLOY_HTTPS_PROXY" -e "HTTP_PROXY=$RSH_DEPLOY_HTTPS_PROXY")
  [ -z "${RSH_DEPLOY_CA_BUNDLE:-}" ] || net+=(-v "$RSH_DEPLOY_CA_BUNDLE:/etc/rsh-ca.pem:ro" -e SSL_CERT_FILE=/etc/rsh-ca.pem)
  docker run --rm --name "rsh-deploy-tofu-$$" --entrypoint sh -e TF_PLUGIN_CACHE_DIR=/cache \
    ${net[@]+"${net[@]}"} \
    -e TF_IN_AUTOMATION=1 -v "$TOFU_CACHE_VOLUME:/cache" -v "$DEPLOY/tofu:/src:ro" "$IMG_TOFU" -c '
      cp -r /src /w && cd /w || exit 1
      rc=0
      for d in roots/* modules/zone-rules modules/sensor-cloudinit modules/hcloud/* modules/scaleway/* modules/google/*; do
        (
          cd "$d" || exit 1
          if ! tofu init -backend=false -input=false -lockfile=readonly >/tmp/init 2>&1 && \
             ! tofu init -backend=false -input=false >/tmp/init 2>&1; then
            if grep -q "Failed to query available provider packages\|could not connect\|no such host" /tmp/init; then
              echo "OFFLINE $d"; exit 77
            fi
            cat /tmp/init; exit 1
          fi
          tofu validate -no-color || exit 1
          if [ -d tests ]; then tofu test -no-color || exit 1; fi
          echo "ok $d"
        ); r=$?
        [ $r = 77 ] && { echo "provider plugins not cached and no registry access"; exit 77; }
        [ $r = 0 ] || rc=1
      done
      exit $rc'
}

# ----------------------------------------------------------------- Kubernetes
c_k8s_render() {
  have_docker || skip "Docker not available"
  need_image "$IMG_KUSTOMIZE" || skip "image $IMG_KUSTOMIZE not available"
  local e rc=0
  for e in dev prod; do
    docker run --rm --name "rsh-deploy-kustomize-$$" --network none -v "$DEPLOY/k8s:/k8s:ro" \
      "$IMG_KUSTOMIZE" build "/k8s/overlays/$e" >"$WORK/render-$e.yaml" || rc=1
    echo "$e: $(grep -c '^kind:' "$WORK/render-$e.yaml") objects"
  done
  return $rc
}
rendered() { [ -s "$WORK/render-dev.yaml" ] && [ -s "$WORK/render-prod.yaml" ]; }
c_k8s_schemas() {
  have_docker || skip "Docker not available"
  rendered || skip "no rendered manifests (k8s-render did not run)"
  need_image "$IMG_KUBECONFORM" || skip "image $IMG_KUBECONFORM not available"
  docker run --rm --name "rsh-deploy-kubeconform-$$" --network none -v "$DEPLOY/k8s/schemas:/schemas:ro" \
    -v "$WORK:/r:ro" "$IMG_KUBECONFORM" -strict -summary \
    -schema-location '/schemas/{{ .ResourceKind }}{{ .KindSuffix }}.json' \
    -schema-location '/schemas/{{ .Group }}/{{ .ResourceKind }}_{{ .ResourceAPIVersion }}.json' \
    /r/render-dev.yaml /r/render-prod.yaml
}
c_k8s_zone_conformance() {
  python_ok || skip "Python 3.11+ not found"
  rendered || skip "no rendered manifests (k8s-render did not run)"
  python3 "$DEPLOY/zones/zonectl.py" check-rendered --env dev "$WORK/render-dev.yaml" &&
    python3 "$DEPLOY/zones/zonectl.py" check-rendered --env prod "$WORK/render-prod.yaml"
}

# ----------------------------------------------------------------- policies
conftest() {
  docker run --rm --name "rsh-deploy-conftest-$$" --network none -v "$DEPLOY:/deploy:ro" -v "$WORK:/r:ro" \
    -w /deploy "$IMG_CONFTEST" "$@"
}
conftest_ready() { have_docker || return 1; need_image "$IMG_CONFTEST"; }
c_policy_unit_tests() { conftest_ready || skip "Docker or $IMG_CONFTEST not available"; conftest verify --no-color --policy policy; }
c_policy_k8s() {
  conftest_ready || skip "Docker or $IMG_CONFTEST not available"
  rendered || skip "no rendered manifests (k8s-render did not run)"
  conftest test --no-color --policy policy/k8s --namespace rsh.k8s /r/render-dev.yaml /r/render-prod.yaml
}
c_policy_zonerules() {
  conftest_ready || skip "Docker or $IMG_CONFTEST not available"
  local files
  files=$(cd "$DEPLOY" && find tofu/zone-rules -name '*.json' | sort)
  # shellcheck disable=SC2086
  conftest test --no-color --policy policy/zonerules --namespace rsh.zonerules $files
}
c_policy_tofu() {
  conftest_ready || skip "Docker or $IMG_CONFTEST not available"
  local files
  files=$(cd "$DEPLOY" && find tofu -name '*.tf' -not -path '*/.terraform/*' | sort)
  # shellcheck disable=SC2086
  conftest test --no-color --parser hcl2 --policy policy/tofu --namespace rsh.tofu $files
}
c_policy_ansible() {
  conftest_ready || skip "Docker or $IMG_CONFTEST not available"
  local files
  files=$(cd "$DEPLOY" && find ansible/inventories ansible/roles/*/defaults ansible/tests -name '*.yml' | sort)
  # shellcheck disable=SC2086
  conftest test --no-color --combine --policy policy/ansible --namespace rsh.ansible $files
}

# ----------------------------------------------------------------- configurations, units, runbooks
# Every configuration we ship, rendered and parsed by the real binaries.
c_config_render() { RSH_UNITS_OUT="$WORK/units" "$DEPLOY/tests/config/run.sh"; }
c_systemd_units() { "$DEPLOY/tests/units/run.sh" "$WORK/units"; }
c_docker_daemon() {
  command -v dockerd >/dev/null 2>&1 || skip "dockerd not found"
  dockerd --validate --config-file "$DEPLOY/ansible/roles/twin_host/files/daemon.json"
}
c_fetch_proxy() { "$DEPLOY/tests/fetch-proxy/run.sh"; }
c_alert_rules() { "$DEPLOY/tests/monitoring/run.sh"; }
c_nats_permissions() { "$DEPLOY/tests/nats/run.sh"; }
# playbooks/kill-switch.yml against a container with its own network namespace
# (NET_ADMIN, no network, not privileged).
c_kill_switch() {
  local image=rsh-deploy-killswitch:local
  have_docker || skip "Docker not available"
  if ! have_image "$image"; then
    [ "${RSH_DEPLOY_NO_PULL:-0}" != 1 ] || skip "image $image absent"
    docker build -q ${BUILD_PROXY[@]+"${BUILD_PROXY[@]}"} -t "$image" -f "$DEPLOY/ansible/tests/kill-switch.Dockerfile" "$DEPLOY/ansible/tests" \
      >/dev/null || skip "cannot build $image (offline?)"
  fi
  bash "$DEPLOY/ansible/tests/kill-switch-test.sh" "$image"
}
c_runbooks() { "$DEPLOY/tests/runbooks/run.sh"; }
c_twin_slots() {
  if [ "$(uname -s)" != Linux ] || [ "$(id -u)" != 0 ]; then
    skip "needs root on Linux (the KVM VM of lab/kvm)"
  fi
  python3 "$DEPLOY/tests/twin-slots/test_zone_slots.py" -v &&
    python3 "$DEPLOY/twinhost/tests/test_check_unit.py" -v
}
# The runbook's commands against compose.yaml, with stand-in images.
c_rotate_bundle_key() { "$DEPLOY/tests/rotate-bundle-key/run.sh"; }
c_seed_job() { "$DEPLOY/tests/seed/run.sh"; }

# ----------------------------------------------------------------- scripts, images
c_shell_syntax() {
  local f rc=0
  for f in "$DEPLOY/validate.sh" "$DEPLOY"/ansible/tests/*.sh "$DEPLOY"/tests/*.sh "$DEPLOY"/tests/*/*.sh \
    "$DEPLOY"/compose/*.sh "$DEPLOY"/compose/bootstrap/*.sh "$DEPLOY"/backup/*.sh "$DEPLOY"/tools/*.sh \
    "$DEPLOY/ansible/roles/twin_host/files/rsh-twin-egress-selftest"; do
    bash -n "$f" && echo "ok $f" || rc=1
  done
  # Compiled in memory: nothing is written into the tree.
  python_ok && { python3 -B -c 'import ast, sys
for p in sys.argv[1:]:
    ast.parse(open(p, encoding="utf-8").read(), p)' "$DEPLOY/zones/zonectl.py" "$DEPLOY/zones/miniyaml.py" \
    "$DEPLOY/ansible/plugins/lookup/rsh_secret.py" "$DEPLOY"/tools/*.py "$DEPLOY"/tests/*/*.py || rc=1; }
  return $rc
}
# Every image the checks build gets the proxy (a stand-in docker records the builds).
c_build_proxy() { "$DEPLOY/tests/build-proxy/run.sh"; }
c_dockerfile_lint() {
  have_docker || skip "Docker not available"
  need_image "$IMG_HADOLINT" || skip "image $IMG_HADOLINT not available"
  local f rc=0
  for f in tools/nettest.Dockerfile tools/ansible-tools.Dockerfile ansible/tests/target.Dockerfile \
    ansible/tests/kill-switch.Dockerfile; do
    docker run --rm -i --name "rsh-deploy-hadolint-$$" --network none "$IMG_HADOLINT" hadolint - <"$DEPLOY/$f" && echo "ok $f" || rc=1
  done
  return $rc
}

# ----------------------------------------------------------------- Ansible (large images)
c_ansible_lint() {
  have_docker || skip "Docker not available"
  have_image "$IMG_ANSIBLE" || skip "image $IMG_ANSIBLE absent (~1 GB; build deploy/tools/ansible-tools.Dockerfile to enable)"
  docker run --rm --name "rsh-deploy-ansible-lint-$$" --network none -v "$DEPLOY:/deploy:ro" -w /deploy/ansible \
    -e ANSIBLE_CONFIG=/deploy/ansible/ansible.cfg -e HOME=/tmp "$IMG_ANSIBLE" sh -c '
      ansible-playbook --syntax-check -i inventories/prod/hosts.yml playbooks/*.yml && ansible-lint --offline'
}
c_backup_restore() {
  have_docker || skip "Docker not available"
  "$DEPLOY/tests/backup/run.sh" dev && "$DEPLOY/tests/backup/run.sh" compose
}
c_role_convergence() {
  [ "${RSH_DEPLOY_NO_PRIVILEGED:-0}" != 1 ] || skip "RSH_DEPLOY_NO_PRIVILEGED=1: needs privileged containers and the Docker socket"
  have_docker || skip "Docker not available"
  "$DEPLOY/ansible/tests/run-role-tests.sh"
}

# ----------------------------------------------------------------- main
selected=()
for a in "$@"; do
  case "$a" in
    --strict) STRICT=1 ;;
    --list) printf '%s\n' "${CHECKS[@]}"; exit 0 ;;
    -h|--help) sed -n '2,29p' "$0"; exit 0 ;;
    *) selected+=("$a") ;;
  esac
done
if [ ${#selected[@]} -eq 0 ]; then
  for name in "${CHECKS[@]}"; do
    if [ $STRICT = 1 ] && [[ " ${UNPROVEN[*]} " == *" $name "* ]]; then
      echo "NOTE  $name: not set up in CI, left out of --strict"
    else
      selected+=("$name")
    fi
  done
fi

echo "RSHoney deploy validation ($(date -u +%Y-%m-%dT%H:%M:%SZ))"
for name in "${selected[@]}"; do
  fn="c_${name//-/_}"
  if ! declare -F "$fn" >/dev/null; then record FAIL "$name" "unknown check (see --list)"; continue; fi
  case "$name" in
    zone-model) d="zones.yaml: zones, flows, invariants" ;;
    zone-unit-tests) d="unit tests of zonectl and miniyaml" ;;
    zone-conformance) d="generated artefacts permit only listed flows, no drift" ;;
    zone-negative-fixtures) d="every bad fixture is caught" ;;
    nft-syntax) d="nft -c on the generated host rulesets" ;;
    nft-drift) d="tools/nft-drift.sh tells a changed host firewall" ;;
    farm-guard) d="compose farm cannot reach out, client addresses kept" ;;
    twin-egress) d="twin network containment in containers" ;;
    twin-slots) d="the zone ruleset and twin-net.sh, in network namespaces" ;;
    tofu-fmt) d="tofu fmt -check" ;;
    tofu-validate-test) d="tofu validate + tofu test (mocked providers)" ;;
    k8s-render) d="kustomize build dev and prod" ;;
    k8s-schemas) d="kubeconform -strict, vendored schemas" ;;
    k8s-zone-conformance) d="rendered NetworkPolicies and workloads vs zone model" ;;
    policy-unit-tests) d="conftest verify" ;;
    policy-k8s) d="rendered manifests vs project rules" ;;
    policy-zonerules) d="provider firewall rules vs project rules" ;;
    policy-tofu) d="OpenTofu sources vs project rules" ;;
    policy-ansible) d="Ansible data vs project rules" ;;
    shell-syntax) d="bash -n, py_compile" ;;
    dockerfile-lint) d="hadolint" ;;
    build-proxy) d="image builds are given the proxy" ;;
    config-render) d="every shipped configuration, parsed by the real binary" ;;
    systemd-units) d="systemd-analyze verify and security of the rendered units" ;;
    docker-daemon) d="dockerd --validate of the twin hosts' daemon.json" ;;
    fetch-proxy) d="real tinyproxy + nftables refuse what they must" ;;
    alert-rules) d="promtool check and test; metric names vs crates" ;;
    runbooks) d="every command, script, route and alert named exists" ;;
    nats-permissions) d="a farm node's credential against a real nats-server" ;;
    kill-switch) d="playbooks/kill-switch.yml in a container" ;;
    ansible-lint) d="syntax-check + ansible-lint (production profile)" ;;
    role-convergence) d="each role converges twice without change" ;;
    backup-restore) d="backup, data loss and restore on the dev and compose stores" ;;
    rotate-bundle-key) d="the single-host signing-key rotation, run as written" ;;
    seed-job) d="the compose seed job against the real API, with kill switches engaged" ;;
    *) d="" ;;
  esac
  run_check "$name" "$d" "$fn"
done

echo "---"
echo "passed $PASS, failed $FAIL, skipped $SKIP"
[ $FAIL = 0 ] || exit 1
[ $STRICT = 1 ] && [ $SKIP -gt 0 ] && { echo "strict: skipped checks count as failures"; exit 1; }
exit 0
