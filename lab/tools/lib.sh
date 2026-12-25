# Helpers for the lab tool wrappers. Sourced; needs lab/lib.sh.
# shellcheck shell=bash disable=SC2034  # variables are used by the scripts that source this file
# shellcheck source=../lib.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/lib.sh"

TOOLS_DIR="$LAB_DIR/tools"
TOOLS_CACHE="$LAB_CACHE/tools"
WEBTOOLS_IMAGE="rshlab/webtools:whatweb0.6.4-nuclei3.11.1"
NMAP_IMAGE="instrumentisto/nmap:7.98@sha256:96f6ed194519b62421a1a1c57809e65a7f94d2aa1c8c25676f247e5e148c0827"
WPSCAN_IMAGE="wpscanteam/wpscan:v4.2.1@sha256:428abd3f648d7b1f19961fb6f9130fd0be2bc2afd0bc4cf9c57a53c990f8720d"
NUCLEI_TEMPLATES="$TOOLS_CACHE/nuclei-templates-10.5.4"
# Public honeypot-detection templates besides those of the nuclei templates (tools.lock).
HONEYPOT_TEMPLATES="$TOOLS_CACHE/honeypots-detection-b2a194f8"

# tool_lock <file>: "<sha256> <url>" for a tools.lock entry.
tool_lock() {
  awk -v f="$1" '$1 == f { print $2, $3 }' "$TOOLS_DIR/tools.lock"
}

# tool_fetch <file>: fetch a tools.lock entry into the cache and print its path.
tool_fetch() {
  local entry sha url
  entry="$(tool_lock "$1")"; [[ -n "$entry" ]] || lab_die "no tools.lock entry for $1"
  sha="${entry%% *}"; url="${entry#* }"
  lab_fetch "$url" "$sha" "$TOOLS_CACHE/$1"
  echo "$TOOLS_CACHE/$1"
}

# tool_target <ref> <variant>: resolve a running lab instance from its target.yaml.
# <ref> may be cand-<name>, a candidate put behind the lab gateway by lab/candidate.sh (its
# target is lab/out/candidates/<name>/target.yaml; the variant is ignored).
# Sets T_REF T_VARIANT T_FILE T_HOST T_SERVICE T_NETWORK T_CONTAINER T_IP T_ENDPOINTS (name=host:port ...).
# Refuses anything that is not a running rshlab container on an internal rshlab network.
tool_target() {
  T_REF="$1"; T_VARIANT="$(echo "${2:-a}" | tr '[:upper:]' '[:lower:]')"
  if [[ "$T_REF" == cand-* ]]; then
    local cand="${T_REF#cand-}"
    [[ "$cand" =~ ^[a-z0-9][a-z0-9-]{0,31}$ ]] || lab_die "invalid candidate name '$cand'"
    T_FILE="$LAB_OUT/candidates/$cand/target.yaml"
    [[ -f "$T_FILE" ]] || lab_die "candidate $cand is not up ($T_FILE missing). Start it with: lab/candidate.sh up"
  else
    local dir; dir="$(lab_ref_dir "$T_REF")"
    T_FILE="$dir/$T_VARIANT/target.yaml"
  fi
  [[ -f "$T_FILE" ]] || lab_die "no variant '$T_VARIANT' for $T_REF ($T_FILE missing)"
  T_HOST="$(awk '/^host:/ { print $2; exit }' "$T_FILE")"
  T_SERVICE="$(awk '/^    service:/ { print $2; exit }' "$T_FILE")"
  T_NETWORK="$(awk '/^    network:/ { print $2; exit }' "$T_FILE")"
  T_ENDPOINTS="$(awk '/^    internal_[a-z0-9_]+:/ { k=$1; sub(/^internal_/, "", k); sub(/:$/, "", k); print k "=" $2 }' "$T_FILE" | tr '\n' ' ')"
  [[ -n "$T_SERVICE" && "$T_NETWORK" == rshlab-* ]] || lab_die "$T_FILE: product.deployment.service/network missing"
  [[ "$(docker network inspect -f '{{.Internal}}' "$T_NETWORK" 2>/dev/null)" == "true" ]] \
    || lab_die "network $T_NETWORK is not up (or not internal). Start it with: lab/up.sh $T_REF"
  T_CONTAINER="$(docker ps -q --filter "label=com.docker.compose.project=$(lab_project "$T_REF")" \
    --filter "label=com.docker.compose.service=$T_SERVICE" | head -n1)"
  [[ -n "$T_CONTAINER" ]] || lab_die "service $T_SERVICE of $T_REF is not running. Start it with: lab/up.sh $T_REF"
  T_IP="$(docker inspect -f "{{(index .NetworkSettings.Networks \"$T_NETWORK\").IPAddress}}" "$T_CONTAINER")"
  [[ "$T_IP" =~ ^10\.231\. ]] || lab_die "unexpected address '$T_IP' for $T_SERVICE (expected 10.231.x.x)"
}

# tool_endpoint <name>: host:port of an internal endpoint (http, https, ssh, ...) or empty.
tool_endpoint() {
  local e
  for e in $T_ENDPOINTS; do [[ "${e%%=*}" == "$1" ]] && { echo "${e#*=}"; return 0; }; done
  return 0
}

# tool_outdir <tool>: create and print <root>/<tool>/<ref>-<variant>/<UTC stamp>/, where
# <root> is lab/out/tools or $RSHLAB_TOOL_OUT (rsh-lab measure keeps the runs of one
# measurement together with it).
tool_outdir() {
  local root="${RSHLAB_TOOL_OUT:-$LAB_OUT/tools}"
  local d; d="$root/$1/$T_REF-$T_VARIANT/$(date -u +%Y%m%dT%H%M%SZ)"
  mkdir -p "$d"
  # Tools run as an unprivileged user in their container. A Linux engine keeps the host's
  # owner on a bind mount (Docker Desktop does not), so the run directory is writable.
  chmod 0777 "$d"
  { echo "ref: $T_REF"; echo "variant: $T_VARIANT"; echo "host: $T_HOST"; echo "service: $T_SERVICE";
    echo "address: $T_IP"; echo "network: $T_NETWORK"; echo "endpoints: $T_ENDPOINTS";
    echo "started: $(date -u +%Y-%m-%dT%H:%M:%SZ)"; } > "$d/run.txt"
  echo "$d"
}

# tool_run <tool> <outdir> <image> [docker args --] <command...>
# Runs a tool container attached ONLY to the reference's internal network (no egress),
# with the persona host name pointing at the instance, output mounted at /out.
tool_run() {
  local tool="$1" out="$2" image="$3"; shift 3
  local extra=()
  while [[ $# -gt 0 && "$1" != "--" ]]; do extra+=("$1"); shift; done
  [[ "${1:-}" == "--" ]] && shift
  { echo "image: $image"; printf 'command:'; printf ' %q' "$@"; echo; } >> "$out/run.txt"
  set +e
  docker run --rm --ulimit core=1:1 --name "rshlab-tool-$tool-$$" --network "$T_NETWORK" \
    --add-host "$T_HOST:$T_IP" --memory 1g --pids-limit 512 --security-opt no-new-privileges \
    -v "$out:/out" ${extra[@]+"${extra[@]}"} "$image" "$@" 2>&1 | tee "$out/console.log"
  local rc="${PIPESTATUS[0]}"
  set -e
  { echo "exit: $rc"; echo "finished: $(date -u +%Y-%m-%dT%H:%M:%SZ)"; } >> "$out/run.txt"
  lab_log "$tool output: ${out#"$LAB_DIR/"} (exit $rc)"
  return "$rc"
}
