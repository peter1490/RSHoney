#!/usr/bin/env bash
# Capture the reference from a client container on its lab network.
#
#   lab/refs/strongswan-6.0.1/capture/run.sh [OUT_DIR] [GROUP...]
#       default OUT_DIR lab/out/strongswan-6.0.1, default every group
#
# Each group of capture.py runs against the instance it needs; groups that depend on the state
# of the daemon (half-open thresholds, timers) get a freshly started one. The client image
# (rsh-proto-ike-capture:1) is built from ../client if it is missing. About half an hour, much of
# it waiting out timers. The ike-scan runs are in ikescan.sh.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REFDIR="$(cd "$HERE/.." && pwd)"
source "$HERE/../../../lib.sh"
REF=strongswan-6.0.1
OUT="${1:-$LAB_OUT/$REF}"
[[ $# -gt 0 ]] && shift
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
IMAGE="${CLIENT_IMAGE:-rsh-proto-ike-capture:1}"
NET="$(lab_project "$REF")_lab"
CERTS="$LAB_CERTS/northwind/strongswan"

"$REFDIR/prepare.sh"
docker image inspect "$IMAGE" >/dev/null 2>&1 || docker build -t "$IMAGE" "$REFDIR/client" >&2

# group:instance:fresh
PLAN=(
  v2-init:survey:no v2-errors:survey:no v2-duplicate:survey:no v2-auth:survey:no
  v2-natt:survey:no v1-main:survey:no v1-main-full:survey:no v1-aggr:survey:no
  v1-aggr-noaggr:noaggr:no v2-cookie:a:yes v2-cookie-rules:a:yes v2-timers:a:yes
  v1-flood:a:yes v1-timers:a:yes v1-timers-am:a:yes v1-timers-mm4:a:yes
  v1-timers-xauth:a:yes dpd:dpd:yes probes:survey:no v2-followup:survey:yes
  v2-stray:survey:no v2-first:survey:no v1-followup:survey:yes v1-xauth-followup:survey:yes
  v2-cookie-hold:a:yes v1-edges:survey:yes v2-edges:survey:yes
  v1-established:a:yes v1-odd:survey:yes v2-more-init:survey:no
  v2-more:survey:yes v1-large:survey:no v1-quick:survey:yes
)
address() {
  case "$1" in
    a) echo 10.231.24.10 ;; survey) echo 10.231.24.11 ;;
    noaggr) echo 10.231.24.12 ;; dpd) echo 10.231.24.13 ;;
  esac
}
want() {
  [[ $# -eq 1 ]] && return 0
  local g="$1"; shift
  local w
  for w in "$@"; do [[ "$w" == "$g" ]] && return 0; done
  return 1
}

trap '"$REFDIR/run.sh" down >&2 || true' EXIT
declare -A up=()
for entry in "${PLAN[@]}"; do
  IFS=: read -r group instance fresh <<<"$entry"
  want "$group" "$@" || continue
  if [[ $fresh == yes || -z ${up[$instance]:-} ]]; then
    "$REFDIR/run.sh" up "$instance" >&2
    up[$instance]=1
  fi
  g="$group"; only=""
  [[ "$group" == v1-aggr-noaggr ]] && { g=v1-aggr; only="ok,unknown-id"; }
  docker run --rm --name rsh-proto-ike-capture --network "$NET" --ip 10.231.24.50 \
    --cap-drop NET_RAW --ulimit core=1:1 \
    -v "$HERE:/capture:ro" -v "$CERTS:/certs:ro" -v "$OUT:/out" "$IMAGE" \
    python3 -B /capture/capture.py --target "$(address "$instance")" --group "$g" \
    --only "$only" --out "/out/$group.json" >&2
  # The reference's own log of the group, for the reader (not part of the capture).
  docker logs "$(lab_project "$REF")-$instance-1" 2>&1 | grep -v "failed to load" \
    >"$OUT/$group.charon.log" || true
done
{
  docker run --rm --name rsh-proto-ike-versions "$IMAGE" sh -c \
    "dpkg-query -W -f '\${Package} \${Version}\n' ike-scan python3 python3-cryptography charon-systemd"
  docker run --rm --name rsh-proto-ike-versions --entrypoint /bin/sh rshlab/strongswan:6.0.1-6-deb13u7 \
    -c "dpkg-query -W -f '\${Package} \${Version}\n' charon-systemd strongswan-swanctl strongswan-libcharon libstrongswan libstrongswan-standard-plugins libcharon-extauth-plugins libssl3t64; grep -v '^#' /etc/debian_version"
  docker image inspect rshlab/strongswan:6.0.1-6-deb13u7 --format 'server image {{.Id}} {{.Architecture}} created {{.Created}}'
  docker image inspect "$IMAGE" --format 'client image {{.Id}} {{.Architecture}} created {{.Created}}'
  uname -r
  date -u +%Y-%m-%dT%H:%M:%SZ
} >"$OUT/versions.txt"
echo "lab: captured into $OUT" >&2
