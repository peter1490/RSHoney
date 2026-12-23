#!/usr/bin/env bash
# Start and stop the lab reference strongswan-6.0.1.
#
#   lab/refs/strongswan-6.0.1/run.sh up [INSTANCE...]     default: a
#   lab/refs/strongswan-6.0.1/run.sh down
#
# Instances (all the same image, network 10.231.24.0/24, internal, no address on the host):
#   a         10.231.24.10  the reference: stock settings, aggressive mode allowed
#   survey    10.231.24.11  the same, half-open cookie and block thresholds off
#   noaggr    10.231.24.12  the same as a, aggressive mode with PSK not allowed (stock)
#   dpd       10.231.24.13  the same as a, dpd_delay = 5 s
#
# This is not a compose stack: charon needs CAP_NET_ADMIN (the kernel IPsec interface), in
# the container's own network namespace only, and the lab forbids cap_add in compose files
# (crates/rsh-lab/tests/lab_refs.rs). NET_RAW is dropped and core dumps are off as in every
# reference.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$HERE/../../lib.sh"
REF=strongswan-6.0.1
PROJECT="$(lab_project "$REF")"
NET="${PROJECT}_lab"
IMAGE=rshlab/strongswan:6.0.1-6-deb13u7
LABEL="rshlab.checkout=$RSHLAB_CHECKOUT"

address() {
  case "$1" in
    a) echo 10.231.24.10 ;;
    survey) echo 10.231.24.11 ;;
    noaggr) echo 10.231.24.12 ;;
    dpd) echo 10.231.24.13 ;;
    *) lab_die "unknown instance '$1'" ;;
  esac
}

network() {
  docker network inspect "$NET" >/dev/null 2>&1 ||
    docker network create --internal --label "$LABEL" --subnet 10.231.24.0/24 \
      -o com.docker.network.bridge.gateway_mode_ipv4=isolated "$NET" >/dev/null
}

start() {
  local instance="$1" name="$PROJECT-$1-1" aggressive=yes thresholds=stock dpd=""
  case "$instance" in
    survey) thresholds=off ;;
    noaggr) aggressive=no ;;
    dpd) dpd=5 ;;
  esac
  local ip; ip="$(address "$instance")"
  docker rm -f "$name" >/dev/null 2>&1 || true
  docker run -d --name "$name" --label "$LABEL" --hostname nwt-vpn01 \
    --network "$NET" --ip "$ip" --cap-drop NET_RAW --cap-add NET_ADMIN --ulimit core=1:1 \
    -e "RSHLAB_AGGRESSIVE=$aggressive" -e "RSHLAB_THRESHOLDS=$thresholds" -e "RSHLAB_DPD=$dpd" \
    -v "$SWANCTL:/run/rshlab/swanctl:ro" "$IMAGE" >/dev/null
  local i=0
  until docker logs "$name" 2>&1 | grep -q '^rshlab: ready$'; do
    i=$((i + 1))
    if [[ $i -gt 200 ]] || [[ "$(docker inspect -f '{{.State.Running}}' "$name")" != true ]]; then
      docker logs "$name" 2>&1 | tail -20 >&2
      lab_die "$name did not come up"
    fi
    sleep 0.1
  done
  lab_log "$instance: $ip ($name) ready"
}

# The swanctl directory the containers mount: the configuration plus the certificates.
swanctl_dir() {
  "$HERE/prepare.sh"
  local certs="$LAB_CERTS/northwind/strongswan"
  SWANCTL="$LAB_OUT/$REF/swanctl"
  rm -rf "$SWANCTL"
  mkdir -p "$SWANCTL/x509" "$SWANCTL/x509ca" "$SWANCTL/private"
  cp "$HERE/swanctl.conf" "$SWANCTL/swanctl.conf"
  cp "$certs/vpn.pem" "$SWANCTL/x509/vpn.pem"
  cp "$certs/vpn.key" "$SWANCTL/private/vpn.key"
  cp "$certs/ca.pem" "$SWANCTL/x509ca/ca.pem"
}

lab_require_docker
case "${1:-}" in
  up)
    shift
    [[ $# -gt 0 ]] || set -- a
    docker image inspect "$IMAGE" >/dev/null 2>&1 || docker build -t "$IMAGE" "$HERE" >&2
    swanctl_dir
    network
    for instance in "$@"; do start "$instance"; done
    ;;
  down)
    for instance in a survey noaggr dpd; do
      name="$PROJECT-$instance-1"
      docker inspect "$name" >/dev/null 2>&1 || continue
      lab_owned "$name" || { lab_log "left alone: $name (not this checkout's)"; continue; }
      lab_log "removing container $name"
      docker rm -f -v "$name" >/dev/null
    done
    if [[ "$(docker network inspect -f '{{index .Labels "rshlab.checkout"}}' "$NET" 2>/dev/null)" == "$RSHLAB_CHECKOUT" ]]; then
      lab_log "removing network $NET"
      docker network rm "$NET" >/dev/null
    fi
    ;;
  *)
    echo "usage: run.sh up [a|survey|noaggr|dpd]... | down" >&2
    exit 2
    ;;
esac
