#!/usr/bin/env bash
# The same real clients against the reference and against the decoy.
#
#   lab/refs/net-snmp-5.9.4/capture/compare.sh [OUT_DIR]     default lab/out/net-snmp-5.9.4-compare
#
# Starts the reference (10.231.23.10), runs the crate's example agent with the captured
# persona and tree beside it (10.231.23.30, in the reference's Debian base image), and runs
# compare.py in the client image from the same network. Needs the reference image
# (lab/up.sh net-snmp-5.9.4 builds it) and a Linux x86-64 or arm64 build of the example:
# (cd crates/rsh-proto-snmp && cargo build --example udp_agent); point AGENT_BIN at it when
# the build directory is not the crate's default.
set -euo pipefail
REF=net-snmp-5.9.4
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$HERE/../../../lib.sh"
OUT="${1:-$LAB_OUT/$REF-compare}"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
ROOT="$(cd "$HERE/../../../.." && pwd)"
FIXTURE="$ROOT/crates/rsh-proto-snmp/tests/fixtures/captured-net-snmp-5.9.4"
IMAGE="${CLIENT_IMAGE:-rsh-proto-snmp-client:1}"
BASE="$(sed -n 's/^FROM \([^ ]*\).*/\1/p' "$HERE/../Dockerfile" | head -1)"
AGENT_BIN="${AGENT_BIN:-$(cd "$ROOT/crates/rsh-proto-snmp" && cargo metadata --format-version 1 --no-deps |
  python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/debug/examples/udp_agent}"
[[ -x "$AGENT_BIN" ]] || { echo "lab: build the example agent first ($AGENT_BIN)" >&2; exit 1; }

docker image inspect "$IMAGE" >/dev/null 2>&1 || docker build -t "$IMAGE" "$HERE/../client"

project="$(lab_project "$REF")"
decoy_down() {
  docker logs rsh-proto-snmp-decoy >>"$OUT/decoy.log" 2>&1 || true
  docker rm -f rsh-proto-snmp-decoy >/dev/null 2>&1 || true
}
cleanup() {
  decoy_down
  "$LAB_DIR/down.sh" "$REF" >/dev/null 2>&1 || true
}

# The platform's cap on what one address may leave in the overlay is raised for the set
# survey, which comes from one address; it is not something the reference has.
mkdir -p "$OUT/decoy-persona"
sed 's/max_entries_per_source: 64,/max_entries_per_source: 100000,/' "$FIXTURE/persona.yaml" >"$OUT/decoy-persona/persona.yaml"
grep -q 'max_entries_per_source: 100000' "$OUT/decoy-persona/persona.yaml"
cp "$FIXTURE/tree.yaml" "$OUT/decoy-persona/"
: >"$OUT/decoy.log"
trap cleanup EXIT

# The reference and the decoy, both new: sets of an earlier phase would be left in them.
start() {
  cleanup
  "$LAB_DIR/up.sh" "$REF" --no-build >&2
  docker run -d --name rsh-proto-snmp-decoy --network "${project}_lab" --ip 10.231.23.30 -m 256m \
    -v "$AGENT_BIN:/udp_agent:ro" -v "$OUT/decoy-persona:/persona:ro" "$BASE" \
    /udp_agent /persona/persona.yaml /persona/tree.yaml 10.231.23.30:161 >/dev/null
  sleep 2
  docker ps -q -f name=rsh-proto-snmp-decoy -f status=running | grep -q . ||
    { docker logs rsh-proto-snmp-decoy >&2; exit 1; }
}

status=0
for phase in cases survey; do
  start
  docker run --rm --name rsh-proto-snmp-compare --network "${project}_lab" --ip 10.231.23.20 \
    -v "$HERE:/capture:ro" -v "$OUT:/out" -v "$FIXTURE/tree.yaml:/tree.yaml:ro" -e MIBS= "$IMAGE" \
    python3 -I -B /capture/compare.py --phase "$phase" \
    --reference 10.231.23.10 --decoy 10.231.23.30 --out /out || status=1
done
exit "$status"
