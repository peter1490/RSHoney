#!/usr/bin/env bash
# What ike-scan (the Debian package in the client image) prints about the reference.
#
#   lab/refs/strongswan-6.0.1/capture/ikescan.sh [OUT_DIR]
#       default OUT_DIR lab/out/strongswan-6.0.1/ikescan
#
# Runs the cases of the persona's fixtures (ikescan/cases.tsv), each from an address of its own
# so that no half-open SA of one case counts against the next, then cracks the aggressive-mode
# hash with a three-word list. tests/ikescan.rs runs the same cases against the engine.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REFDIR="$(cd "$HERE/.." && pwd)"
source "$HERE/../../../lib.sh"
REF=strongswan-6.0.1
OUT="${1:-$LAB_OUT/$REF/ikescan}"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
IMAGE="${CLIENT_IMAGE:-rsh-proto-ike-capture:1}"
NET="$(lab_project "$REF")_lab"
CASES="$LAB_DIR/../crates/rsh-proto-ike/tests/fixtures/captured-$REF/ikescan/cases.tsv"
TARGET=10.231.24.10

docker image inspect "$IMAGE" >/dev/null 2>&1 || docker build -t "$IMAGE" "$REFDIR/client" >&2
trap '"$REFDIR/run.sh" down >&2 || true' EXIT
"$REFDIR/run.sh" up a >&2

client() { # $1 last address byte, rest: command
  local host="$1"
  shift
  docker run --rm --name rsh-proto-ike-scan --network "$NET" --ip "10.231.24.$host" "$IMAGE" "$@"
}

host=60
while IFS=$'\t' read -r name args; do
  [[ -z "$name" || "$name" == \#* ]] && continue
  host=$((host + 1))
  # shellcheck disable=SC2086 # the arguments are words
  client "$host" ike-scan $args "$TARGET" >"$OUT/$name.txt" 2>&1
done <"$CASES"

# The pre-shared key recovered from an aggressive-mode exchange, as an attacker would.
client 80 sh -c '
  ike-scan --aggressive --id=northwind-partners --idtype=11 --trans=7/256,2,1,14 \
    --dhgroup=14 --pskcrack=/tmp/hash '"$TARGET"' >/dev/null 2>&1
  printf "password\nNorthwind\npartners2019\n" >/tmp/words
  psk-crack -d /tmp/words /tmp/hash 2>&1' >"$OUT/psk-crack.txt"
client 81 ike-scan --version >"$OUT/version.txt" 2>&1
client 82 dpkg-query -W -f '${Package} ${Version}\n' ike-scan >>"$OUT/version.txt"
echo "lab: ike-scan output in $OUT" >&2
