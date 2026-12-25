#!/usr/bin/env bash
# Capture the reference from a client container on its lab network.
#
#   lab/refs/net-snmp-5.9.4/capture/run.sh [OUT_DIR]     default lab/out/net-snmp-5.9.4
#
# Builds the client image, starts the stack fresh, records phase a, restarts snmpd (engine
# boots go up), records phase b, records what net-snmp sends as a notification originator;
# then, each on a fresh stack because sets leave their marks, the set survey (phase s), the
# row tables (phase r) and the keys of cloned users (phase k, against a second instance of the
# reference that has a user of every protocol). Takes the stack down again. Needs an image of
# the reference (lab/up.sh net-snmp-5.9.4 builds it). The client container keeps NET_RAW
# (nmap's UDP scan); the reference never has it.
set -euo pipefail
REF=net-snmp-5.9.4
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$HERE/../../../lib.sh"
OUT="${1:-$LAB_OUT/$REF}"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
IMAGE="${CLIENT_IMAGE:-rsh-proto-snmp-client:1}"

docker image inspect "$IMAGE" >/dev/null 2>&1 || docker build -t "$IMAGE" "$HERE/../client"

"$LAB_DIR/down.sh" "$REF" >/dev/null 2>&1 || true
"$LAB_DIR/up.sh" "$REF" --no-build >&2
VARIANT=rsh-proto-snmp-variant
trap 'docker rm -f "$VARIANT" >/dev/null 2>&1 || true; "$LAB_DIR/down.sh" "$REF" >/dev/null 2>&1 || true' EXIT
project="$(lab_project "$REF")"

client() {
  docker run --rm --name rsh-proto-snmp-capture --network "${project}_lab" --ip 10.231.23.20 \
    -v "$HERE:/capture:ro" -v "$OUT:/out" -e MIBS= "$IMAGE" "$@"
}

client python3 -I -B /capture/capture.py --out /out --phase a
docker restart "$project-snmpd-1" >/dev/null
# The healthcheck again, without waiting for its interval.
for _ in $(seq 60); do
  docker exec "$project-snmpd-1" bash -c 'exec 3<>/dev/tcp/127.0.0.1/161' 2>/dev/null && break
  sleep 0.5
done
client python3 -I -B /capture/capture.py --out /out --phase b
client python3 -I -B /capture/notify.py --out /out
docker logs "$project-snmpd-1" >"$OUT/snmpd.log" 2>&1
for phase in s r; do
  "$LAB_DIR/down.sh" "$REF" >/dev/null 2>&1
  "$LAB_DIR/up.sh" "$REF" --no-build >&2
  client python3 -I -B /capture/capture.py --out /out --phase "$phase"
done
docker run -d --name "$VARIANT" --network "${project}_lab" --ip 10.231.23.11 --cap-drop NET_RAW --hostname nwt-mon01 \
  -v "$HERE/../variant-users.conf:/etc/snmp/snmpd.conf.d/variant.conf:ro" \
  rshlab/net-snmp:5.9.4-dfsg-2-deb13u1 >/dev/null
for _ in $(seq 60); do
  docker exec "$VARIANT" bash -c 'exec 3<>/dev/tcp/127.0.0.1/161' 2>/dev/null && break
  sleep 0.5
done
client python3 -I -B /capture/capture.py --target 10.231.23.11 --out /out --phase k
docker rm -f "$VARIANT" >/dev/null

{
  docker exec "$project-snmpd-1" dpkg-query -W -f '${Package} ${Version}\n' snmpd libsnmp40t64 libsnmp-base
  docker run --rm --name rsh-proto-snmp-versions "$IMAGE" dpkg-query -W -f '${Package} ${Version}\n' snmp snmptrapd nmap onesixtyone python3 python3-cryptography
  docker exec "$project-snmpd-1" snmpd --version | head -2
  docker image inspect rshlab/net-snmp:5.9.4-dfsg-2-deb13u1 --format 'reference image {{.Id}} {{.Architecture}} created {{.Created}}'
  docker image inspect "$IMAGE" --format 'client image {{.Id}} {{.Architecture}} created {{.Created}}'
  echo "snmpd command line: /usr/sbin/snmpd -LOw -u Debian-snmp -g Debian-snmp -I -smux,mteTrigger,mteTriggerConf -f"
  date -u +'captured %Y-%m-%dT%H:%M:%SZ'
} >"$OUT/versions.txt"
echo "lab: captured into $OUT" >&2
