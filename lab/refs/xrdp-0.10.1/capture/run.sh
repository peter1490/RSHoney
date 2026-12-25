#!/usr/bin/env bash
# Capture the reference from a client container on its lab network.
#
#   lab/refs/xrdp-0.10.1/capture/run.sh [OUT_DIR] [capture.py arguments...]
#                                       default lab/out/xrdp-0.10.1
#
# Starts the stack fresh, builds the client image, runs capture.py, reads the
# reference's logs, versions, settings and its RDP key pair (a throwaway key the
# package's postinst made in the lab image; the replay tests need it), and takes
# the stack down again. Needs an image of the reference (lab/up.sh xrdp-0.10.1
# builds it).
set -euo pipefail
REF=xrdp-0.10.1
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$HERE/../../../lib.sh"
OUT="${1:-$LAB_OUT/$REF}"
[[ $# -gt 0 ]] && shift
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
IMAGE="${CLIENT_IMAGE:-rsh-proto-rdp-capture:1}"

docker image inspect "$IMAGE" >/dev/null 2>&1 || docker build -t "$IMAGE" "$HERE/../client"

"$LAB_DIR/down.sh" "$REF" >/dev/null 2>&1 || true
"$LAB_DIR/up.sh" "$REF" --no-build >&2
trap '"$LAB_DIR/down.sh" "$REF" >/dev/null 2>&1 || true' EXIT
project="$(lab_project "$REF")"

{
  docker exec "$project-xrdp-1" dpkg-query -W -f '${Package} ${Version}\n' xrdp ssl-cert libssl3t64 openssl libc6
  docker run --rm --name rsh-proto-rdp-versions "$IMAGE" dpkg-query -W -f '${Package} ${Version}\n' freerdp3-x11 libfreerdp3-3 rdesktop nmap python3
  docker image inspect rshlab/xrdp:0.10.1-3.1-deb13u2 --format 'server image {{.Id}} {{.Architecture}} created {{.Created}}'
  docker image inspect "$IMAGE" --format 'client image {{.Id}} {{.Architecture}} created {{.Created}}'
  uname -r
} >"$OUT/versions.txt"
docker exec "$project-xrdp-1" sh -c 'grep -v "^[;#]" /etc/xrdp/xrdp.ini | grep -v "^$"' >"$OUT/xrdp.ini.txt"
docker exec "$project-xrdp-1" cat /etc/xrdp/rsakeys.ini >"$OUT/rsakeys.ini"

docker run --rm --name rsh-proto-rdp-capture --cap-drop NET_RAW \
  --network "${project}_lab" --ip 10.231.25.50 \
  -v "$HERE:/capture:ro" -v "$OUT:/out" "$IMAGE" \
  python3 -B /capture/capture.py --out /out/transcripts.json "$@"

# A full run also points the real clients at the gateway, so at a port other than 3389: the
# engine's interoperability test meets them the same way (gateway.json).
if [[ $# -eq 0 || "${GATEWAY_ONLY:-}" == 1 ]]; then
  docker run --rm --name rsh-proto-rdp-capture-gateway --cap-drop NET_RAW --network host \
    -v "$HERE:/capture:ro" -v "$OUT:/out" "$IMAGE" \
    python3 -B /capture/capture.py --target 127.0.0.1:18250 --out /out/gateway.json
fi

for service in xrdp xrdp-tls xrdp-tls-nokey xrdp-rdp xrdp-sysv; do
  docker exec "$project-$service-1" cat /var/log/xrdp.log >"$OUT/$service.log"
  docker exec "$project-$service-1" cat /var/log/xrdp-sesman.log >"$OUT/$service.sesman.log"
done
echo "lab: captured into $OUT" >&2
