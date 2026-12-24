#!/usr/bin/env bash
# Capture the reference from a client container on its lab network.
#
#   lab/refs/krb5-kdc-1.21.3/capture/run.sh [OUT_DIR]     default lab/out/krb5-kdc-1.21.3
#
# Starts the stack fresh (the database is part of the image, so lockouts and password changes
# of an earlier run are gone), builds the client image, runs capture.py, reads the lab realm's
# own keys for the replay tests, and takes the stack down again. Needs the wheels of
# prepare.sh and an image of the reference (lab/up.sh krb5-kdc-1.21.3 builds it).
set -euo pipefail
REF=krb5-kdc-1.21.3
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$HERE/../../../lib.sh"
OUT="${1:-$LAB_OUT/$REF}"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
IMAGE="${CLIENT_IMAGE:-rsh-proto-kerberos-capture:1}"
REALM=NORTHWIND-TRADING.EXAMPLE

"$HERE/../prepare.sh"
docker image inspect "$IMAGE" >/dev/null 2>&1 ||
  docker build -t "$IMAGE" --build-context "wheels=$LAB_CACHE/krb5-impacket" "$HERE/../client"

"$LAB_DIR/down.sh" "$REF" >/dev/null 2>&1 || true
"$LAB_DIR/up.sh" "$REF" --no-build >&2
trap '"$LAB_DIR/down.sh" "$REF" >/dev/null 2>&1 || true' EXIT
project="$(lab_project "$REF")"

# The lab realm's own keys (throwaway) let the replay tests open the reference's tickets.
docker exec "$project-kdc-1" sh -c "
  kadmin.local -q 'ktadd -norandkey -k /tmp/lab.keytab krbtgt/$REALM kadmin/changepw kadmin/admin krbtgt/PARTNER.KESTREL.TEST' >/dev/null
  klist -keK /tmp/lab.keytab; rm -f /tmp/lab.keytab" >"$OUT/klist.txt"
{
  docker exec "$project-kdc-1" dpkg-query -W -f '${Package} ${Version}\n' krb5-kdc krb5-admin-server krb5-user libkrb5-3 libk5crypto3 libkdb5-10t64
  docker run --rm --name rsh-proto-kerberos-versions "$IMAGE" sh -c "dpkg-query -W -f '\${Package} \${Version}\n' krb5-user nmap; pip list 2>/dev/null | grep -E '^(impacket|pyasn1|pycryptodomex) '"
  docker image inspect rshlab/krb5-kdc:1.21.3-5-deb13u2 --format 'kdc image {{.Id}} {{.Architecture}} created {{.Created}}'
  docker image inspect "$IMAGE" --format 'client image {{.Id}} {{.Architecture}} created {{.Created}}'
  docker exec "$project-kdc-1" cat /etc/krb5kdc/kdc.conf
  uname -r
} >"$OUT/versions.txt"

docker run --rm --name rsh-proto-kerberos-capture --cap-drop NET_RAW \
  --network "${project}_lab" --ip 10.231.22.50 \
  -v "$HERE:/capture:ro" -v "$OUT:/out" "$IMAGE" \
  python3 -B /capture/capture.py --out /out/transcripts.json
echo "lab: captured into $OUT" >&2
