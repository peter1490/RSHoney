#!/usr/bin/env bash
# Capture the reference from a client container on its lab network.
#
#   lab/refs/babelfish-5.4.0/capture/run.sh [OUT_DIR]     default lab/out/babelfish-5.4.0
#
# Starts the stack fresh, builds the client image and (once) the MIT-licensed go-sqlcmd with
# the host's Go toolchain, runs every scripted conversation of probe.py and every client
# scenario of clients.py, records the versions, and takes the stack down again. The build of
# the client image passes http_proxy and https_proxy on when the environment sets them.
# The files of OUT_DIR are what crates/rsh-proto-tds/tests/fixtures/captured-babelfish-5.4.0
# is compiled from (compile.py).
set -euo pipefail
REF=babelfish-5.4.0
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$HERE/../../../lib.sh"
OUT="${1:-$LAB_OUT/$REF}"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
IMAGE="${CLIENT_IMAGE:-rshlab/babelfish-client:trixie-20261123}"
SQLCMD_DIR="$LAB_CACHE/$REF-sqlcmd"
SQLCMD_MODULE=github.com/microsoft/go-sqlcmd/cmd/modern@v1.11.0

docker image inspect "$IMAGE" >/dev/null 2>&1 ||
  docker build -t "$IMAGE" \
    ${http_proxy:+--build-arg http_proxy="$http_proxy"} \
    ${https_proxy:+--build-arg https_proxy="$https_proxy"} "$HERE/../client"

if [[ ! -x "$SQLCMD_DIR/sqlcmd" ]] && command -v go >/dev/null; then
  lab_log "$REF: building $SQLCMD_MODULE"
  mkdir -p "$SQLCMD_DIR"
  GOBIN="$SQLCMD_DIR" CGO_ENABLED=0 go install -trimpath "$SQLCMD_MODULE"
  mv "$SQLCMD_DIR/modern" "$SQLCMD_DIR/sqlcmd"
fi
mkdir -p "$SQLCMD_DIR"

"$LAB_DIR/down.sh" "$REF" >/dev/null 2>&1 || true
"$LAB_DIR/up.sh" "$REF" >&2
trap '"$LAB_DIR/down.sh" "$REF" >/dev/null 2>&1 || true' EXIT
project="$(lab_project "$REF")"

client() {
  docker run --rm --name rshlab-babelfish-capture --cap-drop NET_RAW \
    --network "${project}_lab" -e LAB_REFERENCE="$REF" \
    -v "$HERE:/capture:ro" -v "$OUT:/out" -v "$SQLCMD_DIR:/opt/sqlcmd:ro" "$IMAGE" "$@"
}

client python3 -B /capture/probe.py /out
client python3 -B /capture/clients.py /out sql

{
  docker image inspect jonathanpotts/babelfishpg:BABEL_5_4_0__PG_17_7@sha256:ff2777cf3f4b43b7ede0a79504109dffe603face6f467cf82c8b218d899ea861 \
    --format 'server image {{index .RepoDigests 0}} {{.Architecture}} created {{.Created}}'
  docker exec "$project-sql-1" sh -c '. /etc/os-release; echo "$PRETTY_NAME"; openssl version'
  docker image inspect "$IMAGE" --format 'client image {{.Id}} {{.Architecture}} created {{.Created}}'
  client sh -c "dpkg-query -W -f '\${Package} \${Version}\n' freetds-bin tdsodbc python3-pyodbc python3-tds python3-impacket nmap"
  if [[ -x "$SQLCMD_DIR/sqlcmd" ]]; then
    echo "go-sqlcmd $SQLCMD_MODULE"
  fi
} >"$OUT/versions.txt"

lab_log "captured into $OUT"
