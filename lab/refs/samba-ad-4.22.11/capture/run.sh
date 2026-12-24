#!/bin/sh
# Takes the captures of this reference again. The lab must be up (lab/up.sh samba-ad-4.22.11);
# everything runs in containers of the image ../tools on the lab's internal network.
#
#   run.sh build              builds the client tools image (needs the network)
#   run.sh dump OUT           dumps the directory, for gen_directory.py
#   run.sh tools IP OUT       runs the client tools against IP
#   run.sh probes IP OUT      sends the CLDAP and NTLM probes to IP
#   run.sh windapsearch IP OUT BINARY
#                             runs windapsearch (a binary built as README.md says) against IP
#
# IP is the reference (10.231.28.10) or a candidate on the lab network, for comparison. The
# conversations of scenarios.yaml are recorded from the crate instead, through the gateway:
#   cargo run --example lab_scenarios -- run --ldap 127.0.0.1:18280 --ldaps 127.0.0.1:18281 \
#     --sni nwt-dc01.northwind-trading.example --scenarios FILE --out FILE
#
# Builds behind a proxy can pass extra "docker build" arguments in DOCKER_BUILD_ARGS.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
REF=$(cd "$HERE/.." && pwd)
FIXTURE=$REF/../../../crates/rsh-proto-ldap/tests/fixtures/captured-samba-ad-4.22.11
IMAGE=rshlab/samba-ad-tools:4.22.11
NETWORK=rshlab-samba-ad-4-22-11_lab
RELAY_IMAGE=alpine/socat:1.8.1.3@sha256:2443f596b9f49110a2c7de7d55cf64f5398caa1943b9552ff11469afab3137ed
RELAY=rshlab-samba-ad-tls-relay

# tools TARGET COMMAND...: a container that knows the domain controller's names as TARGET.
tools() {
  target=$1
  shift
  docker run --rm --network "$NETWORK" --cap-drop NET_RAW --ulimit core=1 \
    --add-host "nwt-dc01.northwind-trading.example:$target" \
    --add-host "northwind-trading.example:$target" \
    -v "$HERE:/capture:ro" "$@"
}

usage() {
  sed -n '2,12p' "$0" >&2
  exit 2
}

case "${1:-}" in
build)
  # shellcheck disable=SC2086  # DOCKER_BUILD_ARGS is a list of arguments
  docker build ${DOCKER_BUILD_ARGS:-} -t "$IMAGE" "$REF/tools"
  ;;
dump)
  mkdir -p "${2:?output directory}"
  out=$(cd "$2" && pwd)
  tools 10.231.28.10 -v "$out:/out" "$IMAGE" sh /capture/dump.sh
  ;;
tools)
  target=${2:?address}
  mkdir -p "${3:?output directory}"
  out=$(cd "$3" && pwd)
  # nmap's UDP script and the name server stub need raw sockets and port 53.
  docker run --rm --network "$NETWORK" --cap-add NET_RAW --ulimit core=1 \
    --add-host "nwt-dc01.northwind-trading.example:$target" \
    --add-host "northwind-trading.example:$target" \
    -v "$HERE:/capture:ro" -v "$out:/out" "$IMAGE" sh /capture/tools.sh "$target" /out
  ;;
probes)
  target=${2:?address}
  mkdir -p "${3:?output directory}"
  out=$(cd "$3" && pwd)
  tools "$target" -v "$out:/out" -v "$(cd "$FIXTURE" && pwd):/fixture:ro" "$IMAGE" sh -c \
    "python3 -I /capture/cldap_probe.py $target 389 /fixture/cldap.json /out/cldap.json &&
     python3 -I /capture/ntlm_probe.py $target /out/ntlm.json"
  ;;
windapsearch)
  target=${2:?address}
  mkdir -p "${3:?output directory}"
  out=$(cd "$3" && pwd)
  binary=${4:?windapsearch binary}
  dir=$(cd "$(dirname "$binary")" && pwd)
  # Takes plain LDAP on 636 and speaks TLS to the target (see windapsearch.sh).
  docker run -d --name "$RELAY" --network "$NETWORK" --cap-drop NET_RAW "$RELAY_IMAGE" \
    tcp-listen:636,reuseaddr,fork "openssl:$target:636,verify=0" >/dev/null
  trap 'docker rm -f "$RELAY" >/dev/null' EXIT
  relay=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$RELAY")
  sleep 1
  docker run --rm --network "$NETWORK" --cap-drop NET_RAW --ulimit core=1 \
    -v "$HERE:/capture:ro" -v "$dir/$(basename "$binary"):/w/windapsearch:ro" -v "$out:/out" \
    "$IMAGE" sh /capture/windapsearch.sh "$relay" "$target" /out
  ;;
*)
  usage
  ;;
esac
