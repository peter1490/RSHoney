#!/bin/sh
# Runs tests/netns.rs inside a container with its own network namespace (no network at all
# besides loopback), CAP_NET_ADMIN to create veth interfaces there and CAP_NET_RAW for packet
# sockets. Needs Docker and a static glibc (libc6-dev). Nothing on the host's network is
# touched.
#
#   tests/netns.sh [filter]   # builds, runs, removes the container and the image
set -eu
cd "$(dirname "$0")/.."
image=rsh-edge-netns:test
name=rsh-edge-netns-$$
target=${CARGO_TARGET_DIR:-$(pwd)/target}/netns-static

command -v docker >/dev/null || { echo "skipping: no docker"; exit 0; }

binary=$(RUSTFLAGS="-C target-feature=+crt-static" CARGO_TARGET_DIR="$target" \
    cargo test -j "${CARGO_BUILD_JOBS:-3}" --test netns --no-run \
    --target x86_64-unknown-linux-gnu 2>&1 |
    sed -n 's/.*Executable .*(\(.*netns-[0-9a-f]*\))$/\1/p')
[ -n "$binary" ] || { echo "build failed"; exit 1; }
case $binary in /*) ;; *) binary=$(pwd)/$binary ;; esac

docker build -q -t "$image" -f tests/netns.Dockerfile tests >/dev/null
trap 'docker rm -f "$name" >/dev/null 2>&1 || true; docker image rm "$image" >/dev/null 2>&1 || true' EXIT
# IPv6 is off in the container so that no router solicitation of its own lands among the
# frames the tests count (the injected IPv6 packets reach packet sockets all the same), and
# forwarding is off because the sensor refuses to start otherwise.
docker run --rm --name "$name" --network none \
    --sysctl net.ipv6.conf.all.disable_ipv6=1 --sysctl net.ipv6.conf.default.disable_ipv6=1 \
    --sysctl net.ipv4.ip_forward=0 --sysctl net.ipv6.conf.all.forwarding=0 \
    --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_RAW \
    --ulimit core=1:1 --security-opt no-new-privileges --memory 256m --pids-limit 128 \
    -e RSH_EDGE_NETNS=1 -v "$binary:/netns-test:ro" \
    "$image" /netns-test --test-threads=1 "$@"
