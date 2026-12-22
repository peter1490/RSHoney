#!/bin/sh
# Runs tests/netns.rs inside a container with its own network namespace (no network at all
# besides loopback) and CAP_NET_ADMIN, so that the netfilter and TPROXY rules of the tests
# exist only there. Needs Docker and a static glibc (libc6-dev). Nothing on the host's
# network is touched.
#
#   tests/netns.sh            # builds, runs, removes the container and the image
set -eu
cd "$(dirname "$0")/.."
image=rsh-fakenet-netns:test
name=rsh-fakenet-netns-$$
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
docker run --rm --name "$name" --network none \
    --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_RAW \
    --ulimit core=1:1 --security-opt no-new-privileges --memory 512m --pids-limit 256 \
    -e RSH_FAKENET_NETNS=1 -v "$binary:/netns-test:ro" \
    "$image" /netns-test --test-threads=1
