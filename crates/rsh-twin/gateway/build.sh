#!/bin/sh
# Builds the helper image with the UDP relay: compiles `rsh-udp-relay` as a static binary for
# this machine and builds gateway/Dockerfile around it. The binary is put in a build context
# under the target directory, never in the source tree.
#
#   gateway/build.sh [image-tag]          # default rsh-twin-gateway:latest
#
# Needs cargo, a static C library (glibc: libc6-dev) and Docker.
set -eu
tag=${1:-rsh-twin-gateway:latest}
gateway=$(cd "$(dirname "$0")" && pwd)
host=$(rustc -vV | sed -n 's/^host: //p')
target=${CARGO_TARGET_DIR:-$gateway/../target}/relay-static
context=$target/context

(cd "$gateway/.." &&
    RUSTFLAGS="-C target-feature=+crt-static" CARGO_TARGET_DIR="$target" \
        cargo build --locked -j "${CARGO_BUILD_JOBS:-3}" --release --bin rsh-udp-relay \
        --target "$host")
rm -rf "$context"
mkdir -p "$context"
cp "$gateway/Dockerfile" "$target/$host/release/rsh-udp-relay" "$context/"
docker build -t "$tag" --build-arg RELAY=binary "$context"
