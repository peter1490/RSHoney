#!/bin/sh
# Cross-compiles the static Linux test binary (aarch64 or x86_64 musl, matching the Docker
# daemon) without a C cross toolchain: ring's few C files are compiled freestanding by the
# host clang, archived by tests/docker/ar.py (Apple's ar cannot index ELF objects) and linked
# by rust-lld. Prints the path of the binary.
#
#   crates/rsh-edge/tests/docker/build.sh            # from anywhere
#
# Requirements: rustup target add <arch>-unknown-linux-musl; clang; python3.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
crate=$(cd "$here/../.." && pwd)
arch=${RSH_EDGE_ARCH:-$(docker info --format '{{.Architecture}}' 2>/dev/null || uname -m)}
case "$arch" in
  aarch64|arm64) triple=aarch64-unknown-linux-musl ;;
  x86_64|amd64) triple=x86_64-unknown-linux-musl ;;
  *) echo "unsupported architecture $arch" >&2; exit 2 ;;
esac
var=$(echo "$triple" | tr '-' '_')
upper=$(echo "$var" | tr '[:lower:]' '[:upper:]')
gnu=$(echo "$triple" | sed 's/musl/gnu/')
export "CC_$var=clang"
# Compile as the glibc triple: clang's musl stddef.h insists on musl headers.
export "CFLAGS_$var=--target=$gnu -DRING_CORE_NOSTDLIBINC=1 -ffreestanding -DRSH_EDGE_GNU_AR=1"
export "AR_$var=$here/ar.py"
export "CARGO_TARGET_${upper}_LINKER=rust-lld"
cd "$crate"
cargo build --release --target "$triple" --features test-tools --bin rsh-edge >&2
dir=$(cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
echo "$dir/$triple/release/rsh-edge"
