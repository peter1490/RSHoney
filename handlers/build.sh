#!/usr/bin/env bash
# Builds the example handler modules for wasm32-unknown-unknown and copies them to prebuilt/,
# where rsh-script's integration tests load them.
#
#   ./build.sh            build and copy
#   ./build.sh --check    build, and fail if prebuilt/ differs from the fresh build
set -euo pipefail
cd "$(dirname "$0")"

TARGET=wasm32-unknown-unknown
TARGET_DIR="${CARGO_TARGET_DIR:-../target/agents/handlers}"
if ! rustup target list --installed 2>/dev/null | grep -qx "$TARGET"; then
  rustup target add "$TARGET"
fi

# Panic locations embed source paths: remap them so modules carry no local path (user name,
# home directory) and builds are reproducible across machines. Unit-separated so paths with
# spaces survive.
CARGO_HOME_DIR="${CARGO_HOME:-$HOME/.cargo}"
REPO_ROOT="$(cd .. && pwd)"
SEP=$'\x1f'
export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=${CARGO_HOME_DIR}=/cargo${SEP}--remap-path-prefix=${REPO_ROOT}=/rshoney"

cargo build --release --target "$TARGET" --target-dir "$TARGET_DIR" -j 2

mkdir -p prebuilt
status=0
for crate in derive_token session_counter; do
  src="$TARGET_DIR/$TARGET/release/rsh_example_${crate}.wasm"
  dst="prebuilt/${crate}.wasm"
  if [[ "${1:-}" == "--check" ]]; then
    cmp -s "$src" "$dst" || { echo "stale: $dst"; status=1; }
  else
    cp "$src" "$dst"
    printf '%-32s %8d bytes  sha256 %s\n' "$dst" "$(wc -c < "$dst")" \
      "$(shasum -a 256 "$dst" | cut -d' ' -f1)"
  fi
done
exit $status
