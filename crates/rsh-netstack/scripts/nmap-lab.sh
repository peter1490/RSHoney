#!/bin/sh
# Points real nmap OS detection at rsh-netstack over a Linux TUN device, in Docker.
#
#   scripts/nmap-lab.sh <persona.yaml> [output-dir]
#
# Builds examples/tun_decoy as a static binary for this machine's architecture (musl when that
# rust-std component is installed, else glibc linked statically), then runs it and nmap in one throwaway
# container (rsh-netstack-nmap-lab) with CAP_NET_ADMIN and /dev/net/tun. The decoy is
# 10.66.0.2 with TCP 80 open; nmap runs from 10.66.0.1. Prints nmap's report; the decoy's
# events land in <output-dir>/events.jsonl. Exits 0 without doing anything when Docker or
# the nmap image is missing. Set NMAP_IMAGE to use another image with nmap and busybox ip.
set -eu
persona=${1:?usage: nmap-lab.sh <persona.yaml> [output-dir]}
out=${2:-$(mktemp -d)}
image=${NMAP_IMAGE:-instrumentisto/nmap}
here=$(cd "$(dirname "$0")/.." && pwd)
arch=$(uname -m)
[ "$arch" = arm64 ] && arch=aarch64
# Every rustc and cargo below uses the toolchain this repository pins, wherever the script is
# started from: a rustup proxy otherwise obeys the rust-toolchain.toml above its own working
# directory, and may download what it names.
pinned=$(sed -n 's/^channel *= *"\([^"]*\)".*/\1/p' "$here/../../rust-toolchain.toml" 2>/dev/null)
if [ -z "${RUSTUP_TOOLCHAIN:-}" ] && [ -n "$pinned" ]; then export RUSTUP_TOOLCHAIN="$pinned"; fi

command -v docker >/dev/null 2>&1 || { echo "docker missing: skipped"; exit 0; }
docker image inspect "$image" >/dev/null 2>&1 || { echo "image $image missing: skipped"; exit 0; }

if rustc --print target-libdir --target "$arch-unknown-linux-musl" 2>/dev/null | xargs ls >/dev/null 2>&1
then
  target=$arch-unknown-linux-musl
  linker=CARGO_TARGET_$(echo "$arch" | tr a-z A-Z)_UNKNOWN_LINUX_MUSL_LINKER
  (cd "$here" && env "$linker=rust-lld" RUSTFLAGS="-C link-self-contained=yes" \
    cargo build --release --example tun_decoy --target "$target")
else
  target=$arch-unknown-linux-gnu
  (cd "$here" && RUSTFLAGS="-C target-feature=+crt-static" \
    cargo build --release --example tun_decoy --target "$target")
fi
bin=$(cd "$here" && cargo metadata --format-version 1 --no-deps \
  | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')
bin=${CARGO_TARGET_DIR:-$bin}/$target/release/examples/tun_decoy

mkdir -p "$out"
cp "$bin" "$out/tun_decoy"
cp "$persona" "$out/persona.yaml"
cat > "$out/run.sh" <<'INNER'
#!/bin/sh
/out/tun_decoy rshtun0 10.66.0.2 /out/persona.yaml 80 2>/out/events.jsonl &
sleep 1
ip addr add 10.66.0.1/24 dev rshtun0
ip link set rshtun0 up
nmap -O -Pn -n -d -p 80,1 --max-retries 2 10.66.0.2
kill %1 2>/dev/null || true
INNER
chmod +x "$out/run.sh"
docker run --rm --name rsh-netstack-nmap-lab --network none --memory 256m \
  --cap-add NET_ADMIN --cap-add NET_RAW --device /dev/net/tun \
  -v "$out:/out" --entrypoint sh "$image" /out/run.sh | grep -v '^Add IP'
echo "events: $out/events.jsonl"
