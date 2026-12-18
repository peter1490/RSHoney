#!/bin/sh
# Points real nmap OS detection at rsh-netstack over a Linux TUN device, in Docker.
#
#   scripts/nmap-lab.sh <persona.yaml> [output-dir]
#
# Builds examples/tun_decoy as a static aarch64 musl binary (needs the
# aarch64-unknown-linux-musl rust-std component), then runs it and nmap in one throwaway
# container (rsh-netstack-nmap-lab) with CAP_NET_ADMIN and /dev/net/tun. The decoy is
# 10.66.0.2 with TCP 80 open; nmap runs from 10.66.0.1. Prints nmap's report; the decoy's
# events land in <output-dir>/events.jsonl. Exits 0 without doing anything when Docker or
# the nmap image is missing. Set NMAP_IMAGE to use another image with nmap and busybox ip.
set -eu
persona=${1:?usage: nmap-lab.sh <persona.yaml> [output-dir]}
out=${2:-$(mktemp -d)}
image=${NMAP_IMAGE:-instrumentisto/nmap}
here=$(cd "$(dirname "$0")/.." && pwd)
target=aarch64-unknown-linux-musl

command -v docker >/dev/null 2>&1 || { echo "docker missing: skipped"; exit 0; }
docker image inspect "$image" >/dev/null 2>&1 || { echo "image $image missing: skipped"; exit 0; }

(cd "$here" && CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
  RUSTFLAGS="-C link-self-contained=yes" \
  cargo build --release --example tun_decoy --target "$target")
bin=$(cd "$here" && cargo metadata --format-version 1 --no-deps \
  | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')/$target/release/examples/tun_decoy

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
docker run --rm --name rsh-netstack-nmap-lab --network none \
  --cap-add NET_ADMIN --cap-add NET_RAW --device /dev/net/tun \
  -v "$out:/out" --entrypoint sh "$image" /out/run.sh | grep -v '^Add IP'
echo "events: $out/events.jsonl"
