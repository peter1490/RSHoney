#!/bin/sh
# Serves a persona with this crate's stack, observes it the way the reference was observed,
# and lists what differs.
#
#   scripts/tcpip-check.sh PERSONA.yaml REFERENCE.json CHECK.json [--only PREFIX ...]
#
# The stack listens on a TUN device inside the QEMU guest of scripts/vm.Dockerfile, where the
# prober and the fingerprinting tools run. Needs Docker and a Rust toolchain; the containers
# are removed when it ends. RSH_KEEP_WORK=1 keeps the run directory, with the observation of
# the stack in observed.json.
set -eu

. "$(dirname "$0")/lab-common.sh"

persona=${1:?usage: tcpip-check.sh PERSONA.yaml REFERENCE.json CHECK.json [probe options]}
reference=${2:?reference observation}
check=${3:?where the report goes}
shift 3
work=$(mktemp -d)
out="$work/observed.json"
keep=${RSH_KEEP_WORK:-}

cleanup() {
    docker rm -f rsh-netstack-vm >/dev/null 2>&1 || true
    if [ -n "$keep" ]; then echo "kept $work" >&2; else rm -rf "$work"; fi
}
trap cleanup EXIT
trap 'exit 1' INT TERM

build_lab
mkdir -p "$work/lab" "$work/out"
cp "$bin" "$work/lab/tcpip_lab"
cp "$persona" "$work/lab/persona.yaml"
build_image "$vm_image" vm.Dockerfile
cp "$crate/scripts/vm-run.sh" "$crate/scripts/vm-init.sh" \
    "$crate/scripts/inside-check.sh" "$crate/scripts/tool-versions.sh" \
    "$crate/scripts/fingerprint.sh" "$work/lab/"
printf 'sh /job/inside-check.sh /job/tcpip_lab /job/persona.yaml /out %s\n' "$*" >"$work/lab/job.sh"
run_vm "$work/lab" "$work/out"
if [ ! -f "$work/out/default.json" ]; then
    cat "$work/out/console.log" >&2
    exit 1
fi
name=$(sed -n 's/^name: *//p' "$persona" | head -1)
merge "rsh-netstack with persona $name" "$(cat "$work/out/versions.txt")" tun \
    "scripts/tcpip-check.sh"
"$bin" compare --reference "$reference" --observed "$out" --out "$check"
