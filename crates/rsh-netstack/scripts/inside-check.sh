#!/bin/sh
# Serves a persona with this crate's stack over a TUN device and runs the same observation
# against it. Used in the QEMU guest.
#   inside-check.sh LAB PERSONA OUTPUT-DIRECTORY [probe options]
set -eu
lab=$1 persona=$2 out=$3
shift 3
here=$(dirname "$0")

# The stack creates the device; its addresses last as long as it does.
serve() {
    "$lab" serve --persona "$persona" --device rsh0 --target4 10.214.0.2 \
        --target6 fd5a:214::2 --variant "$1" >"$out/serve-$1.log" 2>&1 &
    server=$!
    n=0
    until ip link show rsh0 >/dev/null 2>&1; do
        n=$((n + 1))
        if [ "$n" -gt 100 ]; then
            cat "$out/serve-$1.log"
            exit 1
        fi
        sleep 0.2
    done
    ip addr add 10.214.0.1/16 dev rsh0
    ip -6 addr add fd5a:214::1/64 dev rsh0 nodad
    ip link set rsh0 up mtu 1500
    sleep 2
}
stop() {
    kill "$server"
    wait "$server" 2>/dev/null || true
}

probe() {
    variant=$1 block=$2
    shift 2
    "$lab" probe --raw --iface rsh0 --variant "$variant" --target4 10.214.0.2 \
        --spoof4 "10.214.$block.0" --target6 fd5a:214::2 --spoof6 "fd5a:214::$block:0" \
        --out "$out/$variant.json" "$@"
}

for run in default:16 cookies:64 keepalive:96 expiry:112; do
    serve "${run%:*}"
    probe "${run%:*}" "${run#*:}" "$@"
    stop
done
sh "$here/tool-versions.sh" >"$out/versions.txt"
serve default
sh "$here/fingerprint.sh" "$out" rsh0
stop
