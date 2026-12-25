#!/bin/sh
# Records what a Linux kernel does, seen from the other end of a link, and writes one
# observation document.
#
#   scripts/tcpip-observe.sh OUTPUT.json [--only PREFIX ...]
#       The kernel under Docker: two containers on an internal network. IPv6 is observed when
#       that kernel has it.
#   scripts/tcpip-observe.sh --vm OUTPUT.json [--only PREFIX ...]
#       A pinned Debian kernel booted in a QEMU guest (scripts/vm.Dockerfile): two network
#       namespaces joined by a veth pair, both families. Emulated, so no KVM is needed.
#
# Needs Docker and a Rust toolchain. The programs are a static build of examples/tcpip_lab.
# Three runs are joined: the listener with the kernel's default settings, one with SYN cookies
# forced, and the conversations with keep-alives on. The containers and the network it creates
# are removed when it ends.
set -eu

. "$(dirname "$0")/lab-common.sh"

vm=
if [ "${1:-}" = --vm ]; then
    vm=yes
    shift
fi
out=${1:?usage: tcpip-observe.sh [--vm] OUTPUT.json [probe options]}
shift
work=$(mktemp -d)
net=rsh-netstack-observe
names="rsh-netstack-target rsh-netstack-target-cookies rsh-netstack-prober rsh-netstack-vm"

cleanup() {
    # shellcheck disable=SC2086
    docker rm -f $names >/dev/null 2>&1 || true
    docker network rm "$net" >/dev/null 2>&1 || true
    if [ -n "$keep" ]; then echo "kept $work" >&2; else rm -rf "$work"; fi
}
trap cleanup EXIT
keep=${RSH_KEEP_WORK:-}
trap 'exit 1' INT TERM

build_lab
mkdir -p "$work/lab" "$work/out"
cp "$bin" "$work/lab/tcpip_lab"

if [ -n "$vm" ]; then
    build_image "$vm_image" vm.Dockerfile
    cp "$crate/scripts/vm-run.sh" "$crate/scripts/vm-init.sh" \
        "$crate/scripts/inside-observe.sh" "$crate/scripts/tool-versions.sh" \
        "$crate/scripts/fingerprint.sh" "$work/lab/"
    printf 'sh /job/inside-observe.sh /job/tcpip_lab /out %s\n' "$*" >"$work/lab/job.sh"
    run_vm "$work/lab" "$work/out"
    kernel=$(sed -n 's/.*guest kernel \([^ \r]*\).*/\1/p' "$work/out/console.log" | head -1)
    description="QEMU guest ($(cat "$work/out/machine.txt")) of debian@$(base_digest), linux-image-$kernel from trixie-backports; $(cat "$work/out/versions.txt")"
    merge "Linux ${kernel%%+*}" "$description" veth "scripts/tcpip-observe.sh --vm"
    echo "wrote $out"
    exit 0
fi

build_image "$image" observe.Dockerfile

# A host booted without IPv6 cannot give a container any: only IPv4 is observed then
# (--vm observes both families).
if [ -d /proc/sys/net/ipv6 ]; then
    ipv6=yes
    noipv6=
    docker network create --internal --ipv6 --subnet 10.214.0.0/16 --subnet fd5a:214::/64 \
        "$net" >/dev/null
else
    ipv6=
    noipv6=--no-ipv6
    echo "no IPv6 in this kernel: observing IPv4 only" >&2
    docker network create --internal --subnet 10.214.0.0/16 "$net" >/dev/null
fi

# Nothing but the address family and forwarding is changed from the kernel's defaults.
run() {
    name=$1 address4=$2 address6=$3
    shift 3
    docker run -d --name "$name" --network "$net" --ip "$address4" \
        ${ipv6:+--ip6 "$address6" --sysctl net.ipv6.conf.all.forwarding=0} \
        --cap-add NET_ADMIN --cap-add NET_RAW --sysctl net.ipv4.ip_forward=0 \
        -v "$work/lab:/lab:ro" -v "$work/out:/out" "$@" >/dev/null
    # Segmentation is left to the kernel before the device, as with a network card that
    # offloads it: the other end sees the segments a wire would carry.
    docker exec "$name" ethtool -K eth0 tso off gro off >/dev/null 2>&1
}

run rsh-netstack-target 10.214.0.2 fd5a:214::2 "$image" /lab/tcpip_lab target
run rsh-netstack-target-cookies 10.214.0.4 fd5a:214::4 \
    --sysctl net.ipv4.tcp_syncookies=2 "$image" /lab/tcpip_lab target
run rsh-netstack-prober 10.214.0.3 fd5a:214::3 "$image" sleep 3600
sleep 2

probe() {
    variant=$1 target4=$2 target6=$3 block=$4
    shift 4
    docker exec rsh-netstack-prober /lab/tcpip_lab probe --iface eth0 --variant "$variant" \
        --target4 "$target4" --spoof4 "10.214.$block.0" \
        ${ipv6:+--target6 "$target6" --spoof6 "fd5a:214::$block:0"} ${noipv6:+"$noipv6"} \
        --out "/out/$variant.json" "$@"
}

probe default 10.214.0.2 fd5a:214::2 16 "$@"
probe cookies 10.214.0.4 fd5a:214::4 64 "$@"
probe keepalive 10.214.0.2 fd5a:214::2 96 "$@"

docker exec rsh-netstack-target /lab/tcpip_lab sysctls >"$work/out/sysctls.json"

# The fingerprinting tools, from the prober's own address.
docker exec rsh-netstack-prober sh -c '
    nmap -O -sS -Pn -n -p 80,81 --osscan-guess -d 10.214.0.2' >"$work/out/nmap4.txt" 2>&1 || true
[ -z "$ipv6" ] || docker exec rsh-netstack-prober sh -c '
    nmap -6 -O -sS -Pn -n -p 80,81 --osscan-guess -d fd5a:214::2' >"$work/out/nmap6.txt" 2>&1 || true
docker exec rsh-netstack-prober sh -c '
    p0f -i eth0 "tcp and (host 10.214.0.2 or host fd5a:214::2)" >/tmp/p0f.txt 2>&1 &
    p=$!
    sleep 1
    for a in TCP4:10.214.0.2:80 "TCP6:[fd5a:214::2]:80"; do
        (sleep 0.3) | socat - "$a,connect-timeout=3" >/dev/null 2>&1 || true
        sleep 0.3
    done
    sleep 1
    kill -INT $p
    wait $p 2>/dev/null || true
    cat /tmp/p0f.txt' >"$work/out/p0f.txt" 2>&1 || true

kernel=$(docker run --rm --network none "$image" uname -r)
versions=$(docker run --rm --network none -v "$crate/scripts/tool-versions.sh:/v.sh:ro" \
    "$image" sh /v.sh)
merge "Linux ${kernel%%-*}" "debian@$(base_digest); $versions" veth \
    "scripts/tcpip-observe.sh"
echo "wrote $out"
