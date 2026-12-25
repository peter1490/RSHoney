#!/bin/sh
# Observes a kernel from within itself: the listener and the prober in two network namespaces
# joined by a veth pair. Used in the QEMU guest.
#   inside-observe.sh LAB OUTPUT-DIRECTORY [probe options]
set -eu
lab=$1 out=$2
shift 2
ip netns add target
ip netns add prober
ip link add eth0 netns target type veth peer name eth0 netns prober
t() { ip netns exec target "$@"; }
p() { ip netns exec prober "$@"; }
for ns in target prober; do
    ip netns exec "$ns" ip link set lo up
    ip netns exec "$ns" ip link set eth0 up
    ip netns exec "$ns" ethtool -K eth0 tso off gro off >/dev/null 2>&1
done
t ip addr add 10.214.0.2/16 dev eth0
t ip -6 addr add fd5a:214::2/64 dev eth0 nodad
p ip addr add 10.214.0.3/16 dev eth0
p ip -6 addr add fd5a:214::3/64 dev eth0 nodad
sleep 3

ip netns exec target "$lab" target >/tmp/target.log 2>&1 &
target=$!
sleep 1

probe() {
    variant=$1 block=$2
    shift 2
    p "$lab" probe --iface eth0 --variant "$variant" --target4 10.214.0.2 \
        --spoof4 "10.214.$block.0" --target6 fd5a:214::2 --spoof6 "fd5a:214::$block:0" \
        --out "$out/$variant.json" "$@"
}
probe default 16 "$@"
t sysctl -qw net.ipv4.tcp_syncookies=2
probe cookies 64 "$@"
t sysctl -qw net.ipv4.tcp_syncookies=1
probe keepalive 96 "$@"
# Learned path MTUs that expire after ten seconds instead of ten minutes.
t sysctl -qw net.ipv4.route.mtu_expires=10 net.ipv6.route.mtu_expires=10
probe expiry 112 "$@"
t sysctl -qw net.ipv4.route.mtu_expires=600 net.ipv6.route.mtu_expires=600
t "$lab" sysctls >"$out/sysctls.json"
sh "$(dirname "$0")/tool-versions.sh" >"$out/versions.txt"

# The fingerprinting tools, from the prober's own address.
sh "$(dirname "$0")/fingerprint.sh" "$out" eth0 ip netns exec prober
kill "$target"
