#!/bin/sh
# Runs compose/bootstrap/guard.sh as it runs on a Linux Docker host: this
# container's network namespace stands for the host, with the farm's bridge, a
# farm and a neighbour on it, a client outside, and a published port made with
# DNAT as Docker makes one. The farm's address, the client's and the bridge
# name are those of this test only.
set -u
fail=0
check() { # name, expected exit status, command...
  name=$1 want=$2
  shift 2
  out=$("$@" 2>&1)
  got=$?
  [ "$got" != 0 ] && got=1
  if [ "$got" = "$want" ]; then echo "ok   $name"; else
    echo "FAIL $name (exit $got, wanted $want)"
    printf '%s\n' "$out" | tail -15
    fail=1
  fi
}
die() { echo "FAIL setting up: $*"; exit 1; }

add_ns() { # namespace, host veth, address, gateway
  ip netns add "$1" && ip link add "$2" type veth peer name eth0 netns "$1" &&
    ip -n "$1" link set lo up && ip -n "$1" link set eth0 up && ip link set "$2" up &&
    ip -n "$1" addr add "$3/24" dev eth0 && ip -n "$1" route add default via "$4"
}
ip link add rsh-farm type bridge && ip addr add 172.31.255.1/24 dev rsh-farm && ip link set rsh-farm up || die bridge
add_ns farm vfarm 172.31.255.2 172.31.255.1 && ip link set vfarm master rsh-farm || die farm
add_ns peer vpeer 172.31.255.3 172.31.255.1 && ip link set vpeer master rsh-farm || die peer
add_ns out vout 10.9.9.2 10.9.9.1 && ip addr add 10.9.9.1/24 dev vout || die out
# A Docker host passes bridged traffic through netfilter (br_netfilter), which is
# what the rule's `oifname != bridge` is for; say so when this kernel does not.
[ "$(cat /proc/sys/net/bridge/bridge-nf-call-iptables 2>/dev/null)" = 1 ] ||
  echo "note: bridged traffic does not pass netfilter here; the neighbour checks prove less"
[ "$(cat /proc/sys/net/ipv4/ip_forward)" = 1 ] || die "ip_forward is off"
# The published port, as Docker publishes it on Linux: DNAT, no proxy between.
nft -f - <<'RULES' || die nat
table ip docker_like {
  chain prerouting { type nat hook prerouting priority dstnat; iifname != "rsh-farm" tcp dport 8080 dnat to 172.31.255.2:80; }
}
RULES

mkdir -p /tmp/www/cgi-bin /run/rsh/conf /run/rsh/guard
printf '#!/bin/sh\necho "Content-Type: text/plain"\necho\necho "$REMOTE_ADDR"\n' >/tmp/www/cgi-bin/who
chmod +x /tmp/www/cgi-bin/who
# On IPv4, as the farm listens (bind_map): a server on both families is told ::ffff:10.9.9.2.
for ns in farm peer out; do ip netns exec "$ns" busybox-extras httpd -p 0.0.0.0:80 -h /tmp/www || die "httpd in $ns"; done
busybox-extras httpd -p 80 -h /tmp/www || die "httpd on the host"

get() { ip netns exec "$1" wget -q -T 3 -O - "http://$2/cgi-bin/who"; }
# What the client outside is seen as by the farm.
seen() { get out 10.9.9.1:8080; }

sleep 1
# Without the guard everything answers: the checks below test the rule, not the set-up.
check "before the guard: farm reaches outside" 0 get farm 10.9.9.2
check "before the guard: farm reaches the host" 0 get farm 172.31.255.1
check "before the guard: farm reaches its neighbour" 0 get farm 172.31.255.3

echo "decoys: {}" >/run/rsh/conf/farm.yaml
check "check fails before the guard has run" 1 sh /guard.sh check
RSH_FARM_BRIDGE=rsh-farm sh /guard.sh >/tmp/guard.log 2>&1 &
guard=$!
for _ in 1 2 3 4 5 6 7 8 9 10; do [ -f /run/rsh/guard/farm.yaml ] && break; sleep 0.5; done

check "the configuration is handed over" 0 cmp -s /run/rsh/conf/farm.yaml /run/rsh/guard/farm.yaml
check "guard.sh check passes" 0 sh /guard.sh check
check "farm does not reach outside" 1 get farm 10.9.9.2
check "farm does not reach the host" 1 get farm 172.31.255.1
check "farm does not ping outside" 1 ip netns exec farm ping -c 1 -W 2 10.9.9.2
check "farm reaches its neighbour on the bridge" 0 get farm 172.31.255.3
check "neighbour does not reach outside either" 1 get peer 10.9.9.2
check "a client outside reaches the published port" 0 seen
addr=$(seen)
if [ "$addr" = 10.9.9.2 ]; then echo "ok   the farm sees the client's own address ($addr)"; else
  echo "FAIL the farm sees '$addr' as the client, not 10.9.9.2"
  fail=1
fi
check "outside still reaches the host" 0 get out 10.9.9.1
nft list table inet rshoney_guard_rsh_farm | grep -q 'packets [1-9]' && echo "ok   the drops are counted" || {
  echo "FAIL no drop was counted"
  fail=1
}

echo "decoys: {changed: true}" >/run/rsh/conf/farm.yaml
sleep 5
check "a new configuration is handed over" 0 cmp -s /run/rsh/conf/farm.yaml /run/rsh/guard/farm.yaml

nft flush ruleset
check "after a flush, check fails" 1 sh /guard.sh check
check "after a flush, the farm is out until the guard looks again" 0 get farm 10.9.9.2
sleep 33
check "the table is put back within 30 s" 0 sh /guard.sh check
check "and the farm is shut in again" 1 get farm 10.9.9.2

kill "$guard" && wait "$guard" 2>/dev/null
check "the rule stays when the guard stops" 0 nft list table inet rshoney_guard_rsh_farm
check "a bridge name that is not one is refused" 1 env RSH_FARM_BRIDGE='x";flush' sh /guard.sh
[ "$fail" = 0 ] || tail -10 /tmp/guard.log
exit "$fail"
