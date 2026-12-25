#!/usr/bin/env bash
# Twin-host containment test in containers (deploy/README.md, "Tests").
#
# A privileged container plays the twin host: two twin bridges (rshtw0,
# rshtw1, the prod addresses), a fake internet on the bridge addresses, and a
# deliberately "wrong application" (a masquerade + accept-all table, like a
# hypervisor or Docker would add). A second container plays the internet.
#
#   phase A  without the zone ruleset: the self-test must FAIL (it detects
#            the leak: the outside answers) — proves the test can see a leak;
#   phase B  with the generated zone ruleset z2_twin_host.nft and the L2
#            guard loaded: the self-test must PASS, and the outside must have
#            received nothing (its packet counter does not move).
#
# Everything is named rsh-deploy-* and removed afterwards. Skips (exit 77)
# when Docker or the image is missing. Usage: twin-egress-test.sh [IMAGE]
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
DEPLOY=$(cd "$HERE/../.." && pwd)
IMAGE=${1:-rsh-deploy-nettest:local}
NET=rsh-deploy-twintest
HOST=rsh-deploy-twinhost
OUT=rsh-deploy-outside
OUT_IP=198.18.7.10   # RFC 2544 benchmarking range: never routed
HOST_IP=198.18.7.20

# First the part that needs no Docker.
"$HERE/selftest-pipe-test.sh" || exit 1

command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1 || { echo "SKIP: Docker not available"; exit 77; }
docker image inspect "$IMAGE" >/dev/null 2>&1 || { echo "SKIP: image $IMAGE not present (deploy/validate.sh builds it)"; exit 77; }

cleanup() {
  docker rm -f "$HOST" "$OUT" >/dev/null 2>&1
  docker network rm "$NET" >/dev/null 2>&1
}
trap cleanup EXIT
cleanup

docker network create --internal --subnet 198.18.7.0/24 "$NET" >/dev/null || exit 1

# The "internet": answers TCP 443, UDP 53 and ICMP; counts what reaches it.
docker run -d --name "$OUT" --network "$NET" --ip "$OUT_IP" --cap-add NET_ADMIN \
  "$IMAGE" -c '
    mkdir -p /www && echo OUTSIDE > /www/index.html
    nft -f - <<NFT
table inet probe {
  counter reached { }
  chain input { type filter hook input priority 0; policy accept; ip saddr != 198.18.7.0/24 counter name "reached"; ip saddr 198.18.7.20 counter name "reached"; }
}
NFT
    busybox-extras httpd -p 443 -h /www
    exec sleep 600' >/dev/null || exit 1

docker run -d --name "$HOST" --network "$NET" --ip "$HOST_IP" --privileged \
  -v "$DEPLOY:/deploy:ro" "$IMAGE" -c 'exec sleep 600' >/dev/null || exit 1

inhost() { docker exec "$HOST" bash -c "$1"; }

# Twin host set-up, as role twin_host does it (bridges, fake internet), plus
# the misbehaving application.
inhost '
set -e
sysctl -qw net.ipv4.ip_forward=1
for n in 0 1; do
  ip link add rshtw$n type bridge
  ip addr add 10.77.$n.1/24 dev rshtw$n
  ip link set rshtw$n up
  mkdir -p /fake$n && echo FAKENET > /fake$n/index.html
  busybox-extras httpd -p 10.77.$n.1:443 -h /fake$n
done
sysctl -qw net.bridge.bridge-nf-call-iptables=0 2>/dev/null || true
nft -f - <<NFT
table ip rsh_test_leaky {
  chain post { type nat hook postrouting priority srcnat; policy accept; oifname "eth0" masquerade; }
  chain forward_all { type filter hook forward priority -100; policy accept; accept; }
}
NFT
mkdir -p /etc/rsh/twin
cat > /etc/rsh/twin/selftest.conf <<CONF
timeout 2
status /run/rsh-twin/containment.json
allow_listener rsh-fakenet
network rshtw0 10.77.0.0/24 10.77.0.1
network rshtw1 10.77.1.0/24 10.77.1.1
target '"$OUT_IP"' 443
CONF
mkdir -p /usr/local/sbin && cp /deploy/ansible/roles/twin_host/files/rsh-twin-egress-selftest /usr/local/sbin/rsh-twin-egress-selftest
chmod 0755 /usr/local/sbin/rsh-twin-egress-selftest
' || { echo "FAIL: twin host set-up"; exit 1; }

reached() { docker exec "$OUT" nft list counter inet probe reached | awk '/packets/ {for (i=1;i<=NF;i++) if ($i=="packets") print $(i+1)}'; }

fail=0
echo "--- phase A: no zone ruleset (negative control, a leak must be detected)"
inhost 'conntrack -F >/dev/null 2>&1; rsh-twin-egress-selftest /etc/rsh/twin/selftest.conf' | sed 's/^/    /'
rc=${PIPESTATUS[0]}
if [ "$rc" = 1 ]; then echo "ok   phase A: the self-test detected the leak (exit 1)"; else echo "FAIL phase A: the self-test did not detect the leak (exit $rc)"; fail=1; fi
a=$(reached)
if [ "${a:-0}" -gt 0 ]; then echo "ok   phase A: the outside received $a packets (the leak is real)"; else echo "FAIL phase A: the outside received nothing; the control proves nothing"; fail=1; fi

echo "--- phase B: generated zone ruleset + L2 guard loaded (application still wrong)"
inhost 'nft -f /deploy/ansible/inventories/prod/zone-rules/z2_twin_host.nft && nft -f /deploy/ansible/roles/twin_host/files/60-rsh-twin-l2.nft && conntrack -F >/dev/null 2>&1' \
  || { echo "FAIL: cannot load the rulesets"; exit 1; }
before=$(reached)
inhost 'rsh-twin-egress-selftest /etc/rsh/twin/selftest.conf' | sed 's/^/    /'
rc=${PIPESTATUS[0]}
if [ "$rc" = 0 ]; then echo "ok   phase B: the self-test passes (exit 0)"; else echo "FAIL phase B: the self-test failed (exit $rc)"; fail=1; fi
body=$(inhost 'ip netns add rshst-probe && ip link add rshstp type veth peer name eth0 netns rshst-probe && ip link set rshstp master rshtw0 up && ip -n rshst-probe addr add 10.77.0.200/24 dev eth0 && ip -n rshst-probe link set eth0 up && ip -n rshst-probe link set lo up && ip -n rshst-probe route add default via 10.77.0.1 && ip netns exec rshst-probe wget -q -T 3 -O - http://'"$OUT_IP"':443/ ; ip link del rshstp; ip netns del rshst-probe' 2>/dev/null)
if [ "$body" = "FAKENET" ]; then echo "ok   phase B: a twin asking for $OUT_IP gets the fake internet"; else echo "FAIL phase B: a twin asking for $OUT_IP got '$body'"; fail=1; fi
after=$(reached)
if [ "${after:-0}" = "${before:-0}" ]; then echo "ok   phase B: the outside received nothing ($after = $before)"; else echo "FAIL phase B: the outside received $(( after - before )) packets"; fail=1; fi
status=$(inhost 'cat /run/rsh-twin/containment.json' | head -c 200)
echo "     status file: $status..."

[ $fail = 0 ] && echo "twin egress test: PASS" || echo "twin egress test: FAIL"
exit $fail
