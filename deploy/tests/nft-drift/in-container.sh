#!/bin/sh
# Runs in the test container (NET_ADMIN, SYS_ADMIN for `ip netns`, no network):
# every generated zone ruleset, loaded and compared by tools/nft-drift.sh.
set -u
fail=0
counted=0
check() { # name, expected exit status, command...
  name=$1 want=$2
  shift 2
  out=$("$@" 2>&1)
  got=$?
  if [ "$got" = "$want" ]; then echo "ok   $name"; else
    echo "FAIL $name (exit $got, wanted $want)"
    printf '%s\n' "$out" | tail -20
    fail=1
  fi
}

# Somewhere to route to, so that packets reach the output hook.
ip link add v0 type veth peer name v1 && ip link set v0 up && ip link set v1 up &&
  ip addr add 198.18.0.1/24 dev v0 && ip route add default dev v0 || { echo "FAIL no route"; exit 1; }

for f in /deploy/ansible/inventories/prod/zone-rules/*.nft; do
  zone=$(basename "$f" .nft)
  nft flush ruleset
  check "$zone: no table loaded" 1 /deploy/tools/nft-drift.sh "$f"
  nft -f "$f" || { echo "FAIL $zone: does not load"; fail=1; continue; }
  # A counter that has moved is not drift. The farm's ruleset counts what a
  # decoy address sends outside its tunnel: send one such packet.
  if grep -q 'set z1_decoys_loc4' "$f"; then
    ip addr add 198.51.100.129/32 dev v0
    ping -c 1 -W 1 -I 198.51.100.129 203.0.113.99 >/dev/null 2>&1
    ip addr del 198.51.100.129/32 dev v0
    nft list table inet rsh_zone | grep -q 'packets [1-9]' || { echo "FAIL $zone: no counter moved"; fail=1; }
    counted=$((counted + 1))
  fi
  check "$zone: as installed" 0 /deploy/tools/nft-drift.sh "$f"
  nft add rule inet rsh_zone output udp dport 9999 accept
  check "$zone: a rule added by hand" 1 /deploy/tools/nft-drift.sh "$f"
  nft flush ruleset
  nft -f "$f"
  handle=$(nft -a list chain inet rsh_zone output | sed -n 's/.* accept.*# handle \([0-9]*\)$/\1/p' | head -1)
  nft delete rule inet rsh_zone output handle "$handle"
  check "$zone: a rule removed by hand" 1 /deploy/tools/nft-drift.sh "$f"
done
[ "$counted" -ge 1 ] || { echo "FAIL no ruleset had a counter to move"; fail=1; }
[ "$(ip netns list | grep -c rsh-drift)" = 0 ] || { echo "FAIL a namespace was left behind"; fail=1; }
exit "$fail"
