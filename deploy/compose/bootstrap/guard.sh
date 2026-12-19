#!/bin/sh
# `farm-guard` service of deploy/compose: keeps a host firewall rule that drops
# every connection the farm's network opens towards anything outside it (the
# internet, the host itself, the host's other networks), so that a decoy taken
# over by an attacker cannot reach out. Connections to the decoys' published
# ports and their replies are untouched, and so is traffic inside the farm's
# network (NATS, S3, node-gateway).
#
# Runs in the host's network namespace with NET_ADMIN only. Its own nftables
# table, independent of Docker's rules: a drop there is final whatever Docker
# accepts. Re-applied every 30 s (atomic, idempotent); left in place when the
# service stops, so the farm stays shut in.
set -eu

BRIDGE="${RSH_FARM_BRIDGE:-rsh-farm}"
case "$BRIDGE" in
  "" | *[!A-Za-z0-9_.-]*) printf 'guard: error: RSH_FARM_BRIDGE="%s" is not an interface name\n' "$BRIDGE" >&2; exit 1 ;;
esac
TABLE="rshoney_guard_$(printf '%s' "$BRIDGE" | tr -c 'A-Za-z0-9_' '_')"

apply() {
  nft -f - <<RULES
table inet $TABLE
delete table inet $TABLE
table inet $TABLE {
  chain forward {
    type filter hook forward priority -10; policy accept;
    iifname "$BRIDGE" oifname != "$BRIDGE" ct state new counter drop comment "farm: no new connection out of its network"
  }
  chain input {
    type filter hook input priority -10; policy accept;
    iifname "$BRIDGE" ct state new counter drop comment "farm: no new connection to the host"
  }
}
RULES
}

apply
printf 'guard: table inet %s drops new connections from %s to anything outside it\n' "$TABLE" "$BRIDGE"
trap 'exit 0' INT TERM
while :; do
  sleep 30 &
  wait $!
  apply
done
