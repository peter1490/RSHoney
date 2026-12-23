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
# accepts. Looked at every 30 s and applied again (atomic) when it is missing or
# changed, so its counts of dropped packets last; left in place when the service
# stops, so the farm stays shut in.
#
# Fail-closed start, also after a reboot: the farm reads its configuration from a
# volume in memory (compose.yaml, farm-run) that only this script fills, once the
# rule is in place. Docker starts containers after a reboot without compose's
# ordering, and nftables rules do not survive one; a farm started before the rule,
# or on a host where the rule cannot be installed, finds no configuration and
# does not start.
#
#   guard.sh          apply the rule, hand the farm its configuration, keep both
#   guard.sh check    health: the rule is there and the configuration is current
set -eu

BRIDGE="${RSH_FARM_BRIDGE:-rsh-farm}"
case "$BRIDGE" in
  "" | *[!A-Za-z0-9_.-]*) printf 'guard: error: RSH_FARM_BRIDGE="%s" is not an interface name\n' "$BRIDGE" >&2; exit 1 ;;
esac
TABLE="rshoney_guard_$(printf '%s' "$BRIDGE" | tr -c 'A-Za-z0-9_' '_')"
# The farm's configuration: rendered by the init job, given to the farm by this script.
SOURCE=/run/rsh/conf/farm.yaml
HANDOVER=/run/rsh/guard/farm.yaml

if [ "${1:-}" = check ]; then
  # This farm's table with both drop rules, not merely some guard table of the host.
  [ "$(nft list table inet "$TABLE" | grep -c 'ct state new counter.*drop')" -eq 2 ] \
    && cmp -s "$SOURCE" "$HANDOVER"
  exit
fi

hand_over() {
  cmp -s "$SOURCE" "$HANDOVER" && return 0
  (umask 022; cp "$SOURCE" "$HANDOVER.tmp")
  mv -f "$HANDOVER.tmp" "$HANDOVER"
  printf 'guard: farm configuration handed over\n'
}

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

# The table as nft prints it, without its counts.
shape() {
  nft list table inet "$TABLE" 2>/dev/null | sed -E 's/counter packets [0-9]+ bytes [0-9]+/counter/'
}

apply
applied="$(shape)"
[ -n "$applied" ] || { printf 'guard: error: table inet %s is not there after applying it\n' "$TABLE" >&2; exit 1; }
printf 'guard: table inet %s drops new connections from %s to anything outside it\n' "$TABLE" "$BRIDGE"
hand_over
trap 'exit 0' INT TERM
n=0
while :; do
  sleep 2 &
  wait $!
  n=$((n + 1))
  if [ "$n" -ge 15 ]; then
    n=0
    # Only when it is gone or no longer what was applied: applying resets the counts of
    # dropped packets.
    if [ "$(shape)" != "$applied" ]; then
      printf 'guard: table inet %s was missing or changed, applied again\n' "$TABLE"
      apply
    fi
  fi
  hand_over
done
