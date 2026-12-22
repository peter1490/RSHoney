#!/usr/bin/env bash
# Runs in the test image (run.sh), units mounted at /units.
set -euo pipefail

cp /units/* /etc/systemd/system/

# `verify` wants the programs and accounts the units name.
for unit in /units/*.service; do
  sed -nE 's/^Exec[A-Za-z]*=[-@:+!]*([^ ]+).*/\1/p' "$unit"
done | sort -u | while read -r program; do
  [ -x "$program" ] || install -D -m 0755 /bin/true "$program"
done
sed -nE 's/^(User|Group)=(.+)$/\2/p' /units/*.service | sort -u | while read -r account; do
  id "$account" >/dev/null 2>&1 || useradd --system --user-group "$account" 2>/dev/null || useradd --system -g "$account" "$account"
done

rc=0
for unit in /units/*; do
  name=$(basename "$unit")
  # Anything systemd says about one of our units is a defect (an unknown key or
  # a bad value is only a warning to it).
  out=$(systemd-analyze verify --man=no "/etc/systemd/system/$name" 2>&1) || rc=1
  if printf '%s\n' "$out" | grep -E '(^|/)rsh-' ; then
    echo "FAIL verify $name"
    rc=1
  else
    echo "ok verify $name"
  fi
done

# Exposure as systemd scores it (0 safest, 10 worst), for the services that
# read hostile input. The limits are what the units reach today: raising one
# means a protection was removed.
for check in rsh-edge.service:20 rsh-farm.service:17 rsh-node-relay.service:12; do
  name=${check%:*}
  limit=${check#*:}
  [ -f "/units/$name" ] || { echo "FAIL security $name: not rendered"; rc=1; continue; }
  line=$(systemd-analyze security --offline=yes --man=no "/units/$name" 2>&1 | grep -E 'Overall exposure level' || true)
  score=$(printf '%s\n' "$line" | grep -oE '[0-9]+\.[0-9]' | head -1 | tr -d .)
  if [ -n "$score" ] && [ "$score" -le "$limit" ]; then
    echo "ok security $name ($line)"
  else
    echo "FAIL security $name: limit $((limit / 10)).$((limit % 10)) ($line)"
    rc=1
  fi
done
exit $rc
