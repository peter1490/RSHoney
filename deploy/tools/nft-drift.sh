#!/usr/bin/env bash
# Is the running table inet rsh_zone what the installed ruleset file says?
#
#   nft-drift.sh FILE        # on the host, as root (exit 0 same, 1 differs)
#
# FILE is loaded into a new, empty network namespace and listed there; that
# listing is compared with the host's. Counter values are ignored; anything
# else that differs (a rule added, removed or changed by hand, a set element)
# is reported. FILE itself is checked against the zone model with
# `zonectl.py check-file`. From the bastion, on every host:
#
#   ansible all -b -m script -a '../tools/nft-drift.sh /etc/nftables.d/50-rsh-zone.nft'
set -euo pipefail

[ $# -eq 1 ] && [ -r "$1" ] || { sed -n '2,13p' "$0" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "nft-drift: needs root" >&2; exit 2; }
command -v nft >/dev/null && command -v ip >/dev/null || { echo "nft-drift: needs nft and ip" >&2; exit 2; }

netns="rsh-drift-$$"
work=$(mktemp -d)
cleanup() { ip netns del "$netns" 2>/dev/null || true; rm -rf "$work"; }
trap cleanup EXIT

# `packets N bytes M` is the only part of a listing that moves by itself.
list() { sed -E 's/packets [0-9]+ bytes [0-9]+/packets - bytes -/g'; }

ip netns add "$netns"
ip netns exec "$netns" nft -f "$1"
ip netns exec "$netns" nft list table inet rsh_zone | list >"$work/file"
if ! nft list table inet rsh_zone >"$work/raw" 2>/dev/null; then
  echo "nft-drift: DRIFT: table inet rsh_zone is not loaded" >&2
  exit 1
fi
list <"$work/raw" >"$work/running"
if diff -u "$work/file" "$work/running" >"$work/diff"; then
  echo "nft-drift: the running table matches $1"
else
  sed -e "s|$work/file|$1|" -e "s|$work/running|running|" "$work/diff"
  echo "nft-drift: DRIFT: the running table differs from $1" >&2
  exit 1
fi
