#!/usr/bin/env bash
# The twin egress self-test must read a loaded ruleset as loaded however the
# pipe from `nft` is timed: as `nft ... | grep -q` under pipefail it failed
# about one run in ten, when grep left before nft had written its last line.
# Stub commands only: no root, no Docker.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
SELFTEST="$HERE/../roles/twin_host/files/rsh-twin-egress-selftest"
TMP=$(mktemp -d "${TMPDIR:-/tmp}/rsh-deploy-selftest.XXXXXX")
trap 'rm -rf "$TMP"' EXIT

# A chain listing that arrives in two writes, the second one late.
cat >"$TMP/nft" <<'STUB'
#!/usr/bin/env bash
[ "$1 $2" = "list chain" ] || exit 1
echo '  type filter hook forward priority filter; policy drop;'
sleep 0.2
echo '  counter comment "guard:twin-egress"'
STUB
printf '#!/bin/sh\nexit 0\n' >"$TMP/ss"
printf '#!/bin/sh\nexit 1\n' >"$TMP/ip" # no bridge: the probes are skipped
chmod +x "$TMP/nft" "$TMP/ss" "$TMP/ip"
printf 'network rshtw0 10.77.0.0/24 10.77.0.1\ntarget 198.18.7.10 443\nstatus %s\n' "$TMP/status.json" >"$TMP/conf"

out=$(PATH="$TMP:$PATH" bash "$SELFTEST" "$TMP/conf" 2>&1)
fail=0
for want in "pass ruleset-loaded:" "pass l2-guard-loaded:" "fail rshtw0-bridge:"; do
  if [[ $out == *"$want"* ]]; then echo "ok   self-test with a slow nft: $want"; else
    echo "FAIL self-test with a slow nft: no line \"$want\""
    fail=1
  fi
done
exit $fail
