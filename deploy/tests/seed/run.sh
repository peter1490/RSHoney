#!/usr/bin/env bash
# The `seed` job of deploy/compose (bootstrap/seed.sh) against the real rsh-api
# on its in-memory stores, with and without a kill switch engaged: `up` has to
# succeed, so that the farm starts, and nothing that is stopped comes back.
# seed.sh runs here as it is, with its container paths pointed at a temporary
# directory.
#
# Binaries: see ../bins.sh (they run on this machine).
# Exit 0: all pass. 77: cannot run here.
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
DEPLOY=$(cd "$HERE/../.." && pwd)
REPO=$(cd "$DEPLOY/.." && pwd)
SEED=${RSH_SEED_SCRIPT:-$DEPLOY/compose/bootstrap/seed.sh}

skip() { echo "SKIPPED: $*"; exit 77; }
for tool in curl jq python3 sha256sum; do
  command -v "$tool" >/dev/null 2>&1 || skip "$tool not found"
done
# shellcheck source=../bins.sh
. "$HERE/../bins.sh"
"$BIN/rsh-api" --version >/dev/null 2>&1 || skip "the rsh binaries of $BIN do not run on this machine"

T=$(mktemp -d "${TMPDIR:-/tmp}/rsh-deploy-seed.XXXXXX")
api_pid=
cleanup() {
  [ -z "$api_pid" ] || { kill "$api_pid" 2>/dev/null; wait "$api_pid" 2>/dev/null; }
  rm -rf "$T"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

hex32() { head -c 32 /dev/urandom | od -An -v -tx1 | tr -d ' \n'; }
(umask 077; hex32 >"$T/signing.key"; printf 'k1 %s\n' "$(hex32)" >"$T/sealing.key")
cat >"$T/api.toml" <<TOML
[api]
listen = "127.0.0.1:0"
hsts = false
[signing]
key_file = "$T/signing.key"
[sealing]
key_file = "$T/sealing.key"
[dev]
development = true
memory_stores = true
api_key_file = "$T/api-key"
api_key_roles = ["admin"]
TOML
env -i PATH="$PATH" "$BIN/rsh-api" --config "$T/api.toml" >"$T/api.log" 2>&1 &
api_pid=$!
port=
for _ in $(seq 1 100); do
  port=$(sed -n 's/.*"listen":"127\.0\.0\.1:\([0-9]*\)".*/\1/p' "$T/api.log" | head -n 1)
  [ -n "$port" ] && [ -s "$T/api-key" ] && break
  sleep 0.2
done
[ -n "$port" ] || { tail -n 5 "$T/api.log"; echo "FAIL rsh-api does not start"; exit 1; }
API="http://127.0.0.1:$port"

# seed.sh with the paths of its container replaced.
mkdir -p "$T/farm" "$T/profiles" "$T/tmp"
cp -r "$REPO/crates/rsh-profile/tests/fixtures/illustrative-gateway" "$T/profiles/illustrative-gateway@4.2.1"
cp -r "$REPO/profiles/apache-httpd/2.4.72/bundle" "$T/profiles/apache-httpd-2.4.72@2.4.72"
# (/tmp first: the replacements put paths under /tmp themselves.)
sed -e "s#/tmp/#$T/tmp/#g" -e "s#^API=http://127.0.0.1:8081\$#API=$API#" \
  -e "s#/run/rsh/bootstrap/api-key#$T/api-key#" \
  -e "s#^FARM=/run/rsh/farm\$#FARM=$T/farm#" \
  -e "s#/etc/rsh/profiles/#$T/profiles/#g" \
  -e "s#/opt/rsh/render.py#$DEPLOY/dev/demo/lib/render.py#g" "$SEED" >"$T/seed.sh"

seed() { # runs the job as compose does; sets rc, its output is in $T/seed.log
  env -i PATH="$BIN:$PATH" HOME="$T" RSH_FARM_NODE=farm-1 RSH_DECOY_ADDRESS=127.0.0.1 \
    RSH_PROFILES="apache-httpd-2.4.72@2.4.72 illustrative-gateway@4.2.1" \
    RSH_FLEET_TEMPLATE="$DEPLOY/compose/config/fleet.yaml.tmpl" RSH_CATALOG="$DEPLOY/compose/catalog" \
    sh "$T/seed.sh" >"$T/seed.log" 2>&1
  rc=$?
}
call() { # METHOD PATH [JSON]
  curl -sS --noproxy '*' --max-time 20 -X "$1" -H "Authorization: Bearer $(cat "$T/api-key")" \
    -H 'Content-Type: application/json' ${3:+--data "$3"} "$API$2"
}
lifecycles() { call GET '/api/v1/decoys?limit=100' | jq -r '[.items[] | "\(.spec.name // .name)=\(.spec.lifecycle // .lifecycle)"] | sort | join(" ")'; }
engage() { # SCOPE [TARGET]
  call POST /api/v1/kill-switches \
    "$(jq -cn --arg s "$1" --arg t "${2:-}" '{scope: $s, reason: "test"} + (if $t == "" then {} else {target: $t} end)')" |
    jq -e '.state == "engaged"' >/dev/null || { echo "FAIL could not engage a $1 switch"; exit 1; }
}

fail=0
ok() { echo "ok   $*"; }
bad() {
  echo "FAIL $*"
  tail -n 6 "$T/seed.log" | sed 's/^/     /'
  fail=1
}
seeds() { # WHAT: the job succeeds
  seed
  [ "$rc" = 0 ] && ok "seed succeeds $1" || bad "seed exits $rc $1"
}
is() { # WHAT EXPECTED
  local got
  got=$(lifecycles)
  [ "$got" = "$2" ] && ok "$1" || bad "$1: $got"
}
ALL="db-01=active files-01=active jump-01=active mail-01=active web-01=active"

seeds "on an empty platform"
is "every decoy is active" "$ALL"
[ -s "$T/farm/node-token" ] && ok "the farm node has its token" || bad "no node token"
engage twin_farm
seeds "with a twin-farm switch engaged"
grep -q '^seed: fleet applied' "$T/seed.log" && ok "a switch on twins does not hold the fleet definition back" ||
  bad "the fleet was not applied"
web=$(call GET '/api/v1/decoys?limit=100' | jq -r '.items[] | select((.spec.name // .name) == "web-01") | .id')
engage decoy "$web"
paused=${ALL/web-01=active/web-01=paused}
is "the decoy switch paused web-01" "$paused"
seeds "with a decoy switch engaged"
is "web-01 stays paused, the others stay active" "$paused"
engage sensor sns_01m9ytw73beeya5y5bgwyh8dzb
seeds "with a sensor switch engaged"
engage global
seeds "with the global switch engaged"
is "every decoy stays paused" "${ALL//=active/=paused}"
rm -f "$T/farm/node-token"
seeds "with the global switch engaged and no node token (a new farm volume)"
[ -s "$T/farm/node-token" ] && ok "the farm node has its token again" || bad "no node token"
exit $fail
