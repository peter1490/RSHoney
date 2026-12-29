#!/usr/bin/env bash
# The single-host procedure of runbooks/rotate-keys.md for the profile signing
# key, run line by line against compose.yaml: the real `init` job (bootstrap/
# init.sh), `farm-guard` (bootstrap/guard.sh, in a network namespace of its own)
# and the volumes and start order between them. rsh-farm and rsh-api are small
# stand-ins: the farm remembers the configuration it read at start, and its
# `--check` verifies the signed releases against the key in it.
# Exit 77 = skipped.
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
DEPLOY=$(cd "$HERE/../.." && pwd)
RUNBOOK=${RSH_ROTATE_RUNBOOK:-$DEPLOY/runbooks/rotate-keys.md}
IMAGE=rsh-deploy-rotate:local
NETTEST=rsh-deploy-nettest:local

skip() { echo "SKIPPED: $*"; exit 77; }
# shellcheck source=../build-proxy.sh
. "$HERE/../build-proxy.sh"
command -v python3 >/dev/null 2>&1 || skip "python3 not found"
{ command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1 && docker info >/dev/null 2>&1; } ||
  skip "Docker with Compose is not available"

PROJECT="rsh-deploy-rotate-$$"
TMP=$(mktemp -d "${TMPDIR:-/tmp}/rsh-deploy-rotate.XXXXXX")
dc() { docker compose -p "$PROJECT" -f "$TMP/compose.json" --env-file "$TMP/env" "$@"; }
cleanup() {
  dc down -v --remove-orphans >/dev/null 2>&1
  rm -rf "$TMP"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

docker image inspect "$NETTEST" >/dev/null 2>&1 ||
  docker build -q ${BUILD_PROXY[@]+"${BUILD_PROXY[@]}"} -t "$NETTEST" -f "$DEPLOY/tools/nettest.Dockerfile" "$DEPLOY/tools" >/dev/null 2>&1 ||
  skip "cannot build $NETTEST (offline?)"
cat >"$TMP/rsh-api" <<'SH'
#!/bin/sh
# Stand-in: the public half of a fleet or recorder seed (only its shape matters here).
[ "$1" = --print-signing-key ] || exit 2
pub=$(sha256sum "$RSH_API_SIGNING_KEY_FILE" | cut -c1-64)
printf '{"key_id":"ed25519:%s","public_key":"%s"}\n' "$(printf '%s' "$pub" | cut -c1-16)" "$pub"
SH
cat >"$TMP/rsh-farm" <<'PY'
#!/usr/bin/env python3
"""Stand-in for rsh-farm: keeps what it read at start; --check verifies the releases."""
import base64, os, pathlib, re, shutil, subprocess, sys, time

args = sys.argv[1:]
config = pathlib.Path(args[args.index("--config") + 1])
if "--check" in args:
    key = re.search(r'bundle_keys:\s*\n\s*"[^"]+": "([0-9a-f]{64})"', config.read_text())[1]
    der = pathlib.Path("/tmp/key.der")
    der.write_bytes(bytes.fromhex("302a300506032b6570032100" + key))
    bundles = sorted(pathlib.Path("/run/rsh/bundles").iterdir())
    for bundle in bundles:
        sig = pathlib.Path("/tmp/sig")
        sig.write_bytes(base64.b64decode(re.search(r"signature: (\S+)", (bundle / "signature.yaml").read_text())[1]))
        subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", der, "-rawin",
                        "-in", bundle / "manifest.yaml", "-sigfile", sig], check=True, stdout=subprocess.DEVNULL)
    print(f"{len(bundles)} releases verify")
    sys.exit(0 if bundles else 1)
shutil.copy(config, "/tmp/loaded")
while True:
    time.sleep(3600)
PY
chmod 0755 "$TMP/rsh-api" "$TMP/rsh-farm"
printf 'FROM %s\nRUN apk add --no-cache openssl jq python3\nCOPY rsh-api rsh-farm /usr/local/bin/\n' "$NETTEST" >"$TMP/Dockerfile"
docker build -q ${BUILD_PROXY[@]+"${BUILD_PROXY[@]}"} -t "$IMAGE" "$TMP" >/dev/null 2>&1 ||
  skip "cannot build $IMAGE (offline?)"

# compose.yaml with its secrets made up, cut down to the three services.
{
  sed -n '1,/^# --- Secrets/p' "$DEPLOY/compose/.env.example" | sed '$d'
  for name in NATS_PLATFORM_PASSWORD NATS_FARM_PASSWORD CLICKHOUSE_PASSWORD POSTGRES_PASSWORD \
    S3_SECRET_KEY RSH_OIDC_API_CLIENT_SECRET S3_ACCESS_KEY RSH_ADMIN_PASSWORD_HASH RSH_APPROVER_PASSWORD_HASH; do
    echo "$name=test-$$-$RANDOM"
  done
} >"$TMP/env"
docker compose -f "$DEPLOY/compose/compose.yaml" --env-file "$TMP/env" config --format json >"$TMP/full.json" 2>/dev/null ||
  skip "docker compose cannot read deploy/compose/compose.yaml"
python3 - "$TMP/full.json" "$IMAGE" >"$TMP/compose.json" <<'PY' || exit 1
import json, sys

full = json.load(open(sys.argv[1]))
services = {name: full["services"][name] for name in ("init", "farm-guard", "farm")}
for service in services.values():
    for key in ("build", "pull_policy", "profiles", "ports", "dns", "networks", "deploy"):
        service.pop(key, None)
    service["image"] = sys.argv[2]
    service["network_mode"] = "none"
farm = services["farm"]
farm["depends_on"] = {k: v for k, v in farm["depends_on"].items() if k in ("farm-guard", "init")}
farm["entrypoint"] = ["/usr/local/bin/rsh-farm"]
farm["stop_signal"] = "SIGKILL"
farm["volumes"] = [v for v in farm["volumes"] if v["type"] == "volume"]
full["services"] = services
full.pop("networks", None)
json.dump(full, sys.stdout)
PY

fail=0
ok() { echo "ok   $*"; }
bad() { echo "FAIL $*"; fail=1; }
# The 64 hex digits of the one bundle key of a farm configuration, on standard input.
bundle_key() { sed -n '/bundle_keys:/{n;s/.*: "\([0-9a-f]\{64\}\)".*/\1/p;}'; }
loaded_key() { dc exec -T farm cat /tmp/loaded | bundle_key; }
# The public half of the private key in the volume, as the runbook derives one.
volume_key() {
  dc run --rm --no-deps -T --entrypoint sh init -c \
    'openssl pkey -in /run/rsh/signing/bundle-signing.pem -pubout -outform DER | tail -c 32 | od -An -v -tx1 | tr -d " \n"' 2>/dev/null
}

dc up -d --wait --wait-timeout 120 >"$TMP/up.log" 2>&1 || { tail -n 20 "$TMP/up.log"; bad "the stand-in stack starts"; exit 1; }
old=$(loaded_key)
[ ${#old} = 64 ] && [ "$old" = "$(volume_key)" ] && ok "the farm starts trusting the key of the bundle-key volume" ||
  { bad "no bundle key in the farm's configuration"; exit 1; }

# The commands of the runbook's single-host section, in order.
python3 - "$RUNBOOK" >"$TMP/commands" <<'PY'
import pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text()
section = re.search(r"^## Profile signing key\n(.*?)(?=^## )", text, re.M | re.S)[1]
block = re.search(r"^### Single host.*?^```sh\n(.*?)^```", section, re.M | re.S)
print("\n".join(l for l in (block[1].splitlines() if block else []) if l.strip() and not l.startswith("#")))
PY
[ -s "$TMP/commands" ] || { bad "the runbook has no single-host commands for the profile signing key"; exit 1; }
ran=0 restarted=0
while IFS= read -r line <&3; do
  command=${line/docker compose -f deploy\/compose\/compose.yaml/docker compose -p $PROJECT -f $TMP/compose.json --env-file $TMP/env}
  [ "$command" != "$line" ] || { bad "not a compose command of the stack: $line"; continue; }
  case "$line" in
    *" restart farm"*)
      restarted=1
      [ "$(loaded_key)" = "$old" ] && ok "before the restart the running farm still trusts the old key" ||
        bad "the farm took the new key without a restart: the runbook's text is out of date" ;;
  esac
  tries=1
  case "$line" in *"guard.sh check"*) tries=30 ;; esac # "repeat until then"
  rc=1
  while [ "$tries" -gt 0 ]; do
    bash -c "$command" </dev/null >"$TMP/out.$ran" 2>"$TMP/err" && { rc=0; break; }
    tries=$((tries - 1))
    sleep 1
  done
  [ "$rc" = 0 ] || { bad "fails: $line"; tail -n 5 "$TMP/err" | sed 's/^/     /'; }
  ran=$((ran + 1))
done 3<"$TMP/commands"
[ "$fail" = 0 ] && ok "all $ran commands of the runbook run"
new=$(volume_key)
[ ${#new} = 64 ] && [ "$new" != "$old" ] && ok "a new private key" || bad "the private key was not replaced"
[ "$restarted" = 1 ] && [ "$(loaded_key)" = "$new" ] && ok "the running farm trusts the new key" ||
  bad "the running farm does not trust the new key"
# From a file: `cat | grep -q` fails under pipefail when grep leaves before cat has written all.
cat "$TMP"/out.* >"$TMP/shown"
[ "$(bundle_key <"$TMP/shown" | sort -u | grep -c .)" = 2 ] && grep -q "$old" "$TMP/shown" && grep -q "$new" "$TMP/shown" &&
  ok "the runbook's own checks show the old key, then the new one" || bad "the runbook's checks do not show both keys"
grep -q 'releases verify' "$TMP"/out.* && ok "the releases the stack ships verify under the new key" || bad "the check did not verify the releases"

# The compromised-key variant: the same commands with the farm stopped by its kill file
# around them. (That seed then lets `up` succeed with a switch engaged: tests/seed/.)
python3 - "$RUNBOOK" >"$TMP/emergency" <<'PY'
import pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text()
section = re.search(r"^### A compromised key\n(.*?)(?=^## )", text, re.M | re.S)
blocks = re.findall(r"^```sh\n(.*?)^```", section[1] if section else "", re.M | re.S)
print(blocks[0] + "@steps\n" + blocks[1] if len(blocks) == 2 else "", end="")
PY
[ -s "$TMP/emergency" ] || { bad "the runbook has no commands that stop and release the farm for a compromised key"; exit 1; }
killed() { dc run --rm --no-deps -T --entrypoint sh init -c '[ -e /var/lib/rsh-farm/KILL ]' >/dev/null 2>&1; }
as_written() { # RUNBOOK-LINE
  local command=${1/docker compose -f deploy\/compose\/compose.yaml/docker compose -p $PROJECT -f $TMP/compose.json --env-file $TMP/env}
  local tries=1
  case "$1" in *"guard.sh check"*) tries=30 ;; esac
  while [ "$tries" -gt 0 ]; do
    bash -c "$command" </dev/null >"$TMP/emergency.out" 2>"$TMP/err" && return 0
    tries=$((tries - 1))
    sleep 1
  done
  bad "fails: $1"
  tail -n 5 "$TMP/err" | sed 's/^/     /'
}
before=$(volume_key)
while IFS= read -r line <&3; do
  if [ "$line" != "@steps" ]; then as_written "$line"; continue; fi
  killed && ok "the emergency command stops the farm with its kill file" || bad "no kill file before the rotation"
  while IFS= read -r step <&4; do as_written "$step"; done 4<"$TMP/commands"
  killed && ok "the kill file stays through the rotation" || bad "the rotation removed the kill file"
done 3<"$TMP/emergency"
after=$(volume_key)
[ ${#after} = 64 ] && [ "$after" != "$before" ] && [ "$(loaded_key)" = "$after" ] &&
  ok "the stopped farm trusts the newest key" || bad "the emergency rotation did not replace the key"
killed && bad "the last emergency command leaves the kill file" || ok "the last command lifts the kill file"
exit $fail
