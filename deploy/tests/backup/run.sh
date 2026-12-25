#!/usr/bin/env bash
# deploy/backup/rsh-backup.sh on the real store images: seeds PostgreSQL,
# ClickHouse, NATS JetStream, the object store, the key volumes and the farm's
# volume, backs up, destroys every volume, restores into empty ones and
# compares. Also: a backup while the farm writes and removes files; a backup
# that fails or is interrupted (the services it stopped run again, nothing half
# done is left); a restore on a host where switches were engaged since the
# backup, and one that fails part way (the farm is left stopped); a farm volume
# made by hand, without compose's labels; and what the script refuses.
# The API, the workers and the farm are stand-ins that only sleep.
#
#   run.sh [dev]     the stores of deploy/dev, and one key volume of the test's
#   run.sh compose   the stores of deploy/compose as that file configures them
#                    (accounts, grants, hardening) and its key volumes, without
#                    the platform's own images
#
# A project of its own on ephemeral loopback ports; needs about 2 GB of memory.
# Exit 77 = skipped.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
DEPLOY=$(cd "$HERE/../.." && pwd)
SCRIPT="$DEPLOY/backup/rsh-backup.sh"

STACK=${1:-dev}
case "$STACK" in dev | compose) ;; *) echo "usage: run.sh [dev|compose]" >&2; exit 2 ;; esac

skip() { echo "SKIPPED: $*"; exit 77; }
command -v python3 >/dev/null 2>&1 || skip "python3 not found"
{ command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1 && docker info >/dev/null 2>&1; } ||
  skip "Docker with Compose is not available"

PROJECT="rsh-deploy-backup-$$"
TMP=$(mktemp -d "${TMPDIR:-/tmp}/rsh-deploy-backup.XXXXXX")
ENV="$TMP/env"
if [ "$STACK" = dev ]; then
  sed -E 's/^(NATS_PORT|NATS_MONITOR_PORT|CLICKHOUSE_HTTP_PORT|CLICKHOUSE_NATIVE_PORT|POSTGRES_PORT|S3_PORT|S3_CONSOLE_PORT)=.*/\1=0/' \
    "$DEPLOY/dev/.env.example" >"$ENV"
else
  # What setup.sh would write, with values of the test's own, and what the
  # helpers below read (compose.yaml sets those itself).
  {
    sed -n '1,/^# --- Secrets/p' "$DEPLOY/compose/.env.example" | sed '$d'
    for name in NATS_PLATFORM_PASSWORD NATS_FARM_PASSWORD CLICKHOUSE_PASSWORD POSTGRES_PASSWORD \
      S3_SECRET_KEY RSH_OIDC_API_CLIENT_SECRET; do
      echo "$name=test-$$-$RANDOM$RANDOM"
    done
    printf '%s\n' "S3_ACCESS_KEY=rsh-test-$$" "RSH_ADMIN_PASSWORD_HASH=unused" \
      "RSH_APPROVER_PASSWORD_HASH=unused" "RSH_FARM_BRIDGE=rshbk$$" \
      NATS_PLATFORM_USER=rsh-platform CLICKHOUSE_USER=rsh CLICKHOUSE_DB=rsh \
      POSTGRES_USER=rsh POSTGRES_DB=rsh
  } >"$ENV"
fi
PG_IMAGE=postgres:18.7-alpine@sha256:160c9d77c84f677c94b26bd4756374f9e5a482a2d225b727776e4d8ad864bf58
if [ "${RSH_DEPLOY_NO_PULL:-0}" = 1 ]; then pull=never; else pull=missing; fi
# The same allowance as compose/setup.sh makes for ClickHouse's open files.
if ! docker run --rm --pull "$pull" --network none --ulimit nofile=262144:262144 --entrypoint true "$PG_IMAGE" >/dev/null 2>&1; then
  nofile=$(docker run --rm --pull "$pull" --network none --entrypoint sh "$PG_IMAGE" -c 'ulimit -Hn') ||
    skip "cannot run a container from $PG_IMAGE"
  printf '\nCLICKHOUSE_NOFILE=%s\n' "$nofile" >>"$ENV"
  echo "note: this Docker daemon gives at most $nofile open files; ClickHouse runs with that"
fi
if [ "$STACK" = dev ]; then
KEYS=probe-keys
# A volume like the key volumes of deploy/compose, the farm's volume, stand-ins for
# the services, and no identity provider.
cat >"$TMP/override.yaml" <<YAML
services:
  oidc:
    profiles: [unused]
  keys:
    image: $PG_IMAGE
    command: ["true"]
    network_mode: none
    volumes: [probe-keys:/v]
  api: { image: "$PG_IMAGE", entrypoint: ["sleep"], command: ["100000"], network_mode: none, stop_signal: SIGKILL }
  workers: { image: "$PG_IMAGE", entrypoint: ["sleep"], command: ["100000"], network_mode: none, stop_signal: SIGKILL }
  farm: { image: "$PG_IMAGE", entrypoint: ["sleep"], command: ["100000"], network_mode: none, stop_signal: SIGKILL,
          volumes: ["farm-state:/var/lib/rsh-farm"] }
volumes:
  probe-keys:
  farm-state:
YAML
# The script takes one compose file: merge the two, under the test's own project
# name (every network and volume name carries it).
docker compose --project-name "$PROJECT" --project-directory "$DEPLOY/dev" \
  -f "$DEPLOY/dev/compose.yaml" -f "$TMP/override.yaml" --env-file "$ENV" \
  config --no-path-resolution --no-interpolate >"$TMP/compose.yaml" 2>/dev/null ||
  skip "docker compose cannot merge the dev stack with the test's override"
sed -i "s#source: \./#source: $DEPLOY/dev/#" "$TMP/compose.yaml"
# This test ends with `down -v`: never on a volume of the development stack.
if grep -q 'rsh-dev' <(grep -E '^ *name:' "$TMP/compose.yaml"); then
  echo "FAIL a name of the development stack is left in the merged file"
  exit 1
fi
else
KEYS=control-keys
docker compose --project-name "$PROJECT" -f "$DEPLOY/compose/compose.yaml" --env-file "$ENV" \
  --profile '*' config --format json >"$TMP/full.json" 2>/dev/null ||
  skip "docker compose cannot read deploy/compose/compose.yaml"
python3 - "$TMP/full.json" "$PG_IMAGE" >"$TMP/compose.yaml" <<'PY' || exit 1
import json, sys

# The four stores of compose.yaml as they are, its volumes and networks, and one
# job that mounts the key volumes so that they exist. JSON is YAML to compose.
full = json.load(open(sys.argv[1]))
stores = ("nats", "clickhouse", "postgres", "s3")
services = {name: full["services"][name] for name in stores}
for service in services.values():
    service.pop("depends_on", None)
    service.pop("profiles", None)
services["nats"]["ports"] = [{"target": 4222, "published": "0", "host_ip": "127.0.0.1", "protocol": "tcp"}]
keys = ["control-keys", "bundle-key", "bootstrap-key", "farm-state", "farm-config", "gateway-tls", "rule-export"]
services["keys"] = {
    "image": sys.argv[2],
    "command": ["true"],
    "network_mode": "none",
    "volumes": [{"type": "volume", "source": k, "target": "/k/" + k} for k in keys],
}
# Stand-ins for the API, the workers and the farm: what the script stops, starts
# and refuses to restore under.
for name in ("api", "workers", "farm"):
    services[name] = {"image": sys.argv[2], "entrypoint": ["sleep"], "command": ["100000"],
                      "network_mode": "none", "stop_signal": "SIGKILL"}
services["farm"]["volumes"] = [{"type": "volume", "source": "farm-state", "target": "/var/lib/rsh-farm"}]
missing = [k for k in keys if k not in full["volumes"]]
if missing:
    sys.exit("compose.yaml has no volume " + ", ".join(missing))
full["services"] = services
json.dump(full, sys.stdout)
PY
fi

dc() { docker compose -f "$TMP/compose.yaml" --env-file "$ENV" "$@"; }
CHURN="$PROJECT-churn"
cleanup() {
  docker rm -f "$CHURN" >/dev/null 2>&1
  dc --profile init --profile unused --profile monitoring down -v --remove-orphans >/dev/null 2>&1
  # `down -v` leaves a volume that compose did not make.
  docker volume rm -f "${PROJECT}_farm-state" >/dev/null 2>&1
  rm -rf "$TMP"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

fail=0
ok() { echo "ok   $*"; }
bad() { echo "FAIL $*"; fail=1; }
die() { echo "FAIL $*"; exit 1; }
check() { if "${@:2}" >"$TMP/out" 2>&1; then ok "$1"; else bad "$1"; sed 's/^/     /' "$TMP/out" | tail -n 15; fi; }
refused() { # DESCRIPTION NEEDLE COMMAND...
  if "${@:3}" >"$TMP/out" 2>&1; then bad "$1: accepted"; elif grep -q -- "$2" "$TMP/out"; then ok "$1: refused"; else
    bad "$1: refused for another reason"; sed 's/^/     /' "$TMP/out" | tail -n 5
  fi
}

set -a
# shellcheck disable=SC1090
. "$ENV"
set +a

up() { dc up -d --wait --wait-timeout 300 --pull "$pull" nats clickhouse postgres s3 api workers farm >"$TMP/up.log" 2>&1; }
up || { tail -n 20 "$TMP/up.log"; skip "the $STACK stack's stores did not start (images missing, or too little memory)"; }
if [ "$STACK" = dev ]; then
  dc --profile init run --rm --pull "$pull" s3-init >"$TMP/up.log" 2>&1 || { tail -n 5 "$TMP/up.log"; die "bucket job"; }
fi
dc create --pull "$pull" keys >/dev/null 2>&1 || die "cannot create the key volumes"

export RSH_BACKUP_COMPOSE_FILE="$TMP/compose.yaml" RSH_BACKUP_ENV_FILE="$ENV"
# compose: the script's own list of key volumes.
[ "$STACK" = compose ] || export RSH_BACKUP_VOLUMES="probe-keys farm-state"

nats_port() { dc port nats 4222 | sed 's/.*://'; }
jetstream() { python3 -B "$HERE/jetstream.py" 127.0.0.1 "$(nats_port)" "$1"; }
pg() { dc exec -T postgres psql -v ON_ERROR_STOP=1 -qtA -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "$1"; }
chq() { dc exec -T clickhouse clickhouse-client --user "$CLICKHOUSE_USER" --password "$CLICKHOUSE_PASSWORD" -q "$1"; }
s3() {
  docker run --rm -i --network "container:$(dc ps -q s3)" \
    -e RCLONE_CONFIG_S_TYPE=s3 -e RCLONE_CONFIG_S_PROVIDER=Other -e RCLONE_CONFIG_S_ENDPOINT=http://127.0.0.1:9000 \
    -e RCLONE_CONFIG_S_FORCE_PATH_STYLE=true -e "RCLONE_CONFIG_S_ACCESS_KEY_ID=$S3_ACCESS_KEY" \
    -e "RCLONE_CONFIG_S_SECRET_ACCESS_KEY=$S3_SECRET_KEY" \
    rclone/rclone:1.76.1@sha256:62dae32d3bf7a5d665b6bdb184ae8a154f94a4ef3481de0172d9f25768166134 --config /dev/null "$@"
}
keys() { docker run --rm --network none -v "${PROJECT}_${KEYS}:/v" --entrypoint sh "$PG_IMAGE" -c "$1"; }
farm() { docker run --rm --network none -v "${PROJECT}_farm-state:/v" --entrypoint sh "$PG_IMAGE" -c "$1"; }
# Every file of the farm's volume, by content.
farm_state() {
  farm 'cd /v && find . ! -type d | sort | while read -r f; do printf "%s %s\n" "$f" "$(sha256sum <"$f" | cut -c1-16)"; done'
}
# The farm's stored kill list as rsh-farm keeps it (a signed document; the payload is JSON in a string).
kill_list() { # GENERATION ENGAGED-JSON-ESCAPED
  printf '{"kind":"rshoney.kill-switches.v1","key_id":"k1","payload":"{\\"generation\\":%s,\\"issued_at\\":\\"2026-12-24T00:00:00Z\\",\\"engaged\\":[%s]}","signature":"00"}' "$1" "$2"
}
running_services() { dc ps --status running --services | sort | tr '\n' ' '; }
ALL_RUNNING="api clickhouse farm nats postgres s3 workers "
all_running() { # DESCRIPTION
  [ "$(running_services)" = "$ALL_RUNNING" ] && ok "$1" || bad "$1: running: $(running_services)"
}
stop_app() { dc stop api workers farm >/dev/null 2>&1; }
# Everything compared after the restore.
state() {
  echo "postgres: $(pg "SELECT count(*) || ' ' || md5(string_agg(v, ',' ORDER BY id)) FROM backup_probe")"
  echo "postgres tables: $(pg "SELECT count(*) FROM information_schema.tables WHERE table_schema NOT IN ('pg_catalog','information_schema')")"
  echo "clickhouse events: $(chq "SELECT count(), sum(cityHash64(timestamp, event_dataset)) FROM rsh.events")"
  echo "clickhouse views: $(chq "SELECT count() FROM system.tables WHERE database='rsh' AND engine='MaterializedView'")"
  echo "clickhouse rollup: $(chq "SELECT sum(events) FROM rsh.events_hourly" 2>/dev/null || echo none)"
  echo "nats: $(jetstream state)"
  # Contents, read back: a streamed upload has no stored checksum, a copied one has.
  echo "s3: $(s3 md5sum --download s: 2>/dev/null | sort -k2; s3 lsf -R --files-only s: | sort)"
  echo "keys: $(keys 'cd /v && find . | sort && sha256sum signing.key sub/pepper && stat -c "%u:%g %a %n" . signing.key sub sub/pepper')"
}

# --- seed ------------------------------------------------------------------------------------
# The event tables as `just dev-migrate` applies them: the image's entrypoint runs the
# init SQL without naming a database, so a fresh volume has them in `default`.
for sql in "$DEPLOY"/dev/init/clickhouse/*.sql; do
  dc exec -T clickhouse clickhouse-client --user "$CLICKHOUSE_USER" --password "$CLICKHOUSE_PASSWORD" \
    --database "$CLICKHOUSE_DB" --multiquery <"$sql" || die "apply $sql"
done
pg "CREATE TABLE backup_probe(id int PRIMARY KEY, v text); INSERT INTO backup_probe SELECT i, md5(i::text) FROM generate_series(1,5000) i" >/dev/null || die "seed postgres"
chq "INSERT INTO rsh.events (timestamp, event_dataset) SELECT toDateTime64('2026-01-01 00:00:00', 9, 'UTC') + number, 'backup.probe' FROM numbers(20000)" || die "seed clickhouse"
jetstream seed >/dev/null || die "seed nats"
if [ "$STACK" = compose ]; then # deploy/compose has these from its `storage` job
  s3 mkdir s:rsh-captures >/dev/null 2>&1 && s3 mkdir s:rsh-samples >/dev/null 2>&1 || die "buckets"
fi
printf 'first object\n' | s3 rcat s:rsh-captures/sha256/aa/one || die "seed s3"
head -c 3000000 /dev/urandom | s3 rcat s:rsh-samples/two.bin || die "seed s3"
keys 'umask 077; head -c 32 /dev/urandom >/v/signing.key; mkdir /v/sub; echo pepper >/v/sub/pepper; chown -R 65532:65532 /v; chmod 700 /v /v/sub; chmod 600 /v/signing.key /v/sub/pepper' || die "seed volume"
# The farm's volume as it is after a while: a kill list with nothing engaged, event numbers,
# a recording waiting to be uploaded.
farm 'mkdir -p /v/state /v/kill /v/object-spool/ready' && kill_list 5 '' |
  docker run --rm -i --network none -v "${PROJECT}_farm-state:/v" --entrypoint sh "$PG_IMAGE" -c 'cat >/v/state/kill-switches.last.json' &&
  farm 'echo "{\"version\":1,\"next\":4096}" >/v/state/event-sequence; echo waiting >/v/object-spool/ready/r1; chown -R 65532:65532 /v' ||
  die "seed farm volume"
farm_state >"$TMP/farm.backup"
state >"$TMP/before" || die "cannot read the seeded state"
sed 's/^/     /' "$TMP/before" | cut -c1-200

# --- back up -------------------------------------------------------------------------------------
# With the script's own list of services to stop (api, workers).
check "backup" "$SCRIPT" backup "$TMP/backup"
all_running "the services the backup stopped run again"
check "the backup verifies" "$SCRIPT" verify "$TMP/backup"
[ "$(stat -c %a "$TMP/backup")" = 700 ] && ok "the backup directory is mode 700" || bad "mode of the backup directory"
[ -z "$(find "$TMP/backup" -perm /077)" ] && ok "nothing in the backup is readable by others" || bad "a file of the backup is open to others"
[ -z "$(find "$TMP/backup" ! -user "$(id -u)")" ] && ok "every file of the backup belongs to the caller" ||
  bad "a file of the backup belongs to another user"
refused "backing up over an existing backup" "exists" "$SCRIPT" backup "$TMP/backup"

# --- a backup while the farm writes and removes files ----------------------------------------------
# The farm keeps serving while its volume is copied: it uploads recordings and removes them. The
# writer does the same, fast. The volume is copied 30 times in one run.
docker run -d --rm --name "$CHURN" --network none -v "${PROJECT}_farm-state:/v" --entrypoint sh "$PG_IMAGE" -c '
  mkdir -p /v/object-spool/churn; i=0
  while :; do
    j=0; while [ $j -lt 200 ]; do i=$((i+1)); j=$((j+1)); echo x >/v/object-spool/churn/f$i; done
    old=; j=0; while [ $j -lt 200 ]; do j=$((j+1)); old="$old /v/object-spool/churn/f$((i-600+j))"; done
    rm -f $old
  done' >/dev/null || die "start the writer"
sleep 2
# The writer is fast enough to matter: a plain tar of the volume fails within 100 tries.
farm 'i=0; while [ $i -lt 100 ]; do i=$((i+1)); tar -C /v -cf /dev/null . 2>/dev/null || exit 0; done; exit 1' &&
  ok "a plain tar of the volume fails while the writer runs" || bad "the writer does not disturb tar: this test proves nothing"
many=""; i=0; while [ $i -lt 30 ]; do i=$((i + 1)); many="$many farm-state"; done
if env RSH_BACKUP_VOLUMES="$many" "$SCRIPT" backup "$TMP/backup-churn" >"$TMP/out" 2>&1; then
  ok "a backup while files of the farm's volume come and go"
  echo "     note: $(grep -c 'removed while the volume was read' "$TMP/out") of 30 copies met a removed file"
else bad "a backup while files of the farm's volume come and go"; grep -v '^rsh-backup: volume' "$TMP/out" | tail -n 8 | sed 's/^/     /'; fi
docker rm -f "$CHURN" >/dev/null 2>&1
all_running "the services run again after that backup"
tar -tf "$TMP/backup-churn/volumes/farm-state.tar" 2>/dev/null | grep -q 'state/kill-switches.last.json' &&
  ok "that archive holds the kill list" || bad "the kill list is not in the archive taken under churn"
farm 'rm -rf /v/object-spool/churn'
rm -rf "$TMP/backup-churn"

# --- a backup that fails ---------------------------------------------------------------------------
# A docker that fails one call, as a full disk or a failing store would.
mkdir -p "$TMP/shim"
REAL_DOCKER=$(command -v docker)
cat >"$TMP/shim/docker" <<SHIM
#!/bin/sh
case " \$* " in *"\$RSH_TEST_FAIL"*) echo "shim: failing this call" >&2; exit 1 ;; esac
exec $REAL_DOCKER "\$@"
SHIM
chmod +x "$TMP/shim/docker"
failing() { # DESCRIPTION CALL-TO-FAIL
  if env PATH="$TMP/shim:$PATH" RSH_TEST_FAIL="$2" "$SCRIPT" backup "$TMP/backup-failed" >"$TMP/out" 2>&1; then
    bad "$1: the backup says it succeeded"
  elif ! grep -q 'shim: failing' "$TMP/out"; then bad "$1: failed for another reason"; tail -n 5 "$TMP/out" | sed 's/^/     /'
  else ok "$1: the backup fails"; fi
  all_running "$1: the API and the workers run again"
  [ ! -e "$TMP/backup-failed" ] && ok "$1: no half-done backup is left" || bad "$1: the unfinished directory is left"
  [ -z "$(dc exec -T clickhouse sh -c 'ls /var/lib/clickhouse/backups 2>/dev/null' </dev/null)" ] &&
    ok "$1: no archive is left in the ClickHouse volume" || bad "$1: an archive is left in the ClickHouse volume"
  dc start api workers nats >/dev/null 2>&1
  rm -rf "$TMP/backup-failed"
}
failing "the NATS copy fails" "-C /data -cf - jetstream"
failing "the ClickHouse copy fails" "exec -T clickhouse cat"
failing "the PostgreSQL dump fails" "pg_dump -U"
failing "a volume copy fails" "tar -C /v --numeric-owner"
"$SCRIPT" backup "$TMP/backup-killed" >"$TMP/out" 2>&1 &
pid=$!
for _ in $(seq 1 300); do grep -q 'NATS JetStream' "$TMP/out" && break; sleep 0.1; done
kill -TERM "$pid" 2>/dev/null
wait "$pid"
rc=$?
[ "$rc" = 143 ] && ok "a backup that is terminated exits 143" || bad "a terminated backup exited $rc"
all_running "a terminated backup: the services run again"
[ ! -e "$TMP/backup-killed" ] && ok "a terminated backup leaves no half-done backup" || bad "the unfinished directory is left"
rm -rf "$TMP/backup-killed"

# --- switches engaged after the backup, then a restore on the same host --------------------------------
# A switch reaches the farm, a decoy and the node are stopped by file, the farm goes on numbering
# events and has a recording to upload.
kill_list 6 '{\"id\":\"ks_1\",\"scope\":\"decoy\",\"target\":\"dcy_web01\"}' |
  docker run --rm -i --network none -v "${PROJECT}_farm-state:/v" --entrypoint sh "$PG_IMAGE" -c 'cat >/v/state/kill-switches.last.json'
farm 'echo "[]" >/v/state/kill-switches.additions.json; : >/v/kill/dcy_jump01; rm -f /v/KILL
  echo "{\"version\":1,\"next\":8192}" >/v/state/event-sequence; echo newer >/v/object-spool/ready/r2; chown -R 65532:65532 /v'
farm_state >"$TMP/farm.since"
stop_app
if "$SCRIPT" restore "$TMP/backup" >"$TMP/out" 2>&1; then ok "restore on the host that has run since"; else
  bad "restore on the host that has run since"; tail -n 10 "$TMP/out" | sed 's/^/     /'; fi
grep -q 'farm-state: KEPT' "$TMP/out" && ok "the restore says that it kept the farm's volume" || bad "nothing is said about the farm's volume"
# The restored control plane overtakes the farm's kill list by signing its own again: only the
# node's kill file holds against that.
farm '[ -e /v/KILL ] && [ "$(stat -c %u /v/KILL)" = 65532 ]' &&
  ok "the farm is left stopped by its kill file, though no file stopped it before" ||
  bad "no kill file: the restored control plane can release what only the farm's list holds"
grep -q 'LEFT STOPPED' "$TMP/out" && ok "the restore says so, and how to lift it" || bad "nothing says that the farm is stopped"
farm_state | grep -v -e '^./KILL ' -e 'before-restore' >"$TMP/farm.now"
diff "$TMP/farm.since" "$TMP/farm.now" >"$TMP/diff" &&
  ok "kill files, the newer kill list and what is not sent yet are as they were" ||
  { bad "the restore changed the farm's volume"; sed 's/^/     /' "$TMP/diff"; }
[ "$(farm 'cat /v/state/kill-switches.last.before-restore-*.json')" = "$(farm 'cat /v/state/kill-switches.last.json')" ] &&
  ok "a copy of the kill list it holds is kept beside it" || bad "no copy of the kill list"

# A kill file that was there already stays as it is: whoever wrote it had a reason. So does a
# volume whose list is older than the backup's.
kill_list 2 '' |
  docker run --rm -i --network none -v "${PROJECT}_farm-state:/v" --entrypoint sh "$PG_IMAGE" -c 'cat >/v/state/kill-switches.last.json'
farm 'echo by-hand >/v/KILL; rm -rf /v/kill/dcy_jump01 /v/state/*.before-restore-* /v/state/kill-switches.additions.json; chown -R 65532:65532 /v'
farm_state >"$TMP/farm.old"
stop_app
"$SCRIPT" restore "$TMP/backup" >"$TMP/out" 2>&1 || { bad "restore over an older farm volume"; tail -n 10 "$TMP/out" | sed 's/^/     /'; }
[ "$(farm 'cat /v/KILL')" = by-hand ] && ok "a kill file that was there is not rewritten" || bad "the kill file was changed"
farm_state | grep -v 'before-restore' >"$TMP/farm.now"
diff "$TMP/farm.old" "$TMP/farm.now" >/dev/null && ok "the farm volume's files are kept" || bad "its files changed"

# A copy of the farm's volume that was interrupted is made again.
stop_app
farm 'find /v -mindepth 1 -delete; : >/v/.rsh-restoring; mkdir /v/state; echo half >/v/state/event-sequence'
"$SCRIPT" restore "$TMP/backup" >"$TMP/out" 2>&1 || { bad "restore after an interrupted copy"; tail -n 10 "$TMP/out" | sed 's/^/     /'; }
farm_state | grep -v -e '^./KILL ' -e 'before-restore' >"$TMP/farm.now"
diff "$TMP/farm.backup" "$TMP/farm.now" >/dev/null && ok "an interrupted copy of the farm's volume is made again" ||
  { bad "the half-copied volume was kept"; diff "$TMP/farm.backup" "$TMP/farm.now" | sed 's/^/     /'; }

# --- destroy, restore ------------------------------------------------------------------------------
dc down -v >/dev/null 2>&1 || die "down -v"
[ -z "$(docker volume ls -q --filter "label=com.docker.compose.project=$PROJECT")" ] && ok "every volume destroyed" || bad "volumes survived down -v"

check "restore into empty volumes" "$SCRIPT" restore "$TMP/backup"
grep -q 'LEFT STOPPED' "$TMP/out" && ok "a farm restored from the backup is left stopped, and the restore says so" ||
  bad "a farm restored from the backup was not stopped"
farm '[ -e /v/KILL ]' && ok "it has the node's kill file" || bad "no kill file in the restored farm volume"
farm_state | grep -v -e '^./KILL ' -e 'before-restore' >"$TMP/farm.now"
diff "$TMP/farm.backup" "$TMP/farm.now" >"$TMP/diff" && ok "the farm's volume is the one backed up" ||
  { bad "the farm's volume differs from the backup's"; sed 's/^/     /' "$TMP/diff"; }
[ "$(farm 'stat -c "%u %a" /v /v/state 2>/dev/null | tr "\n" " "')" != "" ] || bad "cannot stat the restored farm volume"
state >"$TMP/after" 2>&1
if diff "$TMP/before" "$TMP/after" >"$TMP/diff"; then ok "the restored state equals the state before the backup"; else
  bad "the restored state differs"; sed 's/^/     /' "$TMP/diff" | cut -c1-300 | head -n 30
fi
# A restore replaces: what was written or removed since the backup must not survive it.
pg "DELETE FROM backup_probe WHERE id > 100; CREATE TABLE written_later(id int)" >/dev/null || die "change postgres"
chq "INSERT INTO rsh.events (timestamp, event_dataset) SELECT toDateTime64('2026-02-01 00:00:00', 9, 'UTC') + number, 'later' FROM numbers(10)" ||
  die "change clickhouse"
jetstream more >/dev/null || die "change nats"
printf 'written later\n' | s3 rcat s:rsh-samples/later.bin || die "change s3"
printf 'overwritten\n' | s3 rcat s:rsh-captures/sha256/aa/one || die "change s3"
keys 'echo later >/v/later; echo another >/v/sub/pepper' || die "change the key volume"
stop_app
state >"$TMP/changed" 2>&1
# At least six lines of the state have moved: rows, tables, events, stream, objects, key.
moved=$(diff "$TMP/before" "$TMP/changed" | grep -c '^>')
[ "$moved" -ge 6 ] && ok "the stores now differ from the backup" || bad "the changes did not show ($moved lines)"
stop_app
farm 'rm -f /v/KILL'
if env PATH="$TMP/shim:$PATH" RSH_TEST_FAIL="pg_restore -U" "$SCRIPT" restore "$TMP/backup" >"$TMP/out" 2>&1; then
  bad "a restore whose PostgreSQL step fails says it succeeded"
elif grep -q 'may be half restored' "$TMP/out" && farm '[ -e /v/KILL ]'; then
  ok "a restore that fails part way says so and has left the farm stopped"
else
  bad "a restore that fails part way"; tail -n 8 "$TMP/out" | sed 's/^/     /'
fi
check "restore over changed data" "$SCRIPT" restore "$TMP/backup"
state >"$TMP/after2" 2>&1
if diff "$TMP/before" "$TMP/after2" >"$TMP/diff"; then ok "nothing written since the backup survives the restore"; else
  bad "state differs after the second restore"; sed 's/^/     /' "$TMP/diff" | cut -c1-300 | head -n 30
fi

# --- a farm volume made by hand ----------------------------------------------------------------------
# A farm's memory carried over with `docker volume create` has none of compose's labels. Compose
# mounts it all the same: it is backed up, kept and left stopped like any other.
stop_app
dc rm -f -v farm keys >/dev/null 2>&1 # the job that made the volumes may hold it
docker volume rm "${PROJECT}_farm-state" >/dev/null || die "remove the farm volume"
docker volume create "${PROJECT}_farm-state" >/dev/null || die "make a farm volume by hand"
kill_list 50 '{\"id\":\"ks_1\",\"scope\":\"decoy\",\"target\":\"dcy_web01\"}' |
  docker run --rm -i --network none -v "${PROJECT}_farm-state:/v" --entrypoint sh "$PG_IMAGE" -c \
    'mkdir /v/state && cat >/v/state/kill-switches.last.json && chown -R 65532:65532 /v' || die "seed the hand-made volume"
farm_state >"$TMP/farm.hand"
"$SCRIPT" restore "$TMP/backup" >"$TMP/out" 2>&1 || { bad "restore with a farm volume made by hand"; tail -n 10 "$TMP/out" | sed 's/^/     /'; }
farm '[ -e /v/KILL ]' && grep -q 'farm-state: KEPT' "$TMP/out" && grep -q 'LEFT STOPPED' "$TMP/out" &&
  ok "a farm volume made by hand is kept and left stopped, and the restore says so" ||
  bad "a farm volume made by hand: the farm is not left stopped"
farm_state | grep -v -e '^./KILL ' -e 'before-restore' >"$TMP/farm.now"
diff "$TMP/farm.hand" "$TMP/farm.now" >/dev/null && ok "its files are kept" || bad "its files changed"
check "a backup with a farm volume made by hand" "$SCRIPT" backup "$TMP/backup-hand"
tar -tf "$TMP/backup-hand/volumes/farm-state.tar" 2>/dev/null | grep -q 'state/kill-switches.last.json' &&
  ok "that backup holds its kill list" || bad "the farm's memory is not in that backup"
rm -rf "$TMP/backup-hand"

# --- what it refuses -----------------------------------------------------------------------------
# The test's compose file with its farm changed by one Python statement.
variant() { # STATEMENT
  dc config --format json |
    python3 -I -c 'import json, sys; d = json.load(sys.stdin); exec(sys.argv[1]); json.dump(d, sys.stdout)' "$1"
}
farm 'rm -f /v/KILL'
stop_app
variant 'd["services"]["farm"]["volumes"] = []' >"$TMP/nomount.json" || die "variant without the farm's mount"
refused "restore when the farm mounts no memory" "could not be left stopped" \
  env RSH_BACKUP_COMPOSE_FILE="$TMP/nomount.json" RSH_BACKUP_VOLUMES= "$SCRIPT" restore "$TMP/backup"
grep -q 'before it replaced any stored data' "$TMP/out" && ok "nothing was replaced by that one" ||
  bad "that restore does not say that it replaced nothing"
variant 'del d["services"]["farm"]' >"$TMP/nofarm.json" || die "variant without a farm"
check "restore with a compose file without a farm" \
  env RSH_BACKUP_COMPOSE_FILE="$TMP/nofarm.json" RSH_BACKUP_VOLUMES= "$SCRIPT" restore "$TMP/backup"
grep -q 'no farm was stopped' "$TMP/out" && farm '[ ! -e /v/KILL ]' &&
  ok "it says that no farm was stopped" || bad "nothing says that no farm was stopped"
# The farm's own container again.
dc create farm >/dev/null 2>&1
cp "$ENV" "$TMP/env.other"
sed -i 's/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=another/' "$TMP/env.other"
refused "restore with another .env" "differs from" env RSH_BACKUP_ENV_FILE="$TMP/env.other" "$SCRIPT" restore "$TMP/backup"
refused "restore while a listed service runs" "is running" env RSH_BACKUP_STOP=postgres "$SCRIPT" restore "$TMP/backup"
grep -q 'before it replaced any stored data' "$TMP/out" && ! grep -q 'half restored' "$TMP/out" &&
  ok "a refused restore does not say that the stores may be half restored" || bad "a refused restore speaks of half restored stores"
docker run --rm --network none -v "$TMP/backup:/b" --entrypoint sh "$PG_IMAGE" -c 'echo tampered >>/b/postgres/globals.sql' >/dev/null
refused "a modified backup" "checksum mismatch" "$SCRIPT" restore "$TMP/backup"

exit $fail
