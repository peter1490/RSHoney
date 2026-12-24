#!/usr/bin/env bash
# deploy/backup/rsh-backup.sh on the real store images: seeds PostgreSQL,
# ClickHouse, NATS JetStream, the object store and the key volumes, backs up,
# destroys every volume, restores into empty ones and compares. Also that the
# script refuses what it must.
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
# A volume like the key volumes of deploy/compose, and no identity provider.
cat >"$TMP/override.yaml" <<YAML
services:
  oidc:
    profiles: [unused]
  keys:
    image: $PG_IMAGE
    command: ["true"]
    network_mode: none
    volumes: [probe-keys:/v]
volumes:
  probe-keys:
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
missing = [k for k in keys if k not in full["volumes"]]
if missing:
    sys.exit("compose.yaml has no volume " + ", ".join(missing))
full["services"] = services
json.dump(full, sys.stdout)
PY
fi

dc() { docker compose -f "$TMP/compose.yaml" --env-file "$ENV" "$@"; }
cleanup() {
  dc --profile init --profile unused --profile monitoring down -v --remove-orphans >/dev/null 2>&1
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

up() { dc up -d --wait --wait-timeout 300 --pull "$pull" nats clickhouse postgres s3 >"$TMP/up.log" 2>&1; }
up || { tail -n 20 "$TMP/up.log"; skip "the $STACK stack's stores did not start (images missing, or too little memory)"; }
if [ "$STACK" = dev ]; then
  dc --profile init run --rm --pull "$pull" s3-init >"$TMP/up.log" 2>&1 || { tail -n 5 "$TMP/up.log"; die "bucket job"; }
fi
dc create --pull "$pull" keys >/dev/null 2>&1 || die "cannot create the key volumes"

export RSH_BACKUP_COMPOSE_FILE="$TMP/compose.yaml" RSH_BACKUP_ENV_FILE="$ENV"
# compose: the script's own list of key volumes.
[ "$STACK" = compose ] || export RSH_BACKUP_VOLUMES=probe-keys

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
state >"$TMP/before" || die "cannot read the seeded state"
sed 's/^/     /' "$TMP/before" | cut -c1-200

# --- back up, destroy, restore -----------------------------------------------------------------
check "backup" env RSH_BACKUP_STOP= "$SCRIPT" backup "$TMP/backup"
check "the backup verifies" "$SCRIPT" verify "$TMP/backup"
[ "$(stat -c %a "$TMP/backup")" = 700 ] && ok "the backup directory is mode 700" || bad "mode of the backup directory"
[ -z "$(find "$TMP/backup" -perm /077)" ] && ok "nothing in the backup is readable by others" || bad "a file of the backup is open to others"
[ -z "$(find "$TMP/backup" ! -user "$(id -u)")" ] && ok "every file of the backup belongs to the caller" ||
  bad "a file of the backup belongs to another user"
refused "backing up over an existing backup" "exists" "$SCRIPT" backup "$TMP/backup"
[ "$(dc ps --status running --services | sort | tr '\n' ' ')" = "clickhouse nats postgres s3 " ] &&
  ok "every store is running again after the backup" || bad "a store was left stopped"
dc down -v >/dev/null 2>&1 || die "down -v"
[ -z "$(docker volume ls -q --filter "label=com.docker.compose.project=$PROJECT")" ] && ok "every volume destroyed" || bad "volumes survived down -v"

check "restore into empty volumes" "$SCRIPT" restore "$TMP/backup"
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
state >"$TMP/changed" 2>&1
# At least six lines of the state have moved: rows, tables, events, stream, objects, key.
moved=$(diff "$TMP/before" "$TMP/changed" | grep -c '^>')
[ "$moved" -ge 6 ] && ok "the stores now differ from the backup" || bad "the changes did not show ($moved lines)"
check "restore over changed data" "$SCRIPT" restore "$TMP/backup"
state >"$TMP/after2" 2>&1
if diff "$TMP/before" "$TMP/after2" >"$TMP/diff"; then ok "nothing written since the backup survives the restore"; else
  bad "state differs after the second restore"; sed 's/^/     /' "$TMP/diff" | cut -c1-300 | head -n 30
fi

# --- what it refuses -----------------------------------------------------------------------------
cp "$ENV" "$TMP/env.other"
sed -i 's/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=another/' "$TMP/env.other"
refused "restore with another .env" "differs from" env RSH_BACKUP_ENV_FILE="$TMP/env.other" "$SCRIPT" restore "$TMP/backup"
refused "restore while a listed service runs" "is running" env RSH_BACKUP_STOP=postgres "$SCRIPT" restore "$TMP/backup"
docker run --rm --network none -v "$TMP/backup:/b" --entrypoint sh "$PG_IMAGE" -c 'echo tampered >>/b/postgres/globals.sql' >/dev/null
refused "a modified backup" "checksum mismatch" "$SCRIPT" restore "$TMP/backup"

exit $fail
