#!/usr/bin/env bash
# Backup and restore of the stores of a single-host RSHoney deployment
# (deploy/compose) or of the development stack (deploy/dev): PostgreSQL,
# ClickHouse, NATS JetStream, the object store and the key volumes.
#
#   rsh-backup.sh backup  DIR    # writes a new directory (mode 0700)
#   rsh-backup.sh verify  DIR    # checksums only
#   rsh-backup.sh restore DIR    # REPLACES the stores' contents with DIR
#
# A backup holds every secret of the deployment (the .env file, the signing and
# credential keys, captured credentials). Encrypt it before it leaves the host.
#
# While it runs, `backup` stops the services of RSH_BACKUP_STOP (the only
# writers that are compose services: API and workers) and NATS, so that the four
# stores are cut at one point in time, and starts them again when it ends, also
# when it fails. A backup that fails leaves no directory behind. The farm keeps
# serving decoys and spools its events meanwhile.
#
# `restore` expects the application services to be down (it refuses otherwise),
# creates the containers and volumes it needs, restores, and leaves the stack
# with the four data services up: finish with `docker compose up -d --wait`.
#
# The farm's own volume (farm-state) holds what is stopped: the kill files and
# the newest signed kill list. A backup is older than that, so a restore never
# replaces a farm-state volume that holds something; it fills an empty one from
# the backup. The volume is the one the farm's container mounts, however it was
# made; where the compose file has a farm and nothing is found, `restore` refuses.
# Either way it leaves the farm stopped (a KILL file): the restored
# control plane releases what the backup does not hold once it has numbered its
# kill list past the farm's. The restore says how to lift the file once the
# switches engaged since the backup are engaged again.
#
# Settings (environment):
#   RSH_BACKUP_COMPOSE_FILE  default deploy/compose/compose.yaml
#   RSH_BACKUP_ENV_FILE      default deploy/compose/.env
#   RSH_BACKUP_PROJECT       compose project; default: the file's own `name:`
#   RSH_BACKUP_VOLUMES       volumes copied whole; default: the key and state
#                            volumes of deploy/compose ("" for none)
#   RSH_BACKUP_STOP          services stopped during `backup` (default "api workers")
#   RSH_BACKUP_OTHER_ENV=1   restore although the .env differs from the backup's
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_FILE_="${RSH_BACKUP_COMPOSE_FILE:-$HERE/../compose/compose.yaml}"
ENV_FILE="${RSH_BACKUP_ENV_FILE:-$HERE/../compose/.env}"
VOLUMES="${RSH_BACKUP_VOLUMES-control-keys bundle-key bootstrap-key farm-state farm-config gateway-tls rule-export}"
STOP="${RSH_BACKUP_STOP-api workers}"
# Keep in step with the s3-init job of deploy/dev/compose.yaml.
RCLONE_IMAGE="rclone/rclone:1.76.1@sha256:62dae32d3bf7a5d665b6bdb184ae8a154f94a4ef3481de0172d9f25768166134"
DATA_SERVICES="postgres clickhouse nats s3"

die() { printf 'rsh-backup: error: %s\n' "$*" >&2; exit 1; }
say() { printf 'rsh-backup: %s\n' "$*"; }

usage() { awk 'NR > 1 && !/^#/ { exit } NR > 1 { sub(/^# ?/, ""); print }' "${BASH_SOURCE[0]}"; }

[ $# -eq 2 ] || { usage >&2; exit 2; }
ACTION=$1
DIR=$2
case "$ACTION" in backup | verify | restore) ;; *) usage >&2; exit 2 ;; esac

manifest_check() {
  [ -f "$DIR/MANIFEST" ] || die "$DIR has no MANIFEST: not a finished backup"
  (cd "$DIR" && sha256sum --quiet --strict -c MANIFEST) || die "checksum mismatch in $DIR"
  # Files the manifest does not list are not part of the backup.
  local extra
  extra=$(cd "$DIR" && find . -type f ! -name MANIFEST | sort | comm -23 - <(sed 's/^[0-9a-f]*  //' MANIFEST | sort))
  [ -z "$extra" ] || die "files that the manifest does not list: $(printf '%s ' $extra)"
}

if [ "$ACTION" = verify ]; then
  manifest_check
  say "$DIR: every file matches the manifest"
  exit 0
fi

command -v docker >/dev/null || die "docker is required"
[ -f "$COMPOSE_FILE_" ] || die "no compose file $COMPOSE_FILE_"
[ -f "$ENV_FILE" ] || die "no env file $ENV_FILE (deploy/compose/setup.sh writes it)"

dc() {
  docker compose ${RSH_BACKUP_PROJECT:+--project-name "$RSH_BACKUP_PROJECT"} \
    -f "$COMPOSE_FILE_" --env-file "$ENV_FILE" "$@"
}
PROJECT=$(dc config 2>/dev/null | sed -n 's/^name: *//p' | head -n 1)
[ -n "$PROJECT" ] || die "cannot read the project name (docker compose -f $COMPOSE_FILE_ config)"

running() { [ -n "$(dc ps --status running -q "$1" 2>/dev/null)" ]; }
container() { dc ps -a -q "$1" | head -n 1; }
env_of() { # SERVICE VARIABLE: from the container's configuration, never printed
  docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$(container "$1")" |
    sed -n "s/^$2=//p" | head -n 1
}
volume_name() { # compose volume -> docker volume of this project
  docker volume ls -q --filter "label=com.docker.compose.project=$PROJECT" \
    --filter "label=com.docker.compose.volume=$1" | head -n 1
}
# The farm's memory is what its container mounts, not what carries compose's labels: a
# volume made by hand (a memory carried to a new host) has none, and compose mounts it all
# the same. Nothing when the compose file has no farm or there is no farm container.
farm_memory() {
  local id
  id=$(container farm 2>/dev/null) || return 0
  [ -z "$id" ] || docker inspect -f \
    '{{range .Mounts}}{{if eq .Destination "/var/lib/rsh-farm"}}{{or .Name .Source}}{{end}}{{end}}' "$id"
}

# The helper that packs and unpacks volumes: the PostgreSQL image of the stack
# (it has tar and sh, and is already on the host). Archives go through its
# standard streams, so that the files of a backup belong to whoever runs this
# script (a member of the docker group), not to root.
helper_image() { docker inspect -f '{{.Image}}' "$(container postgres)"; }

# ClickHouse: the image's `default` user (loopback only) where it exists, else
# the account of the container's environment. The password stays in the
# container's environment.
ch() {
  dc exec -T clickhouse sh -c '
    if clickhouse-client --user default -q "SELECT 1" >/dev/null 2>&1; then
      exec clickhouse-client --user default "$@"
    fi
    exec clickhouse-client --user "$CLICKHOUSE_USER" "$@"' sh "$@"
}

# --- what a run has to put back, however it ends -----------------------------------------------
# Global, not local to a function: when `set -e` ends the shell, the locals of
# the function it was in are gone before the EXIT trap runs.
STOPPED=()     # services this run stopped and has to start again
NATS_STOPPED=  # set while a backup keeps NATS down
UNFINISHED=    # the backup directory this run is filling
CH_TMP=        # the temporary archive inside the ClickHouse volume
S3_ENVFILE=    # the object store's credentials, for the helper
WRITING=       # set when a restore starts to replace stored data

restart() {
  local s
  if [ -n "$NATS_STOPPED" ]; then
    if dc start nats >/dev/null 2>&1; then NATS_STOPPED=; else
      say "could not restart nats: start it by hand" >&2
    fi
  fi
  for s in ${STOPPED[@]+"${STOPPED[@]}"}; do
    if dc start "$s" >/dev/null 2>&1; then say "started $s again"; else
      say "could not restart $s: start it by hand" >&2
    fi
  done
  STOPPED=()
}

on_exit() {
  local rc=$?
  trap - EXIT INT TERM HUP
  set +e
  [ -z "$S3_ENVFILE" ] || rm -f "$S3_ENVFILE"
  if [ -n "$CH_TMP" ]; then
    dc exec -T clickhouse rm -f "/var/lib/clickhouse/backups/$CH_TMP" >/dev/null 2>&1 ||
      say "could not remove /var/lib/clickhouse/backups/$CH_TMP in the clickhouse container: remove it by hand" >&2
  fi
  restart
  if [ "$rc" -ne 0 ]; then
    case "$ACTION" in
      backup)
        if [ -n "$UNFINISHED" ]; then
          rm -rf "$UNFINISHED"
          say "the backup FAILED (exit $rc); the unfinished $UNFINISHED was removed" >&2
        fi
        ;;
      restore)
        if [ -n "$WRITING" ]; then
          say "the restore FAILED (exit $rc): the stores may be half restored. Keep the application down and run it again" >&2
        else
          say "the restore stopped (exit $rc) before it replaced any stored data" >&2
        fi
        ;;
    esac
  fi
  exit "$rc"
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

# rclone in the object store's network namespace; its credentials reach it
# through an env file of mode 0600, never the command line.
rclone_run() { # MOUNT-SPEC RCLONE-ARGS...
  local mount=$1
  shift
  local envfile
  envfile=$(mktemp "${TMPDIR:-/tmp}/rsh-backup-s3.XXXXXX")
  S3_ENVFILE=$envfile
  {
    echo RCLONE_CONFIG_S_TYPE=s3
    echo RCLONE_CONFIG_S_PROVIDER=Other
    echo RCLONE_CONFIG_S_ENDPOINT=http://127.0.0.1:9000
    echo RCLONE_CONFIG_S_FORCE_PATH_STYLE=true
    echo "RCLONE_CONFIG_S_REGION=$(env_of s3 RUSTFS_REGION)"
    echo "RCLONE_CONFIG_S_ACCESS_KEY_ID=$(env_of s3 RUSTFS_ACCESS_KEY)"
    echo "RCLONE_CONFIG_S_SECRET_ACCESS_KEY=$(env_of s3 RUSTFS_SECRET_KEY)"
  } >"$envfile"
  local rc=0
  # As the caller's own user: what it writes into a backup stays theirs.
  docker run --rm --network "container:$(container s3)" --env-file "$envfile" \
    --user "$(id -u):$(id -g)" -e HOME=/tmp \
    -v "$mount" "$RCLONE_IMAGE" --config /dev/null "$@" || rc=$?
  rm -f "$envfile"
  S3_ENVFILE=
  return "$rc"
}

# A volume as a tar stream. The farm keeps running while its volume is copied and
# removes what it has sent (recordings, spooled events): a file that goes between
# the listing and its reading is left out, and that is the only error of tar that
# is let through. What was sent is in the stores, and the object store is copied
# after the volumes.
volume_archive() { # DOCKER-VOLUME
  docker run --rm --network none -v "$1:/v:ro" --entrypoint sh "$(helper_image)" -c '
    tar -C /v --numeric-owner -cf - . 2>/tmp/tar.err && exit 0
    rc=$?
    gone=$(grep -c ": No such file or directory\$" /tmp/tar.err)
    if [ "$rc" = 1 ] && [ "$gone" -gt 0 ] &&
      ! grep -v -e ": No such file or directory\$" -e "^tar: error exit delayed from previous errors\$" /tmp/tar.err >&2; then
      echo "rsh-backup: $gone file(s) removed while the volume was read are not in the copy" >&2
      exit 0
    fi
    cat /tmp/tar.err >&2
    exit "$rc"'
}

healthy() { # SERVICE: waits until the running container reports healthy (or has no check)
  local i state
  for i in $(seq 1 120); do
    state=$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$(container "$1")")
    case "$state" in healthy | running) return 0 ;; esac
    sleep 1
  done
  die "$1 is not healthy after $i s (docker compose logs $1)"
}

# --- backup --------------------------------------------------------------------------------

backup() {
  local s v
  for s in $DATA_SERVICES; do running "$s" || die "service $s is not running"; done
  [ ! -e "$DIR" ] || die "$DIR exists: a backup goes to a new directory"
  umask 077
  mkdir -p "$DIR"
  DIR=$(cd "$DIR" && pwd)
  UNFINISHED=$DIR
  mkdir -p "$DIR"/{postgres,clickhouse,nats,s3,volumes}

  for s in $STOP; do
    if running "$s"; then
      say "stopping $s for the time of the backup"
      # Noted first: a stop that fails half way is undone as well.
      STOPPED+=("$s")
      dc stop "$s" >/dev/null 2>&1
    fi
  done

  # NATS first: what it holds and has not been processed is processed again
  # after a restore. A file copy of the stopped server keeps every account's
  # streams, consumers and key-value buckets.
  say "NATS JetStream"
  NATS_STOPPED=1
  dc stop nats >/dev/null 2>&1
  docker run --rm --network none --volumes-from "$(container nats)":ro \
    --entrypoint tar "$(helper_image)" -C /data -cf - jetstream >"$DIR/nats/jetstream.tar"
  dc start nats >/dev/null 2>&1
  NATS_STOPPED=
  healthy nats

  say "ClickHouse"
  local db name
  db=$(env_of clickhouse CLICKHOUSE_DB)
  db=${db:-rsh}
  name="rsh-backup-$(date -u +%Y%m%dT%H%M%SZ)-$$.zip"
  CH_TMP=$name
  ch -q "BACKUP DATABASE \`$db\` TO File('$name')" >/dev/null
  dc exec -T clickhouse cat "/var/lib/clickhouse/backups/$name" >"$DIR/clickhouse/database.zip"
  dc exec -T clickhouse rm -f "/var/lib/clickhouse/backups/$name"
  CH_TMP=
  printf '%s\n' "$db" >"$DIR/clickhouse/database"

  say "PostgreSQL"
  dc exec -T postgres sh -c 'pg_dumpall -U "$POSTGRES_USER" --globals-only' >"$DIR/postgres/globals.sql"
  dc exec -T postgres sh -c 'pg_dump -U "$POSTGRES_USER" -Fc "${POSTGRES_DB:-$POSTGRES_USER}"' >"$DIR/postgres/database.dump"
  # A dump that cannot be listed is not a dump.
  dc exec -T postgres pg_restore -l <"$DIR/postgres/database.dump" >/dev/null

  for v in $VOLUMES; do
    local volume=
    [ "$v" != farm-state ] || volume=$(farm_memory)
    [ -n "$volume" ] || volume=$(volume_name "$v")
    [ -n "$volume" ] || die "project $PROJECT has no volume $v (set RSH_BACKUP_VOLUMES)"
    say "volume $v"
    volume_archive "$volume" >"$DIR/volumes/$v.tar"
    # An archive that cannot be listed is not an archive.
    docker run --rm -i --network none --entrypoint tar "$(helper_image)" -tf - <"$DIR/volumes/$v.tar" >/dev/null
  done

  # Objects last: what the other stores refer to is then present.
  say "object store"
  local buckets
  buckets=$(rclone_run "$DIR/s3:/backup" lsf --dirs-only s:)
  printf '%s\n' "$buckets" | sed 's#/$##' | sed '/^$/d' >"$DIR/s3.buckets"
  local b
  while IFS= read -r b; do
    mkdir -p "$DIR/s3/$b"
    rclone_run "$DIR/s3:/backup" sync --checksum "s:$b" "/backup/$b"
  done <"$DIR/s3.buckets"
  # rclone writes with its own modes.
  chmod -R go-rwx "$DIR"

  cp "$ENV_FILE" "$DIR/env"
  {
    printf 'time %s\nproject %s\n' "$(date -u +%FT%TZ)" "$PROJECT"
    for s in $DATA_SERVICES; do printf 'image %s %s\n' "$s" "$(docker inspect -f '{{.Config.Image}}' "$(container "$s")")"; done
  } >"$DIR/about"
  (cd "$DIR" && find . -type f ! -name MANIFEST -print0 | sort -z | xargs -0 sha256sum >MANIFEST.tmp &&
    grep -v '  ./MANIFEST.tmp$' MANIFEST.tmp >MANIFEST && rm MANIFEST.tmp)
  UNFINISHED=
  restart
  say "done: $DIR ($(du -sh "$DIR" | cut -f1)). It holds every secret of the deployment."
}

# --- restore -------------------------------------------------------------------------------

# A volume of this project, read only, for one command.
peek() { # DOCKER-VOLUME COMMAND
  docker run --rm --network none -v "$1:/v:ro" --entrypoint sh "$(helper_image)" -c "$2"
}

# Leaves the farm stopped: the node's kill file (kept when it is there), and a copy of the
# kill lists the volume holds, which the restored list replaces once the farm takes it.
stop_farm() { # DOCKER-VOLUME
  local stamp
  stamp=$(date -u +%Y%m%dT%H%M%SZ)
  docker run --rm --network none -v "$1:/v" --entrypoint sh "$(helper_image)" -ec '
    [ -e /v/KILL ] || echo "engaged by rsh-backup.sh restore" >/v/KILL
    chown 65532:65532 /v/KILL
    chmod 0644 /v/KILL
    for f in last additions; do
      if [ -e "/v/state/kill-switches.$f.json" ]; then
        cp -p "/v/state/kill-switches.$f.json" "/v/state/kill-switches.$f.before-restore-$1.json"
      fi
    done' sh "$stamp"
  say "THE FARM IS LEFT STOPPED (a KILL file in farm-state). The restored control plane does not know"
  say "what was stopped after the backup, and releases it once its kill list is numbered past the farm's."
  say "Engage those switches again (deploy/runbooks/kill-switches.md, \"After restoring the control"
  say "plane from a backup\"), then two people lift the file:"
  say "  docker compose -f $COMPOSE_FILE_ run --rm --no-deps -T --entrypoint rm init /var/lib/rsh-farm/KILL"
  say "The kill lists the farm holds now are also kept as state/kill-switches.*.before-restore-$stamp.json."
}

# The farm's memory (farm-state): what is stopped, what is not sent yet, the recorder's
# chain, the event numbers. The copy of a backup is older in all of it, and putting it
# back would release switches engaged since: a volume that holds something is kept.
# Keeping it is not enough: the restored control plane signs its older kill list again and
# again, each time with the next generation, and once that passes the farm's the farm takes
# it and drops every switch it does not hold. The control plane cannot release the node's
# kill file, so every restore leaves the farm stopped.
restore_farm_state() { # DOCKER-VOLUME
  local volume=$1 held
  # Anything but directories: `init` makes the empty ones. A copy that did not finish
  # (the marker) is made again.
  held=$(peek "$volume" '[ -e /v/.rsh-restoring ] || find /v -mindepth 1 ! -type d | head -n 1')
  if [ -z "$held" ] && [ -f "$DIR/volumes/farm-state.tar" ]; then
    say "volume farm-state (it is empty: from the backup)"
    docker run --rm -i --network none -v "$volume:/v" --entrypoint sh "$(helper_image)" -ec \
      'find /v -mindepth 1 -delete; : >/v/.rsh-restoring; tar -C /v -xpf -; rm -f /v/.rsh-restoring' \
      <"$DIR/volumes/farm-state.tar"
  else
    say "volume farm-state: KEPT as it is, not restored (it holds what is stopped and what is not sent yet)"
  fi
  stop_farm "$volume"
}

restore() {
  manifest_check
  DIR=$(cd "$DIR" && pwd)
  if ! cmp -s "$ENV_FILE" "$DIR/env" && [ "${RSH_BACKUP_OTHER_ENV:-0}" != 1 ]; then
    die "$ENV_FILE differs from $DIR/env. The stores' passwords and keys are in it: put the backup's in place (cp $DIR/env $ENV_FILE), or set RSH_BACKUP_OTHER_ENV=1"
  fi
  local s v
  for s in $STOP farm; do
    running "$s" && die "$s is running: stop the application first (docker compose stop $s)"
  done
  say "creating containers and volumes"
  dc create >/dev/null 2>&1 || dc create
  for v in $VOLUMES; do
    [ -f "$DIR/volumes/$v.tar" ] || die "the backup has no volume $v (set RSH_BACKUP_VOLUMES)"
  done
  dc up -d --no-deps $DATA_SERVICES >/dev/null 2>&1 || dc up -d --no-deps $DATA_SERVICES
  for s in $DATA_SERVICES; do healthy "$s"; done

  # The farm first, so that a restore that fails further on leaves it stopped as well. A farm
  # whose memory is not found could not be left stopped: nothing is replaced then.
  local volume services
  volume=$(farm_memory)
  # A farm behind a compose profile that is not active has no container here, but may have a volume.
  [ -n "$volume" ] || volume=$(volume_name farm-state)
  services=$(dc config --services)
  if [ -z "$volume" ] && grep -qx farm <<<"$services"; then
    die "nothing is mounted at /var/lib/rsh-farm in the farm's container: the farm could not be left stopped"
  fi
  WRITING=1
  if [ -n "$volume" ]; then
    restore_farm_state "$volume"
  else
    say "$COMPOSE_FILE_ has no active farm service: no farm was stopped"
  fi

  for v in $VOLUMES; do
    [ "$v" != farm-state ] || continue
    volume=$(volume_name "$v")
    [ -n "$volume" ] || die "project $PROJECT has no volume $v"
    say "volume $v"
    docker run --rm -i --network none -v "$volume:/v" \
      --entrypoint sh "$(helper_image)" -ec 'find /v -mindepth 1 -delete; tar -C /v -xpf -' <"$DIR/volumes/$v.tar"
  done

  say "NATS JetStream"
  dc stop nats >/dev/null 2>&1
  docker run --rm -i --network none --volumes-from "$(container nats)" \
    --entrypoint sh "$(helper_image)" -ec 'rm -rf /data/jetstream; tar -C /data -xpf -' <"$DIR/nats/jetstream.tar"
  dc start nats >/dev/null 2>&1
  healthy nats

  say "ClickHouse"
  local db name
  db=$(cat "$DIR/clickhouse/database")
  case "$db" in *[!A-Za-z0-9_]* | "") die "unexpected database name in the backup" ;; esac
  name="rsh-restore-$$.zip"
  dc exec -T clickhouse sh -c 'mkdir -p /var/lib/clickhouse/backups && cat >"/var/lib/clickhouse/backups/$1" &&
    chmod 0644 "/var/lib/clickhouse/backups/$1"' sh "$name" <"$DIR/clickhouse/database.zip"
  ch -q "DROP DATABASE IF EXISTS \`$db\` SYNC"
  ch -q "RESTORE DATABASE \`$db\` FROM File('$name')" >/dev/null
  dc exec -T clickhouse rm -f "/var/lib/clickhouse/backups/$name"

  say "PostgreSQL"
  local user
  user=$(env_of postgres POSTGRES_USER)
  # Roles other than the stack's own (whose password the .env sets); roles
  # that exist already are reported by psql and left as they are.
  grep -Ev "^(CREATE|ALTER) ROLE \"?${user}\"?( |;)" "$DIR/postgres/globals.sql" |
    dc exec -T postgres sh -c 'psql -q -U "$POSTGRES_USER" -d postgres -f - >/dev/null 2>&1' || true
  dc exec -T postgres sh -c 'psql -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d postgres \
    -c "DROP DATABASE IF EXISTS \"${POSTGRES_DB:-$POSTGRES_USER}\" WITH (FORCE)"'
  dc exec -T postgres sh -c 'pg_restore -U "$POSTGRES_USER" -d postgres --create --exit-on-error' \
    <"$DIR/postgres/database.dump"

  say "object store"
  local b
  while IFS= read -r b; do
    case "$b" in *[!a-z0-9.-]* | "" | .*) die "unexpected bucket name in the backup" ;; esac
    rclone_run "$DIR/s3:/backup:ro" mkdir "s:$b"
    rclone_run "$DIR/s3:/backup:ro" sync --checksum "/backup/$b" "s:$b"
  done <"$DIR/s3.buckets"

  say "done. Start the application: docker compose -f $COMPOSE_FILE_ up -d --wait"
}

"$ACTION"
