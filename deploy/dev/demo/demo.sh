#!/usr/bin/env bash
# RSHoney local demo: the whole platform on this machine, from the working tree.
# DEVELOPMENT ONLY: every listener binds 127.0.0.1, every credential is public.
#
#   demo.sh up [--fresh]   build, start the dev stack, the API, the workers and the farm
#   demo.sh status         what runs, and where it listens
#   demo.sh down           stop what `up` started (the dev stack only if `up` started it)
#   demo.sh attack         run the scripted attack against the decoys
#   demo.sh e2e            fresh start, attack, check everything through the API, stop
#   demo.sh logs [NAME]    tail a component log (api, tls, workers, farm, build)
#
# DEMO_SKIP_BUILD=1 reuses the last binaries; DEMO_KEEP=1 leaves `e2e` running afterwards.
#
# Run-time state (keys, configuration, logs, pids, binaries) lives in deploy/dev/.run/
# (git-ignored). The justfile's `demo` group calls this script.
set -euo pipefail

DEMO="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEV="$(dirname "$DEMO")"
REPO="$(cd "$DEV/../.." && pwd)"
RUN="$DEV/.run"
export DEMO DEV REPO RUN

ENV_FILE="$DEV/.env"
[ -f "$ENV_FILE" ] || ENV_FILE="$DEV/.env.example"
set -a
# shellcheck disable=SC1090
. "$ENV_FILE"
# shellcheck disable=SC1091
. "$DEMO/demo.env"
set +a

BIN="$RUN/bin"
PY=(python3 -I)
COMPOSE=(docker compose --project-name rsh-dev --project-directory "$DEV" -f "$DEV/compose.yaml" --env-file "$ENV_FILE")
COMPONENTS=(farm workers tls api)

say() { printf '%s\n' "demo: $*"; }
die() { printf '%s\n' "demo: error: $*" >&2; exit 1; }

host_of() { printf '%s' "${1%:*}"; }
port_of() { printf '%s' "${1##*:}"; }

require_loopback_settings() {
  local v
  for v in "$DEMO_API_LISTEN" "$DEMO_API_TLS_LISTEN" "$DEMO_WORKERS_OPS" "$DEMO_FARM_OPS"; do
    [ "$(host_of "$v")" = "127.0.0.1" ] || die "$v: the demo binds 127.0.0.1 only"
  done
}

# --- processes ---------------------------------------------------------------------------------

pid_of() { [ -f "$RUN/pids/$1.pid" ] && cat "$RUN/pids/$1.pid" || true; }

# True when the recorded process still runs the recorded program (pids are reused).
running() {
  local pid exe
  pid="$(pid_of "$1")"
  [ -n "$pid" ] || return 1
  exe="$(cat "$RUN/pids/$1.exe" 2>/dev/null || true)"
  [ -n "$exe" ] || return 1
  ps -p "$pid" -o command= 2>/dev/null | grep -qF -- "$exe"
}

# start NAME EXE [ENV=VALUE ...] -- ARGS...   (MATCH, if set, is what `running` looks for in
# the process's command line instead of EXE: interpreters may re-exec under another path)
start() {
  local name="$1" exe="$2" match="${MATCH:-$2}"
  shift 2
  local envs=()
  while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do envs+=("$1"); shift; done
  [ "$#" -gt 0 ] && shift
  if running "$name"; then say "$name already runs (pid $(pid_of "$name"))"; return; fi
  printf '\n=== %s start %s\n' "$name" "$(date -u +%FT%TZ)" >>"$RUN/logs/$name.log"
  nohup env ${envs[@]+"${envs[@]}"} "$exe" "$@" >>"$RUN/logs/$name.log" 2>&1 </dev/null &
  echo "$!" >"$RUN/pids/$name.pid"
  printf '%s\n' "$match" >"$RUN/pids/$name.exe"
}

stop() {
  local name="$1" pid
  if ! running "$name"; then rm -f "$RUN/pids/$name.pid" "$RUN/pids/$name.exe"; return; fi
  pid="$(pid_of "$name")"
  kill -TERM "$pid" 2>/dev/null || true
  for _ in $(seq 1 40); do
    running "$name" || break
    sleep 0.25
  done
  if running "$name"; then kill -KILL "$pid" 2>/dev/null || true; sleep 0.5; fi
  rm -f "$RUN/pids/$name.pid" "$RUN/pids/$name.exe"
  say "stopped $name (pid $pid)"
}

wait_http() { # URL SECONDS [NAME]
  for _ in $(seq 1 $(( $2 * 2 ))); do
    curl -sf -o /dev/null --max-time 2 "$1" && return 0
    if [ -n "${3:-}" ] && ! running "$3"; then
      tail -n 30 "$RUN/logs/$3.log" >&2 || true
      die "$3 exited while starting (log: $RUN/logs/$3.log)"
    fi
    sleep 0.5
  done
  [ -n "${3:-}" ] && tail -n 30 "$RUN/logs/$3.log" >&2
  die "${3:-service} not ready at $1 after $2 s"
}

# Checks the listening socket table rather than connecting: a probe connection to a decoy
# would be recorded as an attacker session. Also proves the bind address is 127.0.0.1.
listens_on() { # PID PORT
  lsof -nP -a -p "$1" -iTCP:"$2" -sTCP:LISTEN 2>/dev/null | awk 'NR>1{print $9}' | grep -qx "127.0.0.1:$2"
}

wait_port() { # PORT SECONDS NAME
  for _ in $(seq 1 $(( $2 * 2 ))); do
    listens_on "$(pid_of "$3")" "$1" && return 0
    running "$3" || { tail -n 30 "$RUN/logs/$3.log" >&2; die "$3 exited (log: $RUN/logs/$3.log)"; }
    sleep 0.5
  done
  tail -n 30 "$RUN/logs/$3.log" >&2
  die "nothing listens on 127.0.0.1:$1 after $2 s ($3)"
}

port_busy() { lsof -nP -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1; }

# --- build -------------------------------------------------------------------------------------

build() { # CRATE BIN [FEATURES]
  local crate="$1" bin="$2" features="${3:-}"
  if [ "${DEMO_SKIP_BUILD:-0}" = 1 ] && [ -x "$BIN/$bin" ]; then return; fi
  say "building $bin (debug${features:+, features $features})"
  local args=(build --bin "$bin")
  [ -n "$features" ] && args+=(--features "$features")
  if (cd "$REPO/crates/$crate" && cargo "${args[@]}") >>"$RUN/logs/build.log" 2>&1; then
    cp "$REPO/target/agents/$crate/debug/$bin" "$BIN/$bin.tmp"
    mv -f "$BIN/$bin.tmp" "$BIN/$bin"
  elif [ -x "$BIN/$bin" ]; then
    say "warning: building $bin failed (see $RUN/logs/build.log); using the previous binary"
  else
    tail -n 40 "$RUN/logs/build.log" >&2
    die "building $bin failed (log: $RUN/logs/build.log)"
  fi
}

# --- generated keys and configuration ----------------------------------------------------------

hex32() { openssl rand -hex 32; }

make_secrets() {
  (
    umask 077
    mkdir -p "$RUN/api" "$RUN/honeytokens" "$RUN/workers" "$RUN/tls" "$RUN/farm"
    [ -s "$RUN/api/fleet-signing.key" ] || hex32 >"$RUN/api/fleet-signing.key"
    if [ ! -s "$RUN/honeytokens/keyring.yaml" ]; then
      printf '# Demo honeytoken keyring (generated; read by rsh-api and rsh-workers).\n- { id: 1, secret: "%s", state: active }\n' \
        "$(hex32)" >"$RUN/honeytokens/keyring.yaml"
    fi
    if [ ! -s "$RUN/workers/credintel-keys.yaml" ]; then
      printf '# Demo credential-intelligence keys (generated).\nencryption:\n  - { id: demo-enc-1, key_hex: "%s", current: true }\npeppers:\n  - { id: demo-pep-1, key_hex: "%s", current: true }\n' \
        "$(hex32)" "$(hex32)" >"$RUN/workers/credintel-keys.yaml"
    fi
    # A planted (honey) credential for credential intelligence: a fictional service account
    # with a random secret. The attack presents it once; nothing else knows it.
    if [ ! -s "$RUN/workers/honey-credentials.yaml" ]; then
      printf '# Demo honey credential (generated; read by rsh-workers and the attack).\n- id: honey-demo-backup\n  username: svc-backup\n  secret: "%s"\n  planted_at: "web-01:/srv/backup/.env"\n  planted_on: "2026-12-01T00:00:00Z"\n  campaign: demo-planting\n' \
        "hc-$(openssl rand -hex 8)" >"$RUN/workers/honey-credentials.yaml"
    fi
    # TLS for the API front (the farm pulls over https only): a local CA and a leaf for
    # 127.0.0.1, renewed when older than 20 days.
    if [ ! -s "$RUN/tls/api.pem" ] || [ -n "$(find "$RUN/tls/api.pem" -mtime +20 2>/dev/null)" ]; then
      cd "$RUN/tls"
      openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem \
        -days 30 -subj "/CN=RSHoney demo local CA" \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
      openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout api.key -out api.csr \
        -subj "/CN=localhost" 2>/dev/null
      printf 'subjectAltName=IP:127.0.0.1,DNS:localhost\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n' >api.ext
      openssl x509 -req -in api.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out api.pem -days 25 \
        -extfile api.ext 2>/dev/null
      rm -f api.csr api.ext ca.srl
    fi
  )
}

render() { "${PY[@]}" "$DEMO/lib/render.py" "$1" "$2"; }

# --- dev stack ---------------------------------------------------------------------------------

stack_running() {
  local n
  n="$("${COMPOSE[@]}" ps --status running --services 2>/dev/null | grep -cE '^(nats|clickhouse|postgres|s3|oidc)$' || true)"
  [ "$n" -ge 5 ]
}

stack_up() {
  if stack_running && [ "${1:-}" != fresh ]; then
    say "dev stack already running (left as is; demo down will not stop it)"
    return
  fi
  if [ "${1:-}" = fresh ]; then
    say "resetting the dev stack (rsh-dev containers and volumes)"
    "${COMPOSE[@]}" --profile monitoring --profile init down --volumes --remove-orphans >>"$RUN/logs/stack.log" 2>&1
  fi
  say "starting the dev stack"
  "${COMPOSE[@]}" up -d --wait --wait-timeout 300 >>"$RUN/logs/stack.log" 2>&1 \
    || { tail -n 30 "$RUN/logs/stack.log" >&2; die "dev stack did not become healthy"; }
  "${COMPOSE[@]}" run --rm --quiet-pull s3-init >>"$RUN/logs/stack.log" 2>&1 \
    || die "bucket job failed (log: $RUN/logs/stack.log)"
  touch "$RUN/stack-started-by-demo"
}

# --- commands ----------------------------------------------------------------------------------

api_url() { printf 'http://%s' "$DEMO_API_LISTEN"; }

cmd_up() {
  local fresh=""
  [ "${1:-}" = "--fresh" ] && fresh=fresh
  require_loopback_settings
  for t in docker cargo python3 openssl curl lsof; do command -v "$t" >/dev/null || die "$t is required"; done
  mkdir -p "$RUN"
  chmod 700 "$RUN"
  mkdir -p "$RUN/bin" "$RUN/logs" "$RUN/pids" "$RUN/config"
  for c in "${COMPONENTS[@]}"; do
    running "$c" && die "$c already runs: demo.sh down first"
  done
  local p
  for p in "$(port_of "$DEMO_API_LISTEN")" "$(port_of "$DEMO_API_TLS_LISTEN")" "$(port_of "$DEMO_WORKERS_OPS")" \
    "$(port_of "$DEMO_FARM_OPS")" "$DEMO_HTTP_PORT" "$DEMO_SSH_PORT" "$DEMO_FTP_PORT" "$DEMO_SMTP_PORT" \
    "$DEMO_REDIS_PORT" "$DEMO_POSTGRES_PORT" "$DEMO_MYSQL_PORT"; do
    port_busy "$p" && die "127.0.0.1:$p is already in use (set the DEMO_* variable of demo.env to move it)"
  done
  # From here a failed start stops what it started (demo.sh e2e has its own exit handler).
  [ "$IN_E2E" = 1 ] || trap up_failed EXIT

  build rsh-api rsh-api
  build rsh-workers rsh-workers
  build rsh-cli rsh
  build rsh-farm rsh-farm "$DEMO_FARM_FEATURES"

  stack_up "$fresh"
  make_secrets
  render "$DEMO/api.toml.tmpl" "$RUN/config/api.toml"
  render "$DEMO/workers.yaml.tmpl" "$RUN/config/workers.yaml"
  render "$DEMO/fleet.yaml.tmpl" "$RUN/config/fleet.yaml"

  say "applying migrations"
  # A store can still refuse requests for a moment after its container reports healthy.
  local try=1
  : >"$RUN/logs/migrate.log"
  until "$BIN/rsh-api" --config "$RUN/config/api.toml" --migrate >>"$RUN/logs/migrate.log" 2>&1; do
    if [ "$try" -ge 10 ]; then
      tail -n 20 "$RUN/logs/migrate.log" >&2
      die "migrations failed ($try tries)"
    fi
    try=$((try + 1))
    sleep 3
  done

  rm -f "$RUN/api-key"
  start api "$BIN/rsh-api" -- --config "$RUN/config/api.toml"
  wait_http "$(api_url)/readyz" 60 api
  [ -s "$RUN/api-key" ] || die "the API wrote no dev API key"
  chmod 600 "$RUN/api-key"

  MATCH="$DEMO/lib/tls_proxy.py" start tls "$(command -v python3)" -- -I "$DEMO/lib/tls_proxy.py" "$DEMO_API_TLS_LISTEN" "$DEMO_API_LISTEN" \
    "$RUN/tls/api.pem" "$RUN/tls/api.key"
  for _ in $(seq 1 20); do
    curl -sf -o /dev/null --cacert "$RUN/tls/ca.pem" "https://$DEMO_API_TLS_LISTEN/healthz" && break
    running tls || die "the TLS front exited (log: $RUN/logs/tls.log)"
    sleep 0.5
  done

  say "seeding the fleet"
  "${PY[@]}" "$DEMO/lib/seed.py" || die "seeding failed"

  local keyinfo
  keyinfo="$("$BIN/rsh-api" --config "$RUN/config/api.toml" --print-signing-key)"
  SIGNING_KEY_ID="$("${PY[@]}" -c 'import json,sys; print(json.load(sys.stdin)["key_id"])' <<<"$keyinfo")"
  SIGNING_PUBLIC_KEY="$("${PY[@]}" -c 'import json,sys; print(json.load(sys.stdin)["public_key"])' <<<"$keyinfo")"
  export SIGNING_KEY_ID SIGNING_PUBLIC_KEY

  start workers "$BIN/rsh-workers" RSH_NATS_USER="$NATS_PLATFORM_USER" RSH_NATS_PASSWORD="$NATS_PLATFORM_PASSWORD" \
    -- --config "$RUN/config/workers.yaml" run
  wait_http "http://$DEMO_WORKERS_OPS/readyz" 90 workers

  mkdir -p "$RUN/farm/state" "$RUN/farm/object-spool" "$RUN/farm/kill"
  render "$DEMO/farm.yaml.tmpl" "$RUN/config/farm.yaml"
  local farm_env=(RSH_NATS_USER="$NATS_FARM_USER" RSH_NATS_PASSWORD="$NATS_FARM_PASSWORD"
    RSH_S3_ACCESS_KEY_ID="$S3_ACCESS_KEY" RSH_S3_SECRET_ACCESS_KEY="$S3_SECRET_KEY")
  if ! env "${farm_env[@]}" "$BIN/rsh-farm" --config "$RUN/config/farm.yaml" --check >"$RUN/logs/farm-check.json" 2>>"$RUN/logs/farm.log"; then
    cat "$RUN/logs/farm-check.json" >&2
    die "rsh-farm --check refused the configuration (report: $RUN/logs/farm-check.json)"
  fi
  start farm "$BIN/rsh-farm" "${farm_env[@]}" -- --config "$RUN/config/farm.yaml"
  for p in "$DEMO_HTTP_PORT" "$DEMO_SSH_PORT" "$DEMO_FTP_PORT" "$DEMO_SMTP_PORT" "$DEMO_REDIS_PORT" \
    "$DEMO_POSTGRES_PORT" "$DEMO_MYSQL_PORT"; do
    wait_port "$p" 60 farm
  done
  [ "$IN_E2E" = 1 ] || trap - EXIT
  cmd_status
}

IN_E2E=0

up_failed() {
  local rc=$?
  trap - EXIT
  if [ "$rc" != 0 ]; then
    say "start failed: stopping what it started (logs stay in $RUN/logs/)"
    cmd_down || true
  fi
  exit "$rc"
}

cmd_status() {
  local c
  printf '%-8s %-8s %s\n' COMPONENT PID WHERE
  for c in api tls workers farm; do
    local where
    case "$c" in
      api) where="$(api_url) (dev API key: $RUN/api-key)" ;;
      tls) where="https://$DEMO_API_TLS_LISTEN (CA: $RUN/tls/ca.pem; node pulls)" ;;
      workers) where="http://$DEMO_WORKERS_OPS (ops)" ;;
      farm) where="http://$DEMO_FARM_OPS (ops); decoys on 127.0.0.1: http $DEMO_HTTP_PORT, ssh $DEMO_SSH_PORT, ftp $DEMO_FTP_PORT, smtp $DEMO_SMTP_PORT, redis $DEMO_REDIS_PORT, postgres $DEMO_POSTGRES_PORT, mysql $DEMO_MYSQL_PORT" ;;
    esac
    if running "$c"; then
      printf '%-8s %-8s %s\n' "$c" "$(pid_of "$c")" "$where"
    else
      printf '%-8s %-8s %s\n' "$c" "-" "not running"
    fi
  done
  if stack_running; then
    local who="started by demo"
    [ -f "$RUN/stack-started-by-demo" ] || who="not started by demo"
    say "dev stack: running ($who). OIDC (Dex): $OIDC_ISSUER, users *@rsh-dev.test / rshoney-dev-only"
  else
    say "dev stack: not running"
  fi
  say "logs: $RUN/logs/  CLI: RSH_API_URL=$(api_url) RSH_API_KEY_FILE=$RUN/api-key $BIN/rsh sessions search"
}

cmd_down() {
  local c
  for c in "${COMPONENTS[@]}"; do stop "$c"; done
  if [ -f "$RUN/stack-started-by-demo" ]; then
    say "stopping the dev stack (started by demo up)"
    "${COMPOSE[@]}" --profile monitoring --profile init down --remove-orphans >>"$RUN/logs/stack.log" 2>&1 || true
    rm -f "$RUN/stack-started-by-demo"
  fi
}

cmd_attack() { "$DEMO/attack" "$@"; }

# Runs when demo.sh e2e exits, however it exits: a failed start stops what it started too.
e2e_finish() {
  local rc=$?
  trap - EXIT
  if [ "${DEMO_KEEP:-0}" = 1 ]; then
    say "DEMO_KEEP=1: the demo keeps running (demo.sh down stops it)"
  else
    cmd_down || true
  fi
  exit "$rc"
}

cmd_e2e() {
  local rc=0
  cmd_down
  IN_E2E=1
  trap e2e_finish EXIT
  cmd_up --fresh
  "${PY[@]}" "$DEMO/lib/e2e.py" || rc=$?
  return "$rc"
}

cmd_logs() {
  local name="${1:-api}"
  tail -n 100 -f "$RUN/logs/$name.log"
}

case "${1:-}" in
  up) shift; cmd_up "$@" ;;
  down) cmd_down ;;
  status) cmd_status ;;
  attack) shift; cmd_attack "$@" ;;
  e2e) cmd_e2e ;;
  logs) shift; cmd_logs "$@" ;;
  *) sed -n '2,15p' "$0"; exit 2 ;;
esac
