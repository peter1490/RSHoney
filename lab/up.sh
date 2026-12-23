#!/usr/bin/env bash
# Bring one lab reference up and wait until every service is healthy.
#
#   lab/up.sh <ref> [--timeout SECONDS] [--no-build]
#
# Runs lab/refs/<ref>/prepare.sh first when it exists (certificates, pinned
# downloads, fixed file times), then `docker compose up --wait`.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

usage() { echo "usage: lab/up.sh <ref> [--timeout SECONDS] [--no-build]"; echo "refs: $(lab_refs | tr '\n' ' ')"; exit 2; }

[[ $# -ge 1 ]] || usage
REF="$1"; shift
TIMEOUT=900
BUILD=(--build)
while [[ $# -gt 0 ]]; do
  case "$1" in
    --timeout) TIMEOUT="${2:?}"; shift 2 ;;
    --no-build) BUILD=(); shift ;;
    *) usage ;;
  esac
done

lab_require_docker
DIR="$(lab_ref_dir "$REF")"
# The project name is the same in every checkout: never take over another one's stack.
FOREIGN="$(lab_foreign "$(lab_project "$REF")")"
[[ -z "$FOREIGN" ]] || lab_die "$(lab_project "$REF") is running from another checkout ($(echo "$FOREIGN" | tr '\n' ' ')): stop it there first"

if [[ -x "$DIR/prepare.sh" ]]; then
  lab_log "$REF: prepare"
  "$DIR/prepare.sh"
fi

lab_log "$REF: starting project $(lab_project "$REF")"
if ! lab_compose "$REF" up -d ${BUILD[@]+"${BUILD[@]}"} --wait --wait-timeout "$TIMEOUT"; then
  lab_log "$REF: did not become healthy; recent logs follow"
  lab_compose "$REF" ps -a || true
  lab_compose "$REF" logs --tail 40 || true
  exit 1
fi

lab_log "$REF: healthy"
lab_compose "$REF" ps --format 'table {{.Service}}\t{{.Status}}\t{{.Ports}}'
for t in "$DIR"/*/target.yaml; do
  [[ -f "$t" ]] || continue
  echo "--- ${t#"$LAB_DIR"/}"
  sed -n '/^services:/,/^[a-z]/p' "$t" | sed '$d'
done
