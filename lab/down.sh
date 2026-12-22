#!/usr/bin/env bash
# Tear a lab reference down completely: containers, networks and volumes.
#
#   lab/down.sh <ref>|all [--images]
#
# Only what this checkout started is removed, `all` included, and each thing removed is
# named: the project names are the same in every checkout, and another one's stack is left
# alone.
#
# --images also removes the images the project used (pulled and built), which
# frees disk at the cost of pulling or building them again next time.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

[[ $# -ge 1 ]] || { echo "usage: lab/down.sh <ref>|all [--images]"; echo "refs: $(lab_refs | tr '\n' ' ')"; exit 2; }
TARGET="$1"; shift
RMI=()
[[ "${1:-}" == "--images" ]] && RMI=(--rmi all)

lab_require_docker

down_one() {
  local ref="$1" project foreign ids
  project="$(lab_project "$ref")"
  foreign="$(lab_foreign "$project")"
  if [[ -n "$foreign" ]]; then
    lab_log "$ref: left alone, another checkout started $(echo "$foreign" | tr '\n' ' ')"
    return 1
  fi
  ids="$(docker ps -a --filter "label=com.docker.compose.project=$project" --format '{{.Names}}')"
  [[ -z "$ids" ]] || lab_log "$ref: removing $(echo "$ids" | tr '\n' ' ')"
  lab_log "$ref: down"
  lab_compose "$ref" down --volumes --remove-orphans --timeout 10 ${RMI[@]+"${RMI[@]}"}
}

if [[ "$TARGET" != "all" ]]; then
  down_one "$TARGET"
  exit
fi

# Only what this checkout started. Every object removed is named.
for r in $(lab_refs); do
  project="$(lab_project "$r")"
  if [[ -n "$(docker ps -aq --filter "label=com.docker.compose.project=$project")" ]]; then
    down_one "$r" || lab_log "$r: not removed"
  fi
done
# Anything left that is this checkout's: a renamed reference, an interrupted import-misses run.
for id in $(docker ps -aq --filter 'name=^rshlab-'); do
  if lab_owned "$id"; then
    lab_log "removing container $(docker inspect --format '{{.Name}}' "$id" | tr -d /)"
    docker rm -f -v "$id" >/dev/null
  else
    lab_log "left alone: container $(docker inspect --format '{{.Name}}' "$id" | tr -d /) (not this checkout's)"
  fi
done
for n in $(docker network ls --filter "label=rshlab.checkout=$RSHLAB_CHECKOUT" --format '{{.Name}}'); do
  lab_log "removing network $n"
  docker network rm "$n" >/dev/null || true
done
