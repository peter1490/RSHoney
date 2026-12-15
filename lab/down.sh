#!/usr/bin/env bash
# Tear a lab reference down completely: containers, networks and volumes.
#
#   lab/down.sh <ref>|all [--images]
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
  local ref="$1"
  lab_log "$ref: down"
  lab_compose "$ref" down --volumes --remove-orphans --timeout 10 ${RMI[@]+"${RMI[@]}"}
}

if [[ "$TARGET" == "all" ]]; then
  for r in $(lab_refs); do down_one "$r"; done
  # Anything left with the lab prefix (for example from a renamed reference).
  left="$(docker ps -aq --filter 'name=^rshlab-')"
  # shellcheck disable=SC2086  # one container id per word
  [[ -n "$left" ]] && docker rm -f $left >/dev/null
  for n in $(docker network ls -q --filter 'name=^rshlab-'); do docker network rm "$n" >/dev/null || true; done
  for v in $(docker volume ls -q --filter 'name=^rshlab-'); do docker volume rm "$v" >/dev/null || true; done
else
  down_one "$TARGET"
fi
