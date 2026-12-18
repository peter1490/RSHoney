#!/usr/bin/env bash
# Show which lab references are running, their health and their published ports,
# plus any leftover rshlab-* container, network or volume.
#
#   lab/status.sh
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
lab_require_docker

printf '%-22s %-28s %s\n' REFERENCE PROJECT STATE
for ref in $(lab_refs); do
  proj="$(lab_project "$ref")"
  ids="$(docker ps -aq --filter "label=com.docker.compose.project=$proj")"
  if [[ -z "$ids" ]]; then
    printf '%-22s %-28s %s\n' "$ref" "$proj" "down"
    continue
  fi
  printf '%-22s %-28s %s\n' "$ref" "$proj" "up"
  docker ps -a --filter "label=com.docker.compose.project=$proj" \
    --format '    {{.Names}}\t{{.Status}}\t{{.Ports}}'
done

echo
echo "all objects with the rshlab- prefix:"
docker ps -a --filter 'name=^rshlab-' --format '  container {{.Names}} ({{.Status}})'
docker network ls --filter 'name=^rshlab-' --format '  network   {{.Name}}'
docker volume ls --filter 'name=^rshlab-' --format '  volume    {{.Name}}'
