#!/usr/bin/env bash
# Remove the containers and the network of the capture rig (only the ones up.sh created).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
source "$here/lib.sh"
docker rm -f "$WEB" "$SSHD" "$FTPD" "$TLSD" >/dev/null 2>&1 || true
docker network rm "$NET" >/dev/null 2>&1 || true
