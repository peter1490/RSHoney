#!/usr/bin/env bash
# Every command, route, file and alert the runbooks name exists (check.py).
# Binaries: see ../bins.sh. Exit 77 = skipped.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$HERE/../../.." && pwd)
skip() { echo "SKIP: $*"; exit 77; }
command -v python3 >/dev/null 2>&1 || skip "python3 not found"
# shellcheck source=../bins.sh
. "$HERE/../bins.sh"
exec python3 -B "$HERE/check.py" --bin-dir "$BIN" "$@"
