#!/usr/bin/env bash
# Every command, route, file and alert the runbooks name exists (check.py).
# Binaries: see ../bins.sh. Exit 77 = skipped.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$HERE/../../.." && pwd)
skip() { echo "SKIP: $*"; exit 77; }
command -v python3 >/dev/null 2>&1 || skip "python3 not found"
# The binaries run on this machine: on macOS, RSH_BIN_DIR holds the Linux ones.
RSH_BIN_DIR=${RSH_HOST_BIN_DIR:-${RSH_BIN_DIR:-}}
# shellcheck source=../bins.sh
. "$HERE/../bins.sh"
# The checker finds what it says it finds: one planted mistake per line, each
# of which it must report.
planted=$(mktemp -d "${TMPDIR:-/tmp}/rsh-deploy-runbooks.XXXXXX")
trap 'rm -rf "$planted"' EXIT
cat >"$planted/planted.md" <<'MD'
# Planted mistakes

The dashboards are in deploy/dashboards, and [this](missing.md) is linked.

- `nosuchtool --flag arg`
- `kubctl get pods`
- `rsh kill-switch engage --scoop global`
- `docker compose restart farmm`
- `docker compose -f deploy/compose/compose.yaml stop farm workerz`
- `docker compose -f deploy/compose/compose.yaml exec workers curl -s http://127.0.0.1:9102/status`
- `kubectl -n rsh-workers exec deploy/rsh-workers -- sh`
- `deploy/backup/rsh-backup.sh wipe /tmp/x`
- `ansible-playbook playbooks/no-such.yml`
- `GET /api/v1/no-such-route`
- `RshNoSuchAlert`

```sh
python3 -c '
import json
' && nosuchtool --after-a-script
```
MD
wanted=$(grep -c '^- ' "$planted/planted.md")
wanted=$((wanted + 3)) # the prose path, the link and the command after a script
out=$(python3 -B "$HERE/check.py" --bin-dir "$BIN" "$planted" || true)
found=$(printf '%s\n' "$out" | grep -c '^FAIL ')
if [ "$found" != "$wanted" ]; then
  printf '%s\n' "$out"
  echo "FAIL the checker reported $found of $wanted planted mistakes"
  exit 1
fi
echo "ok   the checker reports each of $wanted planted mistakes"
python3 -B "$HERE/check.py" --bin-dir "$BIN" "$@"
