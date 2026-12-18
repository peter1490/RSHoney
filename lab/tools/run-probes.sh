#!/usr/bin/env bash
# Smoke-run corpus probes against a running lab target (see run-probes.py).
# Uses uv (pinned PyYAML through inline script metadata) when present, else python3 with PyYAML.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
if command -v uv >/dev/null 2>&1; then
  exec uv run --quiet --script "$here/run-probes.py" "$@"
elif python3 -c 'import yaml' 2>/dev/null; then
  exec python3 -I "$here/run-probes.py" "$@"
else
  echo "run-probes: needs uv or python3 with PyYAML" >&2
  exit 2
fi
