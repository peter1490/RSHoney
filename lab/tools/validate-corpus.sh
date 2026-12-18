#!/usr/bin/env bash
# Validate lab/corpus and lab/refs/*/target.yaml (see validate-corpus.py).
# Uses uv (pinned PyYAML through inline script metadata) when present, else python3 with PyYAML.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
if command -v uv >/dev/null 2>&1; then
  exec uv run --quiet --script "$here/validate-corpus.py" "$@"
elif python3 -c 'import yaml' 2>/dev/null; then
  exec python3 -I "$here/validate-corpus.py" "$@"
else
  echo "validate-corpus: needs uv or python3 with PyYAML" >&2
  exit 2
fi
