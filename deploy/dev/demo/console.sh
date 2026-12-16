#!/usr/bin/env bash
# The console's development server against the running demo (demo.sh up first).
#
#   deploy/dev/demo/console.sh        (just demo-console)
#
# Serves the console on http://127.0.0.1:5173 with the real HTTP transport (VITE_RSH_API=http).
# The dev server forwards /api/* to the demo's API (RSH_DEV_API_PROXY), so the console and the
# API share one origin as they do when deployed. Sign in through the dev stack's Dex with a
# fictional account: admin@rsh-dev.test (or admin2@, analyst@ …), password rshoney-dev-only.
# Loopback only: the server binds 127.0.0.1.

set -euo pipefail

DEMO="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$DEMO/../../.." && pwd)"
CONSOLE="$ROOT/console"

DEV_ENV="$ROOT/deploy/dev/.env"
[ -f "$DEV_ENV" ] || DEV_ENV="$ROOT/deploy/dev/.env.example"
set -a
# shellcheck disable=SC1090
source "$DEV_ENV"
# shellcheck disable=SC1091
source "$DEMO/demo.env"
set +a

say() { printf '%s\n' "demo: $*"; }
die() { printf '%s\n' "demo: error: $*" >&2; exit 1; }

case "$DEMO_API_LISTEN" in
  127.0.0.1:*) ;;
  *) die "DEMO_API_LISTEN=$DEMO_API_LISTEN: the demo binds 127.0.0.1 only" ;;
esac
command -v npm >/dev/null || die "npm is required (Node.js 22 or later)"
curl -sf -o /dev/null --max-time 3 "http://$DEMO_API_LISTEN/readyz" \
  || die "the demo API does not answer on http://$DEMO_API_LISTEN (start it with: just demo-up)"
if [ ! -x "$CONSOLE/node_modules/.bin/vite" ]; then
  say "installing the console's dependencies from its lockfile (npm ci --ignore-scripts)"
  (cd "$CONSOLE" && npm ci --ignore-scripts)
fi

say "console on http://127.0.0.1:5173 against http://$DEMO_API_LISTEN"
say "sign in as admin@rsh-dev.test / rshoney-dev-only (Dex at $OIDC_ISSUER)"
cd "$CONSOLE"
export VITE_RSH_API=http VITE_RSH_ENVIRONMENT=development RSH_DEV_API_PROXY="http://$DEMO_API_LISTEN"
exec ./node_modules/.bin/vite --host 127.0.0.1 --port 5173 --strictPort
