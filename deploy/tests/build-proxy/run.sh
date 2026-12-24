#!/usr/bin/env bash
# Every image a check builds is built with the proxy of RSH_DEPLOY_HTTPS_PROXY,
# the first time on a clean machine as well. A stand-in `docker` that has no
# images and records each `docker build` takes the place of the daemon.
set -uo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
DEPLOY=$(cd "$HERE/../.." && pwd)
PROXY=http://proxy.invalid:9
tmp=$(mktemp -d "${TMPDIR:-/tmp}/rsh-deploy-build-proxy.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/units"
: >"$tmp/units/probe.service"
cat >"$tmp/bin/docker" <<'SHIM'
#!/bin/sh
case "$1" in
  info) exit 0 ;;
  build) printf '%s\n' "$*" >>"$RSH_TEST_BUILDS"; exit 1 ;;
  *) exit 1 ;; # no image, no container
esac
SHIM
chmod +x "$tmp/bin/docker"

fail=0
try() { # NAME COMMAND...: the command builds at least one image, every one with the proxy
  local name=$1
  shift
  : >"$tmp/builds"
  env PATH="$tmp/bin:$PATH" RSH_TEST_BUILDS="$tmp/builds" RSH_DEPLOY_HTTPS_PROXY="$PROXY" \
    RSH_DEPLOY_NO_PULL=0 "$@" >"$tmp/log" 2>&1
  if [ ! -s "$tmp/builds" ]; then
    echo "FAIL $name: built nothing"; tail -n 3 "$tmp/log" | sed 's/^/     /'; fail=1
  elif grep -v -e "--build-arg http_proxy=$PROXY --build-arg https_proxy=$PROXY " "$tmp/builds" >"$tmp/bare"; then
    echo "FAIL $name: a build without the proxy"; sed 's/^/     /' "$tmp/bare"; fail=1
  else
    echo "ok   $name"
  fi
}
try "tests/config/run.sh" "$DEPLOY/tests/config/run.sh"
try "tests/units/run.sh" "$DEPLOY/tests/units/run.sh" "$tmp/units"
try "tests/nft-drift/run.sh" "$DEPLOY/tests/nft-drift/run.sh"
try "tests/farm-guard/run.sh" "$DEPLOY/tests/farm-guard/run.sh"
try "tests/fetch-proxy/run.sh" "$DEPLOY/tests/fetch-proxy/run.sh"
try "validate.sh nft-syntax" "$DEPLOY/validate.sh" nft-syntax
try "validate.sh kill-switch" "$DEPLOY/validate.sh" kill-switch
exit $fail
