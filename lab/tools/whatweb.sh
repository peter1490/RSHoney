#!/usr/bin/env bash
# WhatWeb against one running lab web instance (http and https), from inside its internal network.
#   lab/tools/whatweb.sh <ref> [a|b] [-- extra whatweb arguments]     (default aggression -a 3)
# Requests use the persona host name (resolved to the instance), so Host and SNI are real.
# Output: lab/out/tools/whatweb/<ref>-<variant>/<stamp>/ (whatweb.json, whatweb.txt)
set -euo pipefail
# shellcheck source=lib.sh
source "$(cd "$(dirname "$0")" && pwd)/lib.sh"
lab_require_docker
[[ $# -ge 1 ]] || { sed -n '2,5p' "$0"; exit 2; }
ref="$1"; shift; variant=a
[[ $# -gt 0 && "$1" != "--" ]] && { variant="$1"; shift; }
[[ "${1:-}" == "--" ]] && shift
tool_target "$ref" "$variant"
urls=()
[[ -n "$(tool_endpoint http)" ]] && urls+=("http://$T_HOST/")
[[ -n "$(tool_endpoint https)" ]] && urls+=("https://$T_HOST/")
[[ ${#urls[@]} -gt 0 ]] || lab_die "$ref has no http/https endpoint"
docker image inspect "$WEBTOOLS_IMAGE" >/dev/null 2>&1 || lab_die "run lab/tools/fetch-tools.sh first"
out="$(tool_outdir whatweb)"
tool_run whatweb "$out" "$WEBTOOLS_IMAGE" -- \
  whatweb -a 3 --color=never --no-errors --log-json=/out/whatweb.json --log-verbose=/out/whatweb.txt \
  "$@" "${urls[@]}"
