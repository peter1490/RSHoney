#!/usr/bin/env bash
# nmap -sV -sC against one running lab instance, from inside its internal network.
#   lab/tools/nmap.sh <ref> [a|b] [-- extra nmap arguments]
# Scans only the instance's internal endpoints (product.deployment.internal_* of its
# target.yaml) with an unprivileged connect scan. Output: lab/out/tools/nmap/<ref>-<variant>/<stamp>/
set -euo pipefail
# shellcheck source=lib.sh
source "$(cd "$(dirname "$0")" && pwd)/lib.sh"
lab_require_docker
[[ $# -ge 1 ]] || { sed -n '2,5p' "$0"; exit 2; }
ref="$1"; shift; variant=a
[[ $# -gt 0 && "$1" != "--" ]] && { variant="$1"; shift; }
[[ "${1:-}" == "--" ]] && shift
tool_target "$ref" "$variant"
ports=""
for e in $T_ENDPOINTS; do ports="${ports:+$ports,}${e##*:}"; done
[[ -n "$ports" ]] || lab_die "no internal endpoints in $T_FILE"
out="$(tool_outdir nmap)"
docker image inspect "$NMAP_IMAGE" >/dev/null 2>&1 || docker pull -q "$NMAP_IMAGE" >/dev/null
tool_run nmap "$out" "$NMAP_IMAGE" -- \
  -sT -sV -sC -Pn -n --reason --version-intensity 7 -p "$ports" -oA /out/nmap "$@" "$T_IP"
