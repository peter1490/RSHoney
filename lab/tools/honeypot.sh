#!/usr/bin/env bash
# Public honeypot-detection template sets, run with nuclei (engine 3.11.1) against one running
# lab instance or candidate, from inside its internal network.
#   lab/tools/honeypot.sh <ref> [a|b] [-- extra nuclei arguments]
# Templates: http/honeypot, network/honeypot and http/technologies/honeypot-detect.yaml of the
# pinned nuclei-templates (MIT), and UnaPibaGeek/honeypots-detection (MIT, pinned by commit in
# tools.lock). Web references are scanned at http(s)://<persona host>/, other services at
# host:port. A template that also matches the real reference says nothing about a decoy.
# Output: lab/out/tools/honeypot/<ref>-<variant>/<stamp>/nuclei.jsonl
set -euo pipefail
# shellcheck source=lib.sh
source "$(cd "$(dirname "$0")" && pwd)/lib.sh"
lab_require_docker
[[ $# -ge 1 ]] || { sed -n '2,10p' "$0"; exit 2; }
ref="$1"; shift; variant=a
[[ $# -gt 0 && "$1" != "--" ]] && { variant="$1"; shift; }
[[ "${1:-}" == "--" ]] && shift
tool_target "$ref" "$variant"
[[ -f "$NUCLEI_TEMPLATES/.rshlab-extracted" && -f "$HONEYPOT_TEMPLATES/.rshlab-extracted" ]] \
  || lab_die "run lab/tools/fetch-tools.sh first"
docker image inspect "$WEBTOOLS_IMAGE" >/dev/null 2>&1 || lab_die "run lab/tools/fetch-tools.sh first"
targets=()
for e in $T_ENDPOINTS; do
  name="${e%%=*}"; port="${e##*:}"
  case "$name" in
    http) targets+=(-u "http://$T_HOST/") ;;
    https) targets+=(-u "https://$T_HOST/") ;;
    *) targets+=(-u "$T_HOST:$port") ;;
  esac
done
[[ ${#targets[@]} -gt 0 ]] || lab_die "$ref has no internal endpoint"
out="$(tool_outdir honeypot)"
tool_run honeypot "$out" "$WEBTOOLS_IMAGE" -v "$NUCLEI_TEMPLATES:/templates:ro" \
  -v "$HONEYPOT_TEMPLATES:/honeypots:ro" -- \
  nuclei -duc -ni -nc -no-mhe -rl 50 -c 10 -timeout 10 -retries 1 \
  -jsonl -o /out/nuclei.jsonl -elog /out/nuclei-errors.log \
  -t /templates/http/honeypot -t /templates/network/honeypot \
  -t /templates/http/technologies/honeypot-detect.yaml -t /honeypots \
  "$@" "${targets[@]}"
