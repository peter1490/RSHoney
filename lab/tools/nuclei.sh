#!/usr/bin/env bash
# nuclei (engine 3.11.1, templates v10.5.4, no update, no interactsh) against one running lab
# instance, from inside its internal network.
#   lab/tools/nuclei.sh <ref> [a|b] [--full] [-- extra nuclei arguments]
# Default profile: technology detection, exposed panels, TLS and honeypot-detection templates
# (plus the WordPress misconfiguration and vulnerability templates on WordPress references). --full: every http, ssl, network and javascript template except
# the dos tag; headless templates never run (no browser in rshlab/webtools).
# Web references are scanned at http(s)://<persona host>/, other services at host:port.
# Output: lab/out/tools/nuclei/<ref>-<variant>/<stamp>/nuclei.jsonl
set -euo pipefail
# shellcheck source=lib.sh
source "$(cd "$(dirname "$0")" && pwd)/lib.sh"
lab_require_docker
[[ $# -ge 1 ]] || { sed -n '2,9p' "$0"; exit 2; }
ref="$1"; shift; variant=a; full=0
[[ $# -gt 0 && "$1" != "--" && "$1" != --full ]] && { variant="$1"; shift; }
[[ "${1:-}" == "--full" ]] && { full=1; shift; }
[[ "${1:-}" == "--" ]] && shift
tool_target "$ref" "$variant"
[[ -f "$NUCLEI_TEMPLATES/.rshlab-extracted" ]] || lab_die "run lab/tools/fetch-tools.sh first"
docker image inspect "$WEBTOOLS_IMAGE" >/dev/null 2>&1 || lab_die "run lab/tools/fetch-tools.sh first"
targets=(); web=0
for e in $T_ENDPOINTS; do
  name="${e%%=*}"; port="${e##*:}"
  case "$name" in
    http) targets+=(-u "http://$T_HOST/"); web=1 ;;
    https) targets+=(-u "https://$T_HOST/"); web=1 ;;
    *) targets+=(-u "$T_HOST:$port") ;;
  esac
done
# Honeypot-detection templates (http/honeypot, network/honeypot) run in every profile:
# a real reference must not match them (docs/03 section 10, "Detectors").
if [[ "$full" == 1 ]]; then
  sel=(-t /templates/http -t /templates/ssl -t /templates/network -t /templates/javascript -etags dos)
elif [[ "$web" == 1 ]]; then
  sel=(-t /templates/http/technologies -t /templates/http/exposed-panels -t /templates/ssl
       -t /templates/http/honeypot -t /templates/network/honeypot)
  [[ "$ref" == wordpress-* || "$ref" == cand-wordpress* ]] && sel+=(-t /templates/http/misconfiguration/wordpress
                                       -t /templates/http/vulnerabilities/wordpress)
else
  sel=(-t /templates/network/detection -t /templates/network/honeypot -t /templates/ssl
       -t /templates/javascript/enumeration)
fi
out="$(tool_outdir nuclei)"
tool_run nuclei "$out" "$WEBTOOLS_IMAGE" -v "$NUCLEI_TEMPLATES:/templates:ro" -- \
  nuclei -duc -ni -nc -no-mhe -rl 50 -c 10 -timeout 10 -retries 1 -stats -si 30 \
  -jsonl -o /out/nuclei.jsonl -elog /out/nuclei-errors.log "${sel[@]}" "$@" "${targets[@]}"
