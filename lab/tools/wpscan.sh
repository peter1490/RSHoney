#!/usr/bin/env bash
# WPScan 4.2.1 against one running WordPress lab instance, from inside its internal network.
#   lab/tools/wpscan.sh <ref> [a|b] [-- extra wpscan arguments]
# Needs the local vulnerability database: lab/tools/fetch-tools.sh --wpscan-db (no update
# happens during a scan). Default: enumerate popular plugins and themes, users 1-20, timthumbs,
# config backups and DB exports, mixed plugin detection, at https://<persona host>/.
# Output: lab/out/tools/wpscan/<ref>-<variant>/<stamp>/wpscan.json
set -euo pipefail
# shellcheck source=lib.sh
source "$(cd "$(dirname "$0")" && pwd)/lib.sh"
lab_require_docker
[[ $# -ge 1 ]] || { sed -n '2,8p' "$0"; exit 2; }
ref="$1"; shift; variant=a
[[ $# -gt 0 && "$1" != "--" ]] && { variant="$1"; shift; }
[[ "${1:-}" == "--" ]] && shift
[[ "$ref" == wordpress-* || "$ref" == cand-wordpress* ]] || lab_die "wpscan runs only against WordPress references"
tool_target "$ref" "$variant"
db="$TOOLS_CACHE/wpscan-db"
[[ -f "$db/metadata.json" ]] || lab_die "no wpscan database: run lab/tools/fetch-tools.sh --wpscan-db"
docker image inspect "$WPSCAN_IMAGE" >/dev/null 2>&1 || docker pull -q "$WPSCAN_IMAGE" >/dev/null
out="$(tool_outdir wpscan)"
cp "$db/SHA256SUMS" "$out/wpscan-db.SHA256SUMS" 2>/dev/null || true
rc=0
tool_run wpscan "$out" "$WPSCAN_IMAGE" -v "$db:/wpscan/.wpscan/db:ro" -- \
  --url "https://$T_HOST/" --disable-tls-checks --no-update --format json --output /out/wpscan.json \
  --enumerate p,t,u1-20,tt,cb,dbe --plugins-detection mixed "$@" || rc=$?
# WPScan 4.2.1 exits 5 when the scan finished and found the target vulnerable (ExitCode::VULNERABLE
# of lib/wpscan/exit_code.rb): a result, not a failed run.
[[ "$rc" -eq 5 && -s "$out/wpscan.json" ]] && rc=0
exit "$rc"
