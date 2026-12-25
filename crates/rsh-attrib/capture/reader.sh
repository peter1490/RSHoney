#!/usr/bin/env bash
# What nuclei 3.11.1 sends for each construct the template reader expands: the templates of
# tests/fixtures/captured-nuclei-3.11.1-reader/templates, run one at a time against a
# listener that records every byte (capture/listen.py) on an internal Docker network.
# Usage: WORK=<scratch dir> capture/reader.sh
# Writes $WORK/reader/requests.jsonl: one line per request, with the template that sent it.
set -euo pipefail
: "${WORK:?set WORK to a scratch directory}"
here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
source "$here/lib.sh"

WEBTOOLS_IMAGE=rshlab/webtools:whatweb0.6.4-nuclei3.11.1
PY_IMAGE=python:3.13-slim-trixie@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
LISTENER=rsh-attrib-listen
LISTENER_IP=10.237.77.14
templates="$here/../tests/fixtures/captured-nuclei-3.11.1-reader/templates"
out="$WORK/reader"
mkdir -p "$out"
rm -f "$out/raw.jsonl"

docker network inspect "$NET" >/dev/null 2>&1 || docker network create --internal --subnet "$SUBNET" "$NET" >/dev/null
docker rm -f "$LISTENER" >/dev/null 2>&1 || true
docker run -d --name "$LISTENER" --network "$NET" --ip "$LISTENER_IP" --cap-drop NET_RAW --memory 128m \
  -v "$here:/capture:ro" -v "$out:/out" "$PY_IMAGE" python3 -I /capture/listen.py 0.0.0.0 80 /out/raw.jsonl >/dev/null
trap 'docker rm -f "$LISTENER" >/dev/null 2>&1 || true' EXIT
sleep 2
for t in "$templates"/*.yaml; do
  id="$(basename "$t" .yaml)"
  echo "$id" > "$out/raw.jsonl.label"
  docker run --rm --name rsh-attrib-run --network "$NET" --cap-drop NET_RAW -e HOME=/tmp/h -v "$templates:/t:ro" \
    "$WEBTOOLS_IMAGE" nuclei -duc -ni -nc -lfa -stats=false -timeout 3 -retries 0 -nmhe -c 1 -bs 1 -pc 1 \
    -t "/t/$id.yaml" -u "http://$LISTENER_IP" >"$out/$id.log" 2>&1
  sleep 2
done
python3 -I - "$out/raw.jsonl" "$out/requests.jsonl" <<'EOF'
import json, sys
with open(sys.argv[1], encoding="utf-8") as src, open(sys.argv[2], "w", encoding="utf-8") as dst:
    for line in src:
        r = json.loads(line)
        dst.write(json.dumps({"template": r["run"], "kind": "http", "head": r["head"],
                              "body": r["body"]}, sort_keys=True) + "\n")
EOF
wc -l "$out/requests.jsonl"
