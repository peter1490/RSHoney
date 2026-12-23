#!/usr/bin/env bash
# Prepare the lab tool wrappers: fetch and verify tools.lock artefacts, extract the nuclei
# templates, build rshlab/webtools (WhatWeb + nuclei) offline, pull the pinned nmap and
# wpscan images, and optionally refresh the wpscan vulnerability database.
#
#   lab/tools/fetch-tools.sh                 # everything except the wpscan database
#   lab/tools/fetch-tools.sh --wpscan-db     # also download the wpscan database (internet,
#                                            # contacts wpscan.org only, never a lab target)
set -euo pipefail
# shellcheck source=lib.sh
source "$(cd "$(dirname "$0")" && pwd)/lib.sh"
lab_require_docker

WPDB=0
for a in "$@"; do
  case "$a" in
    --wpscan-db) WPDB=1 ;;
    -h|--help) sed -n '2,9p' "$0"; exit 0 ;;
    *) lab_die "unknown option $a" ;;
  esac
done

case "$(docker info -f '{{.Architecture}}')" in
  aarch64|arm64) NUCLEI_ZIP=nuclei_3.11.1_linux_arm64.zip ;;
  x86_64|amd64) NUCLEI_ZIP=nuclei_3.11.1_linux_amd64.zip ;;
  *) lab_die "unsupported Docker architecture" ;;
esac

ctx="$TOOLS_CACHE/webtools-ctx"
rm -rf "$ctx"; mkdir -p "$ctx"
for f in whatweb-0.6.4.tar.gz addressable-2.10.0.gem public_suffix-7.1.0.gem; do
  cp "$(tool_fetch "$f")" "$ctx/$f"
done
cp "$(tool_fetch "$NUCLEI_ZIP")" "$ctx/nuclei.zip"
cp "$TOOLS_DIR/webtools/Dockerfile" "$ctx/Dockerfile"

if ! docker image inspect "$WEBTOOLS_IMAGE" >/dev/null 2>&1; then
  lab_log "building $WEBTOOLS_IMAGE"
  docker build -q -t "$WEBTOOLS_IMAGE" "$ctx" >/dev/null
fi
rm -rf "$ctx"

zip="$(tool_fetch nuclei-templates-10.5.4.zip)"
if [[ ! -f "$NUCLEI_TEMPLATES/.rshlab-extracted" ]]; then
  lab_log "extracting nuclei templates into ${NUCLEI_TEMPLATES#"$LAB_DIR/"}"
  rm -rf "$NUCLEI_TEMPLATES" "$NUCLEI_TEMPLATES.part"
  mkdir -p "$NUCLEI_TEMPLATES.part"
  unzip -q "$zip" -d "$NUCLEI_TEMPLATES.part"
  mv "$NUCLEI_TEMPLATES.part/nuclei-templates-10.5.4" "$NUCLEI_TEMPLATES"
  rm -rf "$NUCLEI_TEMPLATES.part"
  touch "$NUCLEI_TEMPLATES/.rshlab-extracted"
fi

for img in "$NMAP_IMAGE" "$WPSCAN_IMAGE"; do
  docker image inspect "$img" >/dev/null 2>&1 || docker pull -q "$img" >/dev/null
done

if [[ "$WPDB" == 1 ]]; then
  db="$TOOLS_CACHE/wpscan-db"
  mkdir -p "$db"
  lab_log "updating the wpscan database (data.wpscan.org)"
  docker run --rm --ulimit core=1:1 --name "rshlab-tool-wpscan-update-$$" -v "$db:/wpscan/.wpscan/db" "$WPSCAN_IMAGE" --update
  [[ -f "$db/metadata.json" ]] || lab_die "wpscan database update failed"
  # shellcheck disable=SC2094  # find skips SHA256SUMS, the file being written
  (cd "$db" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 shasum -a 256 > SHA256SUMS)
fi

docker run --rm --ulimit core=1:1 --network none "$WEBTOOLS_IMAGE" sh -c 'whatweb --version; nuclei -version 2>&1 | grep -i "engine version"'
lab_log "tools ready"
