#!/usr/bin/env bash
# Pinned downloads (core, plugins, theme, WP-CLI) into lab/out/cache/wordpress,
# and the persona certificates.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/../../lib.sh"
while read -r file sha url; do
  [[ -z "$file" || "$file" == \#* ]] && continue
  lab_fetch "$url" "$sha" "$LAB_CACHE/wordpress/$file"
done < "$LAB_REFS/_shared/wordpress/artifacts.lock"
P="$LAB_REFS/_shared/personas"
lab_cert northwind www "$P/northwind/certs/www.cnf"
lab_cert kestrel www "$P/kestrel/certs/www.cnf"
