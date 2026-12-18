#!/usr/bin/env bash
# Certificates and fixed content times for both instances of this reference.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/../../lib.sh"
P="$LAB_REFS/_shared/personas"
lab_cert northwind www "$P/northwind/certs/www.cnf"
lab_cert kestrel www "$P/kestrel/certs/www.cnf"
lab_stamp_tree "$P/northwind/site" 202603140926.53
lab_stamp_tree "$P/kestrel/site" 202511021705.41
