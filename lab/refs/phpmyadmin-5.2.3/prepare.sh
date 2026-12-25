#!/usr/bin/env bash
# Certificates of both instances. The images are pulled by digest (compose.yaml).
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/../../lib.sh"
P="$LAB_REFS/_shared/personas"
lab_cert northwind db "$P/northwind/certs/db.cnf"
lab_cert kestrel www "$P/kestrel/certs/www.cnf"
