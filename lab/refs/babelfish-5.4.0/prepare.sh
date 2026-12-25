#!/usr/bin/env bash
# Certificate for the two TLS variants of this reference (persona northwind, db).
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/../../lib.sh"
lab_cert northwind db "$LAB_REFS/_shared/personas/northwind/certs/db.cnf"
