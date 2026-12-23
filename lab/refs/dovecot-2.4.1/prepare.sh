#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/../../lib.sh"
lab_cert northwind mail "$LAB_REFS/_shared/personas/northwind/certs/mail.cnf"
