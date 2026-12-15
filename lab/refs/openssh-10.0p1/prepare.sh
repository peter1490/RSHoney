#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/../../lib.sh"
lab_ssh_hostkeys "$LAB_OUT/keys/northwind/ssh"
