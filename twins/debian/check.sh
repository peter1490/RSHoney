#!/bin/sh
# Boots a built image with plain Firecracker in a network slot of its own and checks it over
# SSH (lib/check.py). Root, on a host with /dev/kvm:
#
#   twins/debian/check.sh <image directory> [--twin-net PATH] [--firecracker PATH] [--keep]
exec python3 -I "$(dirname "$0")/lib/check.py" "$@"
