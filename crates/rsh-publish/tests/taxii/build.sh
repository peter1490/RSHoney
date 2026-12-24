#!/bin/sh
# Builds the image rsh-publish-taxii:1 that tests/taxii_conformance.rs runs. Needs Docker and
# pip; fetches the pinned packages and their dependencies from the configured package index.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
pip download --quiet --only-binary=:all: --python-version 3.13 --platform manylinux_2_28_x86_64 \
    --platform manylinux2014_x86_64 --platform any --dest "$here/wheelhouse" \
    taxii2-client==2.3.0 medallion==3.0.0
docker build --quiet --tag rsh-publish-taxii:1 "$here"
