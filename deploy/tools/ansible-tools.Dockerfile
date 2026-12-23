# syntax=docker/dockerfile:1
# Tool image for deploy/validate.sh: zone-model generator and checker
# (zonectl.py), ansible-lint, ansible-playbook (role tests through the Docker
# API), `nft -c` for syntax checks of generated rulesets and the rendering of
# every shipped configuration (deploy/tests/config).
#
#   docker build -f deploy/tools/ansible-tools.Dockerfile -t rsh-deploy-tools/ansible:local deploy/tools
#
# Pinned: the base image by digest, Python packages by version and hash
# (requirements.lock). Debian packages are not version-pinned (DL3008): the
# archive drops superseded versions, so pins would break rebuilds.
# hadolint global ignore=DL3008
ARG PYTHON_IMAGE=python:3.14-slim-trixie@sha256:03d49e06b761277805c529646a538515c22d7b1e2240fc62b704b0e027a2ae2e
FROM ${PYTHON_IMAGE}

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    ANSIBLE_HOME=/tmp/ansible \
    ANSIBLE_LOCAL_TEMP=/tmp/ansible/tmp

# nftables: `nft -c -f` syntax checks. git: ansible-lint discovers files with it.
# openssl, jq: deploy/tests/config runs the compose init job and demo key setup.
RUN apt-get update \
 && apt-get install -y --no-install-recommends nftables git openssl jq \
 && rm -rf /var/lib/apt/lists/*

COPY requirements.lock /tmp/requirements.lock
RUN pip install --require-hashes --no-deps -r /tmp/requirements.lock \
 && rm /tmp/requirements.lock

# Runs as an unprivileged user; validate.sh passes --user to match the checkout.
RUN useradd --uid 10001 --create-home tools
USER 10001
WORKDIR /work
