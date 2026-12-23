# Open TDS clients that do what tiberius cannot (MARS): python-tds (pytds) and FreeTDS through
# unixODBC, for tests/docker_clients.rs.
#
#   docker build -t rsh-proto-tds-clients:1 crates/rsh-proto-tds/tests/docker
#
# Built once, with network access, from a pinned Debian base and snapshot. The tests never need
# the internet and skip when the image is absent.
FROM debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
ARG SNAPSHOT=20261123T000000Z
RUN set -eux; \
    printf '%s\n' \
      'Types: deb' "URIs: http://snapshot.debian.org/archive/debian/${SNAPSHOT}" 'Suites: trixie trixie-updates' 'Components: main' \
      'Signed-By: /usr/share/keyrings/debian-archive-keyring.pgp' 'Check-Valid-Until: no' '' \
      'Types: deb' "URIs: http://snapshot.debian.org/archive/debian-security/${SNAPSHOT}" 'Suites: trixie-security' 'Components: main' \
      'Signed-By: /usr/share/keyrings/debian-archive-keyring.pgp' 'Check-Valid-Until: no' \
      > /etc/apt/sources.list.d/debian.sources; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      python3 python3-tds python3-openssl freetds-bin tdsodbc unixodbc python3-pyodbc; \
    rm -rf /var/lib/apt/lists/*
