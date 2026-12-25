# Client side of the Babelfish captures (capture/run.sh): Python for the scripted TDS client
# and the recording relay; FreeTDS (tsql, unixODBC), python-tds, impacket (mssqlclient) and
# nmap (ms-sql-info, ms-sql-ntlm-info) as real clients. Same pinned base and snapshot as the
# other lab client images. The slim image's dpkg exclusion of /usr/share/doc is removed first:
# impacket's mssqlclient.py ships as an example there.
FROM debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
ARG SNAPSHOT=20261123T000000Z
RUN set -eux; \
    rm -f /etc/dpkg/dpkg.cfg.d/docker; \
    printf '%s\n' \
      'Types: deb' "URIs: http://snapshot.debian.org/archive/debian/${SNAPSHOT}" 'Suites: trixie trixie-updates' 'Components: main' \
      'Signed-By: /usr/share/keyrings/debian-archive-keyring.pgp' 'Check-Valid-Until: no' '' \
      'Types: deb' "URIs: http://snapshot.debian.org/archive/debian-security/${SNAPSHOT}" 'Suites: trixie-security' 'Components: main' \
      'Signed-By: /usr/share/keyrings/debian-archive-keyring.pgp' 'Check-Valid-Until: no' \
      > /etc/apt/sources.list.d/debian.sources; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      python3 openssl freetds-bin tdsodbc unixodbc python3-pyodbc python3-tds python3-openssl \
      python3-impacket nmap; \
    rm -rf /var/lib/apt/lists/*
