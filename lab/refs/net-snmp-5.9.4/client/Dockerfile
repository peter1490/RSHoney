# The capture and comparison client of the net-snmp reference: net-snmp's tools, nmap's
# SNMP scripts, onesixtyone, and Python with `cryptography` for the hand-built v3 messages.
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
      snmp=5.9.4+dfsg-2+deb13u1 snmptrapd=5.9.4+dfsg-2+deb13u1 libsnmp40t64=5.9.4+dfsg-2+deb13u1 \
      nmap=7.95+dfsg-3 onesixtyone=0.3.4-1 python3 python3-cryptography; \
    rm -rf /var/lib/apt/lists/*
