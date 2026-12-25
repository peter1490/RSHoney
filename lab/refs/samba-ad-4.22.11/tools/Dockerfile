# The client tools run against the reference and the engine: OpenLDAP's command-line
# clients, nmap's LDAP scripts, Samba's own netlogon ping and tshark (Debian 13 packages, from the
# same snapshot as the server), and impacket, BloodHound.py and ldapdomaindump from PyPI at
# pinned versions.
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
      python3 python3-venv ldap-utils nmap openssl ca-certificates tshark \
      samba-common-bin=2:4.22.11+dfsg-0+deb13u1 python3-samba=2:4.22.11+dfsg-0+deb13u1; \
    rm -rf /var/lib/apt/lists/*
# A CA bundle given as the build secret "ca" is used for PyPI (builds behind a proxy that
# re-signs TLS); none is needed otherwise.
RUN --mount=type=secret,id=ca,required=false set -eux; \
    python3 -m venv /opt/tools; \
    if [ -s /run/secrets/ca ]; then export PIP_CERT=/run/secrets/ca; fi; \
    /opt/tools/bin/pip install --no-cache-dir \
      impacket==0.13.1 bloodhound==1.9.0 ldapdomaindump==0.10.0 ldap3==2.9.1
ENV PATH=/opt/tools/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
