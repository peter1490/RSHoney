# Client tools for the captures and for the engine comparison: MIT kinit, kvno, klist,
# kpasswd (krb5-user), nmap with krb5-enum-users, and impacket from pinned wheels
# (requirements.txt; prepare.sh fetches them, build context "wheels").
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
      krb5-user=1.21.3-5+deb13u2 nmap=7.95+dfsg-3 python3 python3-venv; \
    rm -rf /var/lib/apt/lists/*
COPY requirements.txt /opt/requirements.txt
COPY --from=wheels . /opt/wheels/
RUN set -eux; \
    python3 -m venv /opt/venv; \
    /opt/venv/bin/pip install --no-index --find-links /opt/wheels --require-hashes -r /opt/requirements.txt; \
    rm -rf /opt/wheels
ENV PATH=/opt/venv/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
