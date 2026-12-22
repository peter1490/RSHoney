# The administration tools for the service-control and remote-registry pipes: Samba's `net`,
# Impacket's example scripts (services.py, reg.py, psexec.py, smbexec.py, secretsdump.py), and
# smbd 4.22.11 as the reference both pipes are compared with.
#
#   docker build -t rsh-proto-smb-admin:1 crates/rsh-proto-smb/tests/docker/admin
#
# Same pinned Debian base and snapshot as ../tools/Dockerfile. Built once, with network access;
# the tests never need the internet and skip when the image is absent. It runs only with
# `--network none`: the decoy (or smbd) is inside the same container.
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
      samba=2:4.22.11+dfsg-0+deb13u1 samba-common-bin smbclient python3-impacket \
      ca-certificates curl; \
    rm -rf /var/lib/apt/lists/*
# Debian's python3-impacket installs only a few example scripts. The others come from the
# upstream source archive of the same version, pinned by hash.
ARG IMPACKET_SDIST=https://files.pythonhosted.org/packages/5f/da/248137b069d292d4ff019c39015356f3b4eb52a08dc77397ff0fbe5166d0/impacket-0.12.0.tar.gz
ARG IMPACKET_SHA256=89587d1b836a5220d74848c934757962b382886dca8b1b4a0c44d693f2600643
RUN set -eux; \
    curl -fsSL -o /tmp/impacket.tar.gz "$IMPACKET_SDIST"; \
    echo "$IMPACKET_SHA256  /tmp/impacket.tar.gz" | sha256sum -c -; \
    mkdir -p /opt/impacket-examples; \
    tar -xzf /tmp/impacket.tar.gz -C /opt/impacket-examples --strip-components=2 impacket-0.12.0/examples; \
    rm /tmp/impacket.tar.gz; \
    ls /opt/impacket-examples/services.py /opt/impacket-examples/reg.py /opt/impacket-examples/psexec.py /opt/impacket-examples/smbexec.py /opt/impacket-examples/secretsdump.py
