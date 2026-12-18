# Attacker and administrator tools for the tool-level comparison of the engine with the lab
# reference samba-4.22.11 (README, "Verified against a real system").
#
#   docker build -t rsh-proto-smb-tools:1 crates/rsh-proto-smb/tests/docker/tools
#
# Same pinned base and Debian snapshot as the lab references, so the Samba client tools
# (smbclient, rpcclient) and Impacket are exact package versions. NetExec is layered on top in
# ../netexec/Dockerfile. Nothing here runs at test time unless the image exists; tests never
# need the internet.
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
      smbclient python3-impacket python3-venv python3-pip ca-certificates git curl; \
    rm -rf /var/lib/apt/lists/*
# Debian's python3-impacket installs only a few example scripts. The others (smbclient.py,
# lookupsid.py, ...) come from the upstream source archive of the same version, pinned by hash.
ARG IMPACKET_SDIST=https://files.pythonhosted.org/packages/5f/da/248137b069d292d4ff019c39015356f3b4eb52a08dc77397ff0fbe5166d0/impacket-0.12.0.tar.gz
ARG IMPACKET_SHA256=89587d1b836a5220d74848c934757962b382886dca8b1b4a0c44d693f2600643
RUN set -eux; \
    curl -fsSL -o /tmp/impacket.tar.gz "$IMPACKET_SDIST"; \
    echo "$IMPACKET_SHA256  /tmp/impacket.tar.gz" | sha256sum -c -; \
    mkdir -p /opt/impacket-examples; \
    tar -xzf /tmp/impacket.tar.gz -C /opt/impacket-examples --strip-components=2 impacket-0.12.0/examples; \
    rm /tmp/impacket.tar.gz; \
    ls /opt/impacket-examples/smbclient.py /opt/impacket-examples/lookupsid.py /opt/impacket-examples/samrdump.py /opt/impacket-examples/rpcdump.py
