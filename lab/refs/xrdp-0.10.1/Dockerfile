# xrdp as packaged by Debian 13 (trixie). Every package comes from the Debian
# snapshot archive at SNAPSHOT. The package's own configuration is kept as
# shipped; the variants of compose.yaml change one setting each (entrypoint.sh).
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
      xrdp=0.10.1-3.1+deb13u2 ssl-cert=1.1.3; \
    rm -rf /var/lib/apt/lists/*
# Account of the persona (lab password).
RUN set -eux; \
    useradd -m -s /bin/bash -c 'John Smith' jsmith; \
    printf '%s\n' 'jsmith:Northwind2026!' | chpasswd
COPY entrypoint.sh /usr/local/sbin/rshlab-entrypoint
RUN chmod 0755 /usr/local/sbin/rshlab-entrypoint
EXPOSE 3389
ENTRYPOINT ["/usr/local/sbin/rshlab-entrypoint"]
