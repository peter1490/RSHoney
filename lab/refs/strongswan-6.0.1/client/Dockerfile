# The capture client: ike-scan and psk-crack (Debian's ike-scan), the Python the capture
# scripts run on, and the same strongSwan packages as the reference, used as a second,
# independent initiator. Same pinned base and snapshot as the reference.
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
      ike-scan=1.9.5-2 \
      python3 python3-cryptography openssl iproute2 \
      charon-systemd=6.0.1-6+deb13u7 \
      strongswan-swanctl=6.0.1-6+deb13u7 \
      strongswan-libcharon=6.0.1-6+deb13u7 \
      libstrongswan=6.0.1-6+deb13u7 \
      libstrongswan-standard-plugins=6.0.1-6+deb13u7 \
      libcharon-extauth-plugins=6.0.1-6+deb13u7; \
    rm -rf /var/lib/apt/lists/*
