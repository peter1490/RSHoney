# The reference of the corpus comparison (tests/corpus.rs): Debian 13 with the tools an
# OpenSSH server installation has and attackers reach for. Every package comes from the
# Debian snapshot archive at SNAPSHOT, so a rebuild installs the same versions.
# Used only by tests/reference/capture.py; nothing in the emulator or in `cargo test`
# builds or runs it.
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
      openssh-server openssh-client bash dash coreutils util-linux procps iproute2 net-tools \
      curl wget busybox cron sudo psmisc findutils grep sed mawk file xz-utils \
      e2fsprogs openssl ca-certificates iputils-ping wtmpdb; \
    rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_*; \
    mkdir -p /run/sshd
