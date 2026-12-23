# GNU inetutils telnetd as packaged by Debian 13 (trixie), started the way the package intends:
# by inetd, through tcpd, running login(1). Every package comes from the Debian snapshot archive at
# SNAPSHOT, so a rebuild installs the same versions. The package ships its inetd line disabled;
# `update-inetd --enable telnet` is what an administrator does to turn it on, and nothing else of
# the stock configuration is changed.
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
      inetutils-telnetd=2:2.6-3+deb13u3 inetutils-inetd=2:2.6-3+deb13u3 \
      inetutils-syslogd=2:2.6-3+deb13u3 tcpd=7.6.q-36 netbase=6.5 update-inetd=4.53; \
    update-inetd --enable telnet; \
    grep -E '^telnet[[:space:]]' /etc/inetd.conf; \
    rm -rf /var/lib/apt/lists/*
# Accounts of the persona (lab-only passwords, listed in a/target.yaml).
RUN set -eux; \
    useradd -m -s /bin/bash -c 'John Smith' jsmith; \
    useradd -m -s /bin/bash -c 'Maria Lopez' mlopez; \
    useradd -m -s /bin/bash -c 'Deployment' deploy; \
    printf '%s\n' 'jsmith:Northwind2026!' 'mlopez:Welcome123' 'deploy:deploy' | chpasswd
COPY entrypoint.sh /usr/local/sbin/rshlab-entrypoint
RUN chmod 0755 /usr/local/sbin/rshlab-entrypoint
EXPOSE 23
ENTRYPOINT ["/usr/local/sbin/rshlab-entrypoint"]
