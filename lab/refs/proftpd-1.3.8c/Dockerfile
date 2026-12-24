# ProFTPD as packaged by Debian 13 (trixie). Every package comes from the Debian
# snapshot archive at SNAPSHOT. The stock /etc/proftpd/ configuration is kept and the
# lab-specific settings are added in /etc/proftpd/conf.d/ by the entrypoint.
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
      proftpd-core=1.3.8.c+dfsg-4+deb13u5 proftpd-mod-crypto=1.3.8.c+dfsg-4+deb13u5 ssl-cert=1.1.3; \
    rm -rf /var/lib/apt/lists/*
# The accounts and files of the lab's vsftpd reference, so that the two products can be
# compared on the same tree. Fixed file times so LIST/MDTM output is the same on every build.
RUN set -eux; \
    useradd -m -s /bin/bash -c 'John Smith' jsmith; \
    useradd -m -s /bin/bash -c 'Upload account' upload; \
    printf '%s\n' 'jsmith:Northwind2026!' 'upload:upload2024' | chpasswd; \
    mkdir -p /home/jsmith/reports /home/upload/incoming; \
    printf 'sku,product,qty\n0001,Arabica Supremo 1kg,120\n' > /home/jsmith/reports/stock-2026-02.csv; \
    printf 'Northwind Trading - FTP drop. Files are collected nightly.\n' > /home/upload/README.txt; \
    chown -R jsmith:jsmith /home/jsmith; chown -R upload:upload /home/upload; \
    find /home/jsmith /home/upload -exec touch -h -d '2026-02-27 16:42:10 UTC' {} +
COPY entrypoint.sh /usr/local/sbin/rshlab-entrypoint
RUN chmod 0755 /usr/local/sbin/rshlab-entrypoint
EXPOSE 21 18291-18294
ENTRYPOINT ["/usr/local/sbin/rshlab-entrypoint"]
