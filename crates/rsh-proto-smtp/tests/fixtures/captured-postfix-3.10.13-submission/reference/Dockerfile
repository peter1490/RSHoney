# Postfix as packaged by Debian 13 (trixie) with Dovecot SASL and the submission
# service (587) enabled, the deployment that receives credential attacks. Same base
# image and Debian snapshot as the lab reference lab/refs/postfix-3.10.13.
FROM debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
ARG SNAPSHOT=20261123T000000Z
RUN set -eux; \
    printf '%s\n' \
      'Types: deb' "URIs: http://snapshot.debian.org/archive/debian/${SNAPSHOT}" 'Suites: trixie trixie-updates' 'Components: main' \
      'Signed-By: /usr/share/keyrings/debian-archive-keyring.pgp' 'Check-Valid-Until: no' '' \
      'Types: deb' "URIs: http://snapshot.debian.org/archive/debian-security/${SNAPSHOT}" 'Suites: trixie-security' 'Components: main' \
      'Signed-By: /usr/share/keyrings/debian-archive-keyring.pgp' 'Check-Valid-Until: no' \
      > /etc/apt/sources.list.d/debian.sources; \
    echo 'postfix postfix/main_mailer_type select Internet Site' | debconf-set-selections; \
    echo 'postfix postfix/mailname string localdomain.invalid' | debconf-set-selections; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      postfix=3.10.13-0+deb13u1 ssl-cert=1.1.3 dovecot-core=1:2.4.1+dfsg1-6+deb13u7 openssl; \
    rm -rf /var/lib/apt/lists/*
RUN set -eux; \
    useradd -m -s /bin/bash -c 'John Smith' jsmith; \
    useradd -m -s /bin/bash -c 'Maria Lopez' mlopez; \
    printf '%s\n' 'postmaster: root' 'root: jsmith' 'info: jsmith' 'sales: mlopez' 'abuse: jsmith' > /etc/aliases; \
    postconf -F '*/*/chroot = n'
COPY entrypoint.sh /usr/local/sbin/rshlab-entrypoint
COPY dovecot.conf /etc/dovecot/dovecot.conf
RUN chmod 0755 /usr/local/sbin/rshlab-entrypoint
EXPOSE 25 587
ENTRYPOINT ["/usr/local/sbin/rshlab-entrypoint"]
