# Postfix as packaged by Debian 13 (trixie), "Internet Site" profile, with its
# recommended ssl-cert package so the postinst writes the usual TLS settings. Every
# package comes from the Debian snapshot archive at SNAPSHOT. The identity
# (myhostname, mail domain) is applied at start from the environment, so the
# image itself carries none.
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
      postfix=3.10.13-0+deb13u1 ssl-cert=1.1.3; \
    rm -rf /var/lib/apt/lists/*
# Local mailboxes of the persona, so RCPT/VRFY distinguish known and unknown users.
RUN set -eux; \
    useradd -m -s /bin/bash -c 'John Smith' jsmith; \
    useradd -m -s /bin/bash -c 'Maria Lopez' mlopez; \
    printf '%s\n' 'postmaster: root' 'root: jsmith' 'info: jsmith' 'sales: mlopez' 'abuse: jsmith' > /etc/aliases; \
    # Run without the Debian chroot (needs files copied by the init script);
    # this does not change anything on the wire.
    postconf -F '*/*/chroot = n'
COPY entrypoint.sh /usr/local/sbin/rshlab-entrypoint
RUN chmod 0755 /usr/local/sbin/rshlab-entrypoint
EXPOSE 25
ENTRYPOINT ["/usr/local/sbin/rshlab-entrypoint"]
