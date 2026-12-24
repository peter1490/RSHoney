# Dovecot as packaged by Debian 13 (trixie): IMAP and POP3, with the accounts and Maildirs
# of the lab persona. Every package comes from the Debian snapshot archive at SNAPSHOT, so a
# rebuild installs the same versions. ssl-cert is a dependency of dovecot-core; the
# certificate the server presents is the persona's (mounted at /etc/dovecot/tls).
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
      dovecot-core=1:2.4.1+dfsg1-6+deb13u7 \
      dovecot-imapd=1:2.4.1+dfsg1-6+deb13u7 \
      dovecot-pop3d=1:2.4.1+dfsg1-6+deb13u7 \
      ssl-cert=1.1.3; \
    rm -rf /var/lib/apt/lists/*
# Accounts of the persona (lab-only passwords, listed in a/target.yaml).
RUN set -eux; \
    useradd -m -s /bin/bash -c 'John Smith' jsmith; \
    useradd -m -s /bin/bash -c 'Maria Lopez' mlopez; \
    printf '%s\n' 'jsmith:Northwind2026!' 'mlopez:Welcome123' | chpasswd
# Maildir in the home directory instead of Debian's mbox default (see README.md, "Assumed,
# deviations and known gaps"): the lab seeds Maildirs.
RUN set -eux; \
    sed -i \
      -e 's/^mail_driver = mbox$/mail_driver = maildir/' \
      -e 's|^mail_path = %{home}/mail$|mail_path = %{home}/Maildir|' \
      -e '/^mail_inbox_path = /d' \
      /etc/dovecot/conf.d/10-mail.conf; \
    grep -q '^mail_driver = maildir$' /etc/dovecot/conf.d/10-mail.conf; \
    grep -q '^mail_path = %{home}/Maildir$' /etc/dovecot/conf.d/10-mail.conf
COPY seed /usr/local/share/rshlab/seed
COPY entrypoint.sh /usr/local/sbin/rshlab-entrypoint
RUN chmod 0755 /usr/local/sbin/rshlab-entrypoint /usr/local/share/rshlab/seed/seed.sh
EXPOSE 110 143 993 995
ENTRYPOINT ["/usr/local/sbin/rshlab-entrypoint"]
