# OpenLDAP slapd as packaged by Debian 13 (trixie), configured by its own
# postinst from debconf answers (domain, organisation, admin password), then
# seeded with the persona's people and groups. Every package comes from the
# Debian snapshot archive at SNAPSHOT.
FROM debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
ARG SNAPSHOT=20261123T000000Z
RUN set -eux; \
    printf '%s\n' \
      'Types: deb' "URIs: http://snapshot.debian.org/archive/debian/${SNAPSHOT}" 'Suites: trixie trixie-updates' 'Components: main' \
      'Signed-By: /usr/share/keyrings/debian-archive-keyring.pgp' 'Check-Valid-Until: no' '' \
      'Types: deb' "URIs: http://snapshot.debian.org/archive/debian-security/${SNAPSHOT}" 'Suites: trixie-security' 'Components: main' \
      'Signed-By: /usr/share/keyrings/debian-archive-keyring.pgp' 'Check-Valid-Until: no' \
      > /etc/apt/sources.list.d/debian.sources; \
    printf '%s\n' \
      'slapd slapd/no_configuration boolean false' \
      'slapd slapd/domain string northwind-trading.example' \
      'slapd shared/organization string Northwind Trading Ltd' \
      'slapd slapd/password1 password LabAdmin-2026' \
      'slapd slapd/password2 password LabAdmin-2026' \
      'slapd slapd/purge_database boolean true' \
      'slapd slapd/move_old_database boolean true' \
      | debconf-set-selections; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      slapd=2.6.10+dfsg-1 ldap-utils=2.6.10+dfsg-1; \
    rm -rf /var/lib/apt/lists/*
COPY seed.ldif.in tls.ldif /tmp/
RUN set -eux; \
    sed -e "s|@PW_JSMITH@|$(slappasswd -s 'Northwind2026!')|" \
        -e "s|@PW_MLOPEZ@|$(slappasswd -s 'Welcome123')|" \
        -e "s|@PW_DPATEL@|$(slappasswd -s 'P@ssw0rd-IT')|" \
        -e "s|@PW_SVCBACKUP@|$(slappasswd -s 'backup-2019')|" \
        /tmp/seed.ldif.in > /tmp/seed.ldif; \
    slapadd -n 1 -l /tmp/seed.ldif; \
    slapmodify -n 0 -l /tmp/tls.ldif; \
    chown -R openldap:openldap /var/lib/ldap /etc/ldap/slapd.d; \
    rm -f /tmp/seed.ldif /tmp/seed.ldif.in /tmp/tls.ldif
COPY entrypoint.sh /usr/local/sbin/rshlab-entrypoint
RUN chmod 0755 /usr/local/sbin/rshlab-entrypoint
EXPOSE 389 636
ENTRYPOINT ["/usr/local/sbin/rshlab-entrypoint"]
