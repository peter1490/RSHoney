# Samba 4.22.11 as an Active Directory domain controller, as packaged by Debian 13
# (trixie): the packages' own `samba-tool domain provision` with its default options
# (SAMBA_INTERNAL DNS, functional level as shipped, `ldap server require strong auth`
# as shipped), then seeded with the persona's accounts (seed.sh). Every package comes
# from the Debian snapshot archive at SNAPSHOT.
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
      'krb5-config krb5-config/default_realm string NORTHWIND-TRADING.EXAMPLE' \
      'krb5-config krb5-config/kerberos_servers string nwt-dc01.northwind-trading.example' \
      'krb5-config krb5-config/admin_server string nwt-dc01.northwind-trading.example' \
      | debconf-set-selections; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      samba-ad-dc=2:4.22.11+dfsg-0+deb13u1 samba-ad-provision=2:4.22.11+dfsg-0+deb13u1 \
      samba-dsdb-modules=2:4.22.11+dfsg-0+deb13u1 samba-vfs-modules=2:4.22.11+dfsg-0+deb13u1 \
      winbind=2:4.22.11+dfsg-0+deb13u1 krb5-user ldb-tools; \
    rm -rf /var/lib/apt/lists/*
COPY provision.sh seed.sh entrypoint.sh /usr/local/sbin/
RUN set -eux; \
    chmod 0755 /usr/local/sbin/provision.sh /usr/local/sbin/seed.sh /usr/local/sbin/entrypoint.sh; \
    /usr/local/sbin/provision.sh; \
    /usr/local/sbin/seed.sh
EXPOSE 53 53/udp 88 88/udp 135 139 389 389/udp 445 464 464/udp 636 3268 3269
ENTRYPOINT ["/usr/local/sbin/entrypoint.sh"]
