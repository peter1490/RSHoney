# MIT Kerberos 5 KDC and kadmind as packaged by Debian 13 (trixie), configured by the
# packages' own postinst from debconf answers (stock kdc.conf), then seeded with the
# persona's principals (seed.sh). Every package comes from the Debian snapshot archive at
# SNAPSHOT.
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
      'krb5-config krb5-config/kerberos_servers string kdc01.northwind-trading.example' \
      'krb5-config krb5-config/admin_server string kdc01.northwind-trading.example' \
      | debconf-set-selections; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      krb5-kdc=1.21.3-5+deb13u2 krb5-admin-server=1.21.3-5+deb13u2 krb5-user=1.21.3-5+deb13u2; \
    rm -rf /var/lib/apt/lists/*
COPY seed.sh entrypoint.sh /usr/local/sbin/
RUN set -eux; chmod 0755 /usr/local/sbin/seed.sh /usr/local/sbin/entrypoint.sh; /usr/local/sbin/seed.sh
EXPOSE 88 88/udp 464 464/udp
ENTRYPOINT ["/usr/local/sbin/entrypoint.sh"]
