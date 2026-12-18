# WordPress host in the "Apache with the PHP module on Debian" shape
# (docs/04 §3.3): Apache 2.4, mod_php 8.4 and MariaDB from Debian 13, on one
# host, MariaDB listening on localhost only. The image holds no WordPress: the
# entrypoint installs the pinned core release named by WP_CORE_ARCHIVE and seeds
# the persona with WP-CLI at first start (see seed.sh). Every package comes from
# the Debian snapshot archive at SNAPSHOT.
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
      apache2=2.4.71-1~deb13u1 \
      libapache2-mod-php8.4=8.4.28-1~deb13u1 php8.4-cli=8.4.28-1~deb13u1 \
      php8.4-mysql=8.4.28-1~deb13u1 php8.4-gd=8.4.28-1~deb13u1 php8.4-curl=8.4.28-1~deb13u1 \
      php8.4-xml=8.4.28-1~deb13u1 php8.4-mbstring=8.4.28-1~deb13u1 php8.4-zip=8.4.28-1~deb13u1 \
      php8.4-intl=8.4.28-1~deb13u1 \
      mariadb-server=1:11.8.9+ds-0+deb13u1 \
      ca-certificates; \
    rm -rf /var/lib/apt/lists/*; \
    a2enmod rewrite ssl; \
    a2dissite 000-default; \
    rm -f /var/www/html/index.html; \
    ln -sf /dev/stdout /var/log/apache2/access.log; \
    ln -sf /dev/stderr /var/log/apache2/error.log; \
    ln -sf /dev/stdout /var/log/apache2/other_vhosts_access.log
COPY wordpress.conf /etc/apache2/sites-available/wordpress.conf
COPY entrypoint.sh /usr/local/sbin/rshlab-entrypoint
COPY seed.sh /usr/local/lib/rshlab/seed.sh
COPY wp-cli.yml /var/www/wp-cli.yml
RUN set -eux; a2ensite wordpress; chmod 0755 /usr/local/sbin/rshlab-entrypoint /usr/local/lib/rshlab/seed.sh; \
    mkdir -p /var/lib/rshlab
EXPOSE 80 443
ENTRYPOINT ["/usr/local/sbin/rshlab-entrypoint"]
