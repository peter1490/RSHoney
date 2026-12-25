# WordPress twin: WordPress 7.2 on Apache 2.4 with mod_php 8.4 and MariaDB 11.8 from Debian 13,
# the same versions as the lab reference wordpress-7.2.0 (lab/refs/_shared/wordpress). Built by
# build.sh, which checks every file against a pinned SHA-256 and passes them in a context
# under target/; this file is not meant to be built from the source directory.
#
# The image holds only software and a freshly initialised empty database. The site (names,
# users with their honey passwords, content, uploads) is given when a container starts, in the
# variable SITE; which vulnerable plugins are installed, in SITE_VULNS. wp-config.php, the
# salts, the database password and the TLS key are made at start and live in tmpfs.

# The first two instructions are those of lab/refs/_shared/wordpress/Dockerfile, so that the
# twin and the lab reference share one layer and one set of packages.
FROM debian:trixie-20261123-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS base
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

# Unpack the pinned releases, outside the final image's build layers. Each plugin and theme
# keeps, as the time of its files, the release's own (image/unpack.php).
FROM base AS unpack
COPY artifacts/ /build/artifacts/
COPY artifacts.sha256 image/unpack.php /build/
RUN set -eux; \
    cd /build/artifacts; sha256sum -c --strict ../artifacts.sha256; \
    dist=/usr/share/wordpress-dist; mkdir -p "$dist/plugins" "$dist/themes" /build/core; \
    tar -xzf wordpress-7.2.tar.gz -C /build/core; mv /build/core/wordpress "$dist/core"; \
    unzip() { php /build/unpack.php "$1" "$2"; }; \
    unzip astra.4.14.4.zip "$dist/themes"; \
    for z in contact-form-7.6.2.6.zip wordpress-seo.29.1.zip classic-editor.1.7.0.zip \
             elementor.3.13.4.zip essential-addons-for-elementor-lite.5.7.1.zip \
             really-simple-ssl.9.1.1.zip litespeed-cache.6.3.0.1.zip; do unzip "$z" "$dist/plugins"; done; \
    # The repository's 6.0 release of File Manager wraps the plugin in a second archive. \
    unzip wp-file-manager.6.0.zip /build/fm; \
    unzip "/build/fm/wp-file-manager/wp-file-manager-6.O.zip" "$dist/plugins"; \
    rm -rf "$dist/plugins/__MACOSX"; \
    test -f "$dist/plugins/wp-file-manager/lib/php/connector.minimal.php"; \
    test -f "$dist/themes/astra/style.css"

FROM base
COPY --from=unpack /usr/share/wordpress-dist /usr/share/wordpress-dist
COPY image/start-web image/run-web image/site-health /usr/local/sbin/
COPY image/prepare.php image/seed.php /usr/local/lib/site/
COPY image/healthz.php /usr/local/share/site-health/
COPY image/mariadb.cnf /etc/mysql/mariadb.conf.d/90-site.cnf
COPY image/mpm_prefork.conf /etc/apache2/mods-available/mpm_prefork.conf
RUN set -eux; \
    # Real log files (in a tmpfs at run time), not the lab's links to the container output.
    rm -f /var/log/apache2/*.log; \
    install -d -o mysql -g mysql /tmp/db; \
    mariadb-install-db --user=mysql --datadir=/tmp/db --skip-test-db \
        --auth-root-authentication-method=socket >/dev/null; \
    mv /tmp/db /usr/share/wordpress-dist/db; \
    # The package's own database stays behind in the image otherwise, and the start would copy
    # the fresh one over it wherever /var/lib/mysql is not an empty tmpfs.
    find /var/lib/mysql -mindepth 1 -delete; \
    rm -rf /tmp/* /var/tmp/*; \
    # Only root (the start script) reads these: the web server's user, and so an intruder
    # through it, cannot list the unpacked releases or read how the site is set up.
    chmod 0700 /usr/local/sbin/start-web /usr/local/sbin/run-web /usr/local/sbin/site-health \
        /usr/local/lib/site /usr/share/wordpress-dist
EXPOSE 80 443
# A loopback-only health endpoint (PHP, database, WordPress); `env -i` keeps SITE out of the
# check's environment.
HEALTHCHECK --interval=5s --timeout=8s --start-period=300s --start-interval=1s --retries=3 \
    CMD ["/usr/bin/env", "-i", "/bin/bash", "/usr/local/sbin/site-health"]
ENTRYPOINT ["/usr/local/sbin/start-web"]
