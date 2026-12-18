#!/bin/bash
# Start MariaDB (localhost only), install and seed WordPress on first start,
# then run Apache in the foreground. The container is the whole "host": its
# state lives in the container layer and is discarded by lab/down.sh.
set -euo pipefail
: "${WP_SERVER_NAME:?}" "${WP_SERVER_ADMIN:?}" "${WP_CORE_ARCHIVE:?}" "${RSHLAB_PERSONA:?}"

install -d -o mysql -g mysql -m 0755 /run/mysqld
/usr/sbin/mariadbd --user=mysql --bind-address=127.0.0.1 --skip-name-resolve &
for _ in $(seq 1 60); do
  mariadb-admin --silent ping >/dev/null 2>&1 && break
  sleep 1
done
mariadb-admin --silent ping >/dev/null 2>&1 || { echo "mariadb did not start" >&2; exit 1; }

if [[ ! -f /var/lib/rshlab/seeded ]]; then
  /usr/local/lib/rshlab/seed.sh
  date -u +%FT%TZ > /var/lib/rshlab/seeded
fi

# apache2ctl reads /etc/apache2/envvars; the run and lock directories normally
# come from the init script.
set +u; source /etc/apache2/envvars; set -u
install -d "$APACHE_RUN_DIR" "$APACHE_LOCK_DIR"
exec /usr/sbin/apache2ctl -D FOREGROUND
