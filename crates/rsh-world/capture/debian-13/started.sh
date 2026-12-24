#!/usr/bin/env bash
# Lists the directories that the daemons of a Debian 13 server create when they first run,
# which a system inventoried right after installation does not have yet (postfix makes its
# queues at its first start, for one).
#
# usage: started.sh OUTDIR
#
# OUTDIR (outside the repository) receives `started.tsv` (octal mode, owner, group, path),
# `logfiles.tsv` (the files under /var/log once the daemons run) and `meta`. An apt proxy may be given in CAPTURE_HTTP_PROXY. One container of the pinned
# image with the packages of capture.sh, removed at the end.
set -euo pipefail

out=${1:?usage: started.sh OUTDIR}
mkdir -p "$out"
out=$(cd "$out" && pwd)

IMAGE='debian:trixie-20261123@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2'
SNAPSHOT='20261123T000000Z'
NAME=rsh-world-capture-started

proxy_env=()
if [ -n "${CAPTURE_HTTP_PROXY:-}" ]; then
    proxy_env=(-e "http_proxy=$CAPTURE_HTTP_PROXY" -e "https_proxy=$CAPTURE_HTTP_PROXY")
fi
docker rm -f "$NAME" >/dev/null 2>&1 || true
docker run -d --name "$NAME" "${proxy_env[@]}" "$IMAGE" sleep 3600 >/dev/null
trap 'docker rm -f "$NAME" >/dev/null 2>&1 || true' EXIT
in_box() { docker exec -e DEBIAN_FRONTEND=noninteractive -e LC_ALL=C.UTF-8 "$NAME" sh -ec "umask 022; $1"; }

# The suites of capture.sh, at the same snapshot.
in_box "printf '%s\n' \
  'Types: deb' 'URIs: http://snapshot.debian.org/archive/debian/$SNAPSHOT' 'Suites: trixie trixie-updates' 'Components: main' \
  'Signed-By: /usr/share/keyrings/debian-archive-keyring.pgp' 'Check-Valid-Until: no' '' \
  'Types: deb' 'URIs: http://snapshot.debian.org/archive/debian-security/$SNAPSHOT' 'Suites: trixie-security' 'Components: main' \
  'Signed-By: /usr/share/keyrings/debian-archive-keyring.pgp' 'Check-Valid-Until: no' \
  > /etc/apt/sources.list.d/debian.sources"
in_box "apt-get update -q >/dev/null"
in_box "apt-get install -y -q openssh-server rsyslog cron postfix vsftpd samba mariadb-server \
  postgresql redis-server apache2 nginx slapd >/dev/null 2>&1"

listing="find /var -xdev -type d -printf '%m\t%u\t%g\t%p\n' | LC_ALL=C sort -t'	' -k4"
in_box "$listing" >"$out/installed.tsv"

# Each daemon is started by its own command: nothing but the directories matters here.
in_box "postfix start >/dev/null 2>&1"
# The container has no IPv6.
in_box "sed -i '/listen \[::\]:/d' /etc/nginx/sites-available/default; nginx"
in_box "apache2ctl start >/dev/null 2>&1 || true"
in_box "mkdir -p /run/samba; smbd -D; nmbd -D"
in_box "mkdir -p /run/mysqld; chown mysql:mysql /run/mysqld; (mariadbd --user=mysql >/dev/null 2>&1 &)"
in_box "pg_ctlcluster 17 main start"
in_box "redis-server /etc/redis/redis.conf --daemonize yes --supervised no"
in_box "mkdir -p /run/slapd; chown openldap:openldap /run/slapd; slapd -h ldapi:/// -u openldap -g openldap -F /etc/ldap/slapd.d"
in_box "mkdir -p /run/vsftpd/empty; (/usr/sbin/vsftpd /etc/vsftpd.conf -olisten=YES -olisten_ipv6=NO >/dev/null 2>&1 &)"
sleep 20

in_box "$listing" >"$out/running.tsv"
# The logs that daemons write themselves (no system logger runs here).
in_box "find /var/log -xdev -type f -printf '%m\t%u\t%g\t%p\n' | LC_ALL=C sort -t'	' -k4" >"$out/logfiles.tsv"
tab=$(printf '\t')
awk -F "$tab" 'FNR == NR { seen[$4] = 1; next } !($4 in seen)' \
    "$out/installed.tsv" "$out/running.tsv" >"$out/started.tsv"

printf 'image=%s\nsnapshot=%s\ncaptured=%s\n' "$IMAGE" "$SNAPSHOT" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >"$out/meta"
echo "$(wc -l <"$out/started.tsv") directories made at first start; listing in $out"
