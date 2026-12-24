#!/usr/bin/env bash
# Captures what a Debian 13 server with the usual services contains, from a pinned
# debian:trixie image and the Debian snapshot archive, and what its daemons log.
#
# usage: capture.sh OUTDIR
#
# OUTDIR (outside the repository) receives the raw capture; ../reduce.py turns it into the
# catalogue. Docker is required (the booted system needs CAP_SYS_ADMIN inside a private
# cgroup namespace). An apt proxy may be given in CAPTURE_HTTP_PROXY. Nothing is kept on the
# Docker host: one container, removed at the end.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
out=${1:?usage: capture.sh OUTDIR}
mkdir -p "$out"
out=$(cd "$out" && pwd)

IMAGE='debian:trixie-20261123@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2'
SNAPSHOT='20261123T000000Z'
NAME=rsh-world-capture-debian

proxy_env=()
if [ -n "${CAPTURE_HTTP_PROXY:-}" ]; then
    proxy_env=(-e "http_proxy=$CAPTURE_HTTP_PROXY" -e "https_proxy=$CAPTURE_HTTP_PROXY")
fi

docker rm -f "$NAME" >/dev/null 2>&1 || true
# The first process waits until the installation is done, then becomes systemd, so that the
# daemons later run under the init system of the installed machine.
docker run -d --name "$NAME" --hostname debsrv "${proxy_env[@]}" -e container=docker \
    --cgroupns=private --cap-add SYS_ADMIN --security-opt apparmor=unconfined \
    --tmpfs /run --tmpfs /run/lock "$IMAGE" sh -c \
    'while [ ! -e /capture-boot ]; do sleep 1; done; rm -f /capture-boot; exec /sbin/init SYSTEMD_CGROUP_ENABLE_LEGACY_FORCE=1' >/dev/null
trap 'docker rm -f "$NAME" >/dev/null 2>&1 || true' EXIT

in_box() { docker exec -e DEBIAN_FRONTEND=noninteractive -e LC_ALL=C.UTF-8 "$NAME" sh -ec "umask 022; $1"; }

docker exec "$NAME" mkdir -p /capture/stages
# The apt sources as the image ships them, for the catalogue.
docker exec "$NAME" cp /etc/apt/sources.list.d/debian.sources /capture/debian.sources
docker cp "$here/inventory.sh" "$NAME:/capture/inventory.sh"

# The apt sources of the snapshot, as the lab references use them.
in_box "printf '%s\n' \
  'Types: deb' 'URIs: http://snapshot.debian.org/archive/debian/$SNAPSHOT' 'Suites: trixie trixie-updates' 'Components: main' \
  'Signed-By: /usr/share/keyrings/debian-archive-keyring.pgp' 'Check-Valid-Until: no' '' \
  'Types: deb' 'URIs: http://snapshot.debian.org/archive/debian-security/$SNAPSHOT' 'Suites: trixie-security' 'Components: main' \
  'Signed-By: /usr/share/keyrings/debian-archive-keyring.pgp' 'Check-Valid-Until: no' \
  > /etc/apt/sources.list.d/debian.sources"
in_box "apt-get update -q"

stage() {
    in_box "sh /capture/inventory.sh /capture/stages/$1"
}

# The installation steps, each followed by an inventory, so that what each service brings
# (users, generated files, symlinks) is attributed to it. Recommended packages are
# installed, as the Debian installer does.
stage 00-image
in_box "apt-get install -y -q '?priority(required)' '?priority(important)' '?priority(standard)' \
  systemd systemd-sysv udev dbus rsyslog cron sudo logrotate openssh-server ifupdown \
  iproute2 iputils-ping vim-tiny nano less curl wget ca-certificates bash-completion man-db"
stage 10-base

# A local delivery by the base system's mail agent (exim), for the format of its mailboxes.
in_box "useradd -m -s /bin/bash probe && \
  printf 'Subject: disk usage\n\nAll volumes below 80%%.\n' | /usr/sbin/sendmail probe && sleep 3 && \
  mkdir -p /capture/exim && cp /var/mail/probe /capture/exim/mbox && cp /var/log/exim4/mainlog /capture/exim/ ; \
  userdel -r probe; rm -f /var/mail/probe"

in_box "apt-get install -y -q postfix"
stage 20-postfix
in_box "apt-get install -y -q vsftpd"
stage 21-vsftpd
in_box "apt-get install -y -q samba"
stage 22-samba
in_box "apt-get install -y -q mariadb-server"
stage 23-mariadb
in_box "apt-get install -y -q postgresql"
stage 24-postgresql
in_box "apt-get install -y -q redis-server"
stage 25-redis
in_box "apt-get install -y -q apache2"
stage 26-apache2
in_box "apt-get install -y -q nginx"
stage 27-nginx
in_box "apt-get install -y -q slapd"
stage 28-slapd

# Contents: configuration, the root account's dotfiles, the install logs, the copyright
# notices (read by reduce.py for the licence names; not copied into the repository).
in_box "cd / && tar -cf /capture/etc.tar etc root var/log/dpkg.log var/log/apt/history.log var/log/alternatives.log \
  && tar -chf /capture/copyright.tar \$(find usr/share/doc -maxdepth 2 -name copyright)"
in_box "apt-mark showauto > /capture/auto.list"
# What apt installs by default along with each package.
in_box "dpkg-query -W -f='\${binary:Package}\t\${Recommends}\n' > /capture/recommends.tsv"
# The kernel a server boots: its file list from the package itself (not installed here).
in_box "cd /tmp && k=\$(apt-cache depends linux-image-amd64 | awk '/Depends: linux-image-/ {print \$2; exit}') \
  && apt-get download -q \$k >/dev/null && dpkg-deb -c \${k}_*.deb > /capture/kernel.files \
  && dpkg-deb -f \${k}_*.deb Package Version Installed-Size Architecture Maintainer Section Priority \
       Description > /capture/kernel.control \
  && rm -f \${k}_*.deb"

# The client tools of the traffic run, installed after the inventory so that they are not
# part of the server.
in_box "apt-get install -y -q --no-install-recommends sshpass curl smbclient redis-tools \
  postgresql-client mariadb-client ldap-utils openssh-client && apt-get clean"
docker cp "$NAME:/capture/." "$out/"

# Daemon logs from real runs: the system boots with its own systemd and each daemon is
# driven by a few clients.
docker exec "$NAME" touch /capture-boot
sleep 15
docker cp "$here/traffic.sh" "$NAME:/root/traffic.sh"
docker exec "$NAME" sh /root/traffic.sh >"$out/traffic.out" 2>&1
docker cp "$NAME:/root/logs/." "$out/logs/"

printf 'image=%s\nsnapshot=%s\ncaptured=%s\n' "$IMAGE" "$SNAPSHOT" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$out/meta"

# The directories that exist only once the daemons have run.
docker rm -f "$NAME" >/dev/null
"$here/started.sh" "$out/started"
echo "raw capture in $out"
