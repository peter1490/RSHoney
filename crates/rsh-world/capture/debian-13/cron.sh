#!/bin/sh
# Captures what a scheduled job writes to the logs of Debian 13: cron with rsyslog in a
# container of the pinned image, one job every minute, for a little over two minutes.
#
#   cron.sh OUTDIR          (CAPTURE_HTTP_PROXY is used for apt when set)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=$1
image=debian:trixie-20261123@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2
snapshot=20261123T000000Z
box=rsh-world-capture-cron
mkdir -p "$out"
docker rm -f "$box" >/dev/null 2>&1 || true
docker run -d --name "$box" --hostname debsrv \
    ${CAPTURE_HTTP_PROXY:+-e http_proxy="$CAPTURE_HTTP_PROXY"} "$image" sleep 900 >/dev/null
trap 'docker rm -f "$box" >/dev/null 2>&1 || true' EXIT
docker exec "$box" sh -c "
    printf 'Types: deb\nURIs: http://snapshot.debian.org/archive/debian/$snapshot\nSuites: trixie\nComponents: main\nSigned-By: /usr/share/keyrings/debian-archive-keyring.gpg\n' \
        > /etc/apt/sources.list.d/debian.sources
    apt-get -o Acquire::Check-Valid-Until=false update -q >/dev/null &&
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q cron rsyslog >/dev/null"
docker exec "$box" sh -c "printf '* * * * * root true\n' > /etc/cron.d/probe; chmod 644 /etc/cron.d/probe;
    rsyslogd; cron"
sleep 135
docker exec "$box" sh -c 'cat /var/log/auth.log' > "$out/auth.log"
docker exec "$box" sh -c 'cat /var/log/cron.log' > "$out/cron.log"
docker exec "$box" sh -c 'cat /var/log/syslog' > "$out/syslog"
docker exec "$box" dpkg-query -W cron rsyslog libpam-runtime > "$out/versions"
printf 'image=%s\nsnapshot=%s\ncaptured=%s\n' "$image" "$snapshot" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$out/meta"
