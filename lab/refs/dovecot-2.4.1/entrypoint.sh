#!/bin/sh
# Re-seed the mailboxes, apply the lab's few settings on top of Debian's configuration and
# run Dovecot in the foreground.
#
# RSHLAB_AUTH_MECHANISMS (for example "plain login") adds `auth_mechanisms` for captures
# of mechanisms the stock configuration does not offer; empty (the default) is stock.
set -eu
/usr/local/share/rshlab/seed/seed.sh
{
  # The kernel of the lab network has no IPv6 sockets, so listen on IPv4 only.
  echo 'listen = *'
  echo 'log_path = /dev/stderr'
  echo 'ssl_server_cert_file = /etc/dovecot/tls/cert.pem'
  echo 'ssl_server_key_file = /etc/dovecot/tls/key.pem'
  if [ -n "${RSHLAB_AUTH_MECHANISMS:-}" ]; then
    echo "auth_mechanisms = ${RSHLAB_AUTH_MECHANISMS}"
  fi
} > /etc/dovecot/local.conf
doveconf -n > /dev/null
exec dovecot -F
