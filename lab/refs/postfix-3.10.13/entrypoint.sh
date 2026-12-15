#!/bin/sh
# Apply the instance identity on top of Debian's generated main.cf, then run
# Postfix in the foreground. Only these parameters differ from the package's
# "Internet Site" configuration.
set -eu
: "${POSTFIX_MYHOSTNAME:?}" "${POSTFIX_MAILDOMAIN:?}"
echo "$POSTFIX_MAILDOMAIN" > /etc/mailname
postconf -e \
  "myhostname = $POSTFIX_MYHOSTNAME" \
  "mydestination = \$myhostname, $POSTFIX_MAILDOMAIN, localhost.$POSTFIX_MAILDOMAIN, localhost" \
  "smtpd_tls_cert_file = /etc/postfix/tls/cert.pem" \
  "smtpd_tls_key_file = /etc/postfix/tls/key.pem" \
  "inet_protocols = ipv4" \
  "maillog_file = /dev/stdout"
newaliases
exec postfix start-fg
