#!/bin/sh
# Debian's "Internet Site" main.cf plus the identity (as the lab reference does), the
# submission service of Debian's master.cf enabled with its documented options, and
# Dovecot SASL. EXTRA_POSTCONF holds extra "name=value" lines for the capture variants.
set -eu
: "${POSTFIX_MYHOSTNAME:?}" "${POSTFIX_MAILDOMAIN:?}"
echo "$POSTFIX_MAILDOMAIN" > /etc/mailname
if [ ! -f /etc/postfix/tls/cert.pem ]; then
  mkdir -p /etc/postfix/tls
  openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=$POSTFIX_MYHOSTNAME" \
    -keyout /etc/postfix/tls/key.pem -out /etc/postfix/tls/cert.pem 2>/dev/null
fi
postconf -e \
  "myhostname = $POSTFIX_MYHOSTNAME" \
  "mydestination = \$myhostname, $POSTFIX_MAILDOMAIN, localhost.$POSTFIX_MAILDOMAIN, localhost" \
  "smtpd_tls_cert_file = /etc/postfix/tls/cert.pem" \
  "smtpd_tls_key_file = /etc/postfix/tls/key.pem" \
  "inet_protocols = ipv4" \
  "maillog_file = /dev/stdout" \
  "smtpd_sasl_type = dovecot" \
  "smtpd_sasl_path = private/auth"
postconf -M "submission/inet=submission inet n - n - - smtpd"
for o in syslog_name=postfix/submission smtpd_tls_security_level=encrypt \
         smtpd_sasl_auth_enable=yes smtpd_tls_auth_only=yes \
         smtpd_reject_unlisted_recipient=no \
         smtpd_relay_restrictions=permit_sasl_authenticated,reject \
         milter_macro_daemon_name=ORIGINATING; do
  postconf -P "submission/inet/$o"
done
printf '%s\n' "${EXTRA_POSTCONF:-}" | while IFS= read -r line; do
  if [ -n "$line" ]; then postconf -e "$line"; fi
done
printf '%s\n' 'jsmith:{PLAIN}Northwind2026!' 'mlopez:{PLAIN}Sales#2026' > /etc/dovecot/users
chmod 0640 /etc/dovecot/users; chgrp dovecot /etc/dovecot/users
newaliases
postfix check
dovecot
exec postfix start-fg
