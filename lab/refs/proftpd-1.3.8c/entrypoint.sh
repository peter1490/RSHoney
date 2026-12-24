#!/bin/sh
# Debian's stock ProFTPD configuration (mod_copy, mod_site_misc, mod_delay and mod_facts
# are on as Debian ships them), plus one file in conf.d:
#   mod_tls + persona cert   AUTH TLS offered, plaintext still allowed (TLSRequired off)
#   PassivePorts/Masquerade  passive range published through the gateway;
#                            PROFTPD_PASV_ADDRESS is the lab's published address
set -eu
cat > /etc/proftpd/conf.d/rshlab.conf <<CONF
# rshlab
PassivePorts ${PROFTPD_PASV_MIN:-18291} ${PROFTPD_PASV_MAX:-18294}
MasqueradeAddress ${PROFTPD_PASV_ADDRESS:-127.0.0.1}
LoadModule mod_tls.c
<IfModule mod_tls.c>
  TLSEngine on
  TLSLog /var/log/proftpd/tls.log
  TLSRSACertificateFile /etc/proftpd/tls/cert.pem
  TLSRSACertificateKeyFile /etc/proftpd/tls/key.pem
  TLSRequired off
</IfModule>
CONF
[ -n "${PROFTPD_EXTRA_CONF:-}" ] && printf '%s\n' "$PROFTPD_EXTRA_CONF" >> /etc/proftpd/conf.d/rshlab.conf
mkdir -p /run/proftpd /var/log/proftpd
exec /usr/sbin/proftpd --nodaemon
