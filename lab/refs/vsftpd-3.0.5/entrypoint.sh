#!/bin/sh
# Stock Debian vsftpd.conf plus the settings below, then vsftpd in the foreground.
#   listen=YES / listen_ipv6=NO   standalone IPv4 listener (the stock file has
#                                 listen=NO, listen_ipv6=YES for socket activation)
#   pasv_*                        passive range published through the gateway;
#                                 pasv_address is the lab's published address
#   ssl_enable=YES + persona cert AUTH TLS offered, plaintext still allowed
#   isolate*/seccomp_sandbox=NO   namespaces and seccomp are unavailable in an
#                                 unprivileged container; no wire effect
set -eu
sed -e 's/^listen=NO/listen=YES/' \
    -e 's/^listen_ipv6=YES/listen_ipv6=NO/' \
    -e 's/^ssl_enable=NO/ssl_enable=YES/' \
    -e 's|^rsa_cert_file=.*|rsa_cert_file=/etc/vsftpd/tls/cert.pem|' \
    -e 's|^rsa_private_key_file=.*|rsa_private_key_file=/etc/vsftpd/tls/key.pem|' \
    /etc/vsftpd.conf.debian > /etc/vsftpd.conf
cat >> /etc/vsftpd.conf <<CONF
# rshlab
pasv_enable=YES
pasv_min_port=${VSFTPD_PASV_MIN:-18141}
pasv_max_port=${VSFTPD_PASV_MAX:-18144}
pasv_address=${VSFTPD_PASV_ADDRESS:-127.0.0.1}
allow_anon_ssl=NO
force_local_data_ssl=NO
force_local_logins_ssl=NO
isolate=NO
isolate_network=NO
seccomp_sandbox=NO
CONF
# secure_chroot_dir lives on /run, which systemd-tmpfiles would create at boot.
mkdir -p /var/run/vsftpd/empty
exec /usr/sbin/vsftpd /etc/vsftpd.conf
