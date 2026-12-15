#!/bin/sh
# /run/slapd (pid file, ldapi socket) is normally created by the init script.
# "-d stats" keeps slapd in the foreground and logs connections and operations
# to stderr, which is the lab's server-side log.
set -eu
install -d -o openldap -g openldap -m 0755 /run/slapd
exec /usr/sbin/slapd -d stats -u openldap -g openldap -F /etc/ldap/slapd.d \
  -h "ldap:/// ldaps:/// ldapi:///"
