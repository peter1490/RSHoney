#!/bin/sh
# The versions of what observes, for the provenance.
printf 'Debian %s' "$(cat /etc/debian_version)"
dpkg-query -W -f ' ${Package}=${Version}' nmap p0f iproute2
echo
