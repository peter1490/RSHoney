#!/bin/sh
# Provision the domain with the packaged tool and its defaults. The only settings added:
# the domain names, the DC's name and lab address, and, because a build container has no
# security.* xattr namespace, the tdb backing for NT ACLs on sysvol (no effect on LDAP).
set -eux
rm -f /etc/samba/smb.conf
samba-tool domain provision \
    --realm=NORTHWIND-TRADING.EXAMPLE \
    --domain=NORTHWIND \
    --server-role=dc \
    --dns-backend=SAMBA_INTERNAL \
    --host-name=NWT-DC01 \
    --host-ip=10.231.28.10 \
    --use-rfc2307 \
    --adminpass='LabAdmin-2026!' \
    --option='vfs objects = dfs_samba4 acl_xattr xattr_tdb'
cp /var/lib/samba/private/krb5.conf /etc/krb5.conf
