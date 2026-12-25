#!/bin/sh
# Creates the realm database at image build time. Every password here is lab-only bait of a
# fictional persona; the same list is in README.md and in the directory descriptor of the
# captured persona (crates/rsh-proto-kerberos/tests/fixtures/captured-krb5-1.21.3/).
set -eu
REALM=NORTHWIND-TRADING.EXAMPLE
kdb5_util create -r "$REALM" -s -P 'LabMaster-2026' >/dev/null
: > /etc/krb5kdc/kadm5.acl
printf '\n[logging]\n\tkdc = STDERR\n\tadmin_server = STDERR\n' >> /etc/krb5.conf

k() { kadmin.local -r "$REALM" -q "$1" >/dev/null; }

# Lockout policy for the account that the capture locks with wrong passwords.
k 'addpol -maxfailure 2 -failurecountinterval 0 -lockoutduration 0 lockpol'

# Users (the stock kdc.conf gives them +requires_preauth).
k "addprinc -pw Northwind2026! jsmith"
k "addprinc -pw Welcome123 mlopez"
k "addprinc -pw P@ssw0rd-IT dpatel"
k "addprinc -pw Change-Me-2026 pw.change"
k "addprinc -pw Summer2019 -requires_preauth legacy.scan"
k "addprinc -pw OldAdmin-2018 -allow_tix old.admin"
# kadmin splits its query on double quotes only.
k "addprinc -pw Contractor-2018 -expire \"2019-01-01 00:00:00 UTC\" temp.contractor"
k "addprinc -pw Expired-2019 -pwexpire \"2019-01-01 00:00:00 UTC\" pw.expired"
k "addprinc -pw Locked-2019 -policy lockpol locked.user"
# The same policy for the account that the client tools lock.
k "addprinc -pw Locked-2019 -policy lockpol locked.tool"
k "addprinc -pw Etypes-2026 -e aes256-cts-hmac-sha1-96:normal,aes128-cts-hmac-sha1-96:normal,aes256-cts-hmac-sha384-192:normal,aes128-cts-hmac-sha256-128:normal,arcfour-hmac:normal multi.etypes"
k "addprinc -pw Rc4Only-2016 -e arcfour-hmac:normal rc4.only"
k "addprinc -pw Disabled-Np-2019 -requires_preauth -allow_tix old.nopreauth"

# Services. Passwords, not random keys, so that the persona can plant the same ones.
k "addprinc -pw Intranet-Svc-2019 HTTP/intranet.northwind-trading.example"
k "addprinc -pw Sql-Svc-2018 MSSQLSvc/db01.northwind-trading.example:1433"
k "addprinc -pw Legacy-Sql-2012 -e arcfour-hmac:normal MSSQLSvc/legacy01.northwind-trading.example:1433"
k "addprinc -pw Backup-2019 svc-backup"
k "addprinc -pw Old-Web-2015 -allow_tix HTTP/old.northwind-trading.example"
k "addprinc -pw Fs-Host-2020 host/fs01.northwind-trading.example"

# A trust with another realm, for referral captures.
k "addprinc -pw Trust-Partner-2026 krbtgt/PARTNER.KESTREL.TEST"

# kadmin reports a refused query on stderr and still exits 0: check what exists.
for p in jsmith mlopez dpatel pw.change legacy.scan old.admin temp.contractor pw.expired \
  locked.user locked.tool multi.etypes rc4.only old.nopreauth \
  HTTP/intranet.northwind-trading.example MSSQLSvc/db01.northwind-trading.example:1433 \
  MSSQLSvc/legacy01.northwind-trading.example:1433 svc-backup HTTP/old.northwind-trading.example \
  host/fs01.northwind-trading.example krbtgt/PARTNER.KESTREL.TEST; do
  kadmin.local -r "$REALM" -q "getprinc $p" 2>/dev/null | grep -qF "Principal: $p@$REALM" || {
    echo "seed: principal $p was not created" >&2
    exit 1
  }
done
kadmin.local -r "$REALM" -q "getprinc temp.contractor" 2>/dev/null | grep -q '^Expiration date: .*2019'
kadmin.local -r "$REALM" -q "getprinc pw.expired" 2>/dev/null | grep -q '^Password expiration date: .*2019'
