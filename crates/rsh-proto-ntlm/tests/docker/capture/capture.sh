set -eu
REALM=CORP.EXAMPLE.COM
HOST=exch01.corp.example.com
export KRB5_CONFIG=/tmp/krb5.conf KRB5_KDC_PROFILE=/tmp/kdc.conf KRB5CCNAME=/tmp/cc
cat > $KRB5_CONFIG <<CONF
[libdefaults]
    default_realm = $REALM
    dns_lookup_kdc = false
    dns_canonicalize_hostname = false
    rdns = false
[realms]
    $REALM = {
        kdc = 127.0.0.1:8888
    }
CONF
cat > $KRB5_KDC_PROFILE <<CONF
[kdcdefaults]
    kdc_listen = 127.0.0.1:8888
    kdc_tcp_listen = 127.0.0.1:8888
[realms]
    $REALM = {
        database_name = /tmp/principal
        key_stash_file = /tmp/stash
    }
CONF
kdb5_util create -r $REALM -s -P master-password >/dev/null
kadmin.local -r $REALM -q "addprinc -pw Winter2026! bob" >/dev/null
kadmin.local -r $REALM -q "addprinc -randkey host/$HOST" >/dev/null
krb5kdc -r $REALM
echo 'Winter2026!' | kinit bob >/dev/null
kvno_line=$(kvno host/$HOST)
kvno=${kvno_line##*kvno = }
etype=$(klist -e | grep -A1 "host/$HOST" | sed -n 's/.*tkt): *\([^ ,]*\).*/\1/p')
[ -n "$etype" ] || etype=$(klist -e | sed -n "/host\/$HOST/,+2s/.*Etype (skey, tkt): *[^,]*, *\([^ ]*\).*/\1/p")
krb5=$(gsstok krb5 host@$HOST)
spnego=$(gsstok spnego host@$HOST)
printf '{\n  "captured_from": "MIT Kerberos %s on %s, throw-away realm",\n' \
    "$(apk list -I krb5 2>/dev/null | sed -n 's/^krb5-\([0-9][^ ]*\) .*/\1/p')" "Alpine $(cat /etc/alpine-release)"
printf '  "realm": "%s",\n  "host": "%s",\n  "kvno": %s,\n  "ticket_etype": "%s",\n' \
    "$REALM" "$HOST" "$kvno" "$etype"
printf '  "krb5_token": "%s",\n  "spnego_token": "%s"\n}\n' "$krb5" "$spnego"
