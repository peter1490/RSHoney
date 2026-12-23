#!/bin/sh
# Runs krb5kdc (port 88, UDP and TCP, and 750) and kadmind (kpasswd on 464) in the
# foreground. KDC_VARIANT selects one deviation from the stock configuration, used to
# capture behaviour that the stock limits keep out of reach:
#   toobig     kdc_max_dgram_reply_size = 200: every larger UDP reply is replaced
#   shortskew  clockskew = 10 s: a ticket expires quickly enough to present it
#   spake      spake_preauth_groups = edwards25519: the KDC offers SPAKE
#   referral   domain_realm for .kestrel.test: host-based referrals to the partner realm
set -eu
conf=/etc/krb5kdc/kdc.conf
krb=/etc/krb5.conf
case "${KDC_VARIANT:-stock}" in
  stock) ;;
  toobig) sed -i 's/^\[kdcdefaults\]$/[kdcdefaults]\n    kdc_max_dgram_reply_size = 200/' "$conf" ;;
  shortskew) sed -i 's/^\[libdefaults\]$/[libdefaults]\n\tclockskew = 10/' "$krb" ;;
  spake) sed -i 's/^\[libdefaults\]$/[libdefaults]\n\tspake_preauth_groups = edwards25519/' "$krb" ;;
  referral)
    printf '\n[domain_realm]\n\t.kestrel.test = PARTNER.KESTREL.TEST\n' >> "$krb"
    sed -i 's/^\(    *\)default_principal_flags = +preauth$/\1default_principal_flags = +preauth\n\1no_host_referral = ""\n\1host_based_services = "*"/' "$conf"
    ;;
  *) echo "unknown KDC_VARIANT ${KDC_VARIANT}" >&2; exit 2 ;;
esac
kadmind -nofork &
exec krb5kdc -n
