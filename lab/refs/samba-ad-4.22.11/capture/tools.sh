#!/bin/sh
# Runs the client tools an intruder would use against a directory server and keeps what each
# prints, so that the reference and a candidate can be compared. Run inside the "tools"
# image (see run.sh), where the name of the domain controller resolves to the target:
#
#   tools.sh TARGET_IP OUT_DIR
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
T=${1:?target address}
OUT=${2:?output directory}
mkdir -p "$OUT"
cd "$OUT" || exit 1
D=northwind-trading.example
B=DC=northwind-trading,DC=example
H=nwt-dc01.$D
U=mlopez
W=Welcome123
export LDAPTLS_REQCERT=never

run() {
  name=$1
  shift
  timeout 120 "$@" > "$name.txt" 2>&1
  echo "exit $?" >> "$name.txt"
}

run nmap-rootdse nmap -Pn -n -p 389,636 --script ldap-rootdse "$T"
run nmap-rootdse-udp nmap -sU -Pn -n -p 389 --script ldap-rootdse "$T"
ARGS="ldap.username=\"CN=Maria Lopez\\,OU=Staff\\,DC=northwind-trading\\,DC=example\",ldap.password=$W"
run nmap-search-636 nmap -Pn -n -p 636 --script ldap-search --script-args "$ARGS" "$T"
run nmap-search-389 nmap -Pn -n -p 389 --script ldap-search --script-args "$ARGS" "$T"
run nmap-search-anon nmap -Pn -n -p 389 --script ldap-search "$T"

run ldapsearch-anon-root ldapsearch -LLL -H "ldap://$T" -x -b "" -s base
run ldapsearch-anon-base ldapsearch -LLL -H "ldap://$T" -x -b "$B" -s base
run ldapsearch-users ldapsearch -o ldif_wrap=no -LLL -H "ldaps://$T" -x -D "$U@$D" -w "$W" \
  -b "$B" '(&(objectCategory=person)(objectClass=user))' sAMAccountName userAccountControl \
  memberOf servicePrincipalName description
run ldapsearch-wrong-password ldapsearch -LLL -H "ldaps://$T" -x -D "$U@$D" -w wrong -b "" -s base
run ldapsearch-disabled ldapsearch -LLL -H "ldaps://$T" -x -D "tbaker@$D" -w 'Spring2025!' -b "" -s base
run ldapsearch-cleartext ldapsearch -LLL -H "ldap://$T" -x -D "$U@$D" -w "$W" -b "" -s base
run ldapsearch-starttls ldapsearch -o ldif_wrap=no -LLL -H "ldap://$T" -ZZ -x -D "$U@$D" -w "$W" \
  -b "CN=Users,$B" -s one '(objectClass=group)' cn member

run impacket-GetADUsers GetADUsers.py -all -dc-ip "$T" "$D/$U:$W"
run impacket-GetUserSPNs GetUserSPNs.py -dc-ip "$T" "$D/$U:$W"
run impacket-findDelegation findDelegation.py -dc-ip "$T" "$D/$U:$W"
run impacket-GetADComputers GetADComputers.py -dc-ip "$T" "$D/$U:$W"
run impacket-GetNPUsers GetNPUsers.py -dc-ip "$T" "$D/$U:$W"

run net-ads-lookup net ads lookup -S "$T"
run net-ads-info net ads info -S "$T"

mkdir -p ldd ldd-simple
run ldapdomaindump ldapdomaindump -u "NORTHWIND\\$U" -p "$W" -o ldd "ldap://$T"
run ldapdomaindump-simple ldapdomaindump -u "NORTHWIND\\$U" -p "$W" -at SIMPLE -o ldd-simple "ldaps://$T"
(cd ldd-simple && ls) > ldapdomaindump-files.txt 2>&1
# BloodHound.py resolves names itself and takes no port: a stub on port 53 of this
# container answers with the target.
mkdir -p bh
python3 -I "$HERE/dns_stub.py" "$T" 53 &
STUB=$!
sleep 1
(cd bh && run ../bloodhound bloodhound-python -u "$U" -p "$W" -d "$D" -dc "$H" -ns 127.0.0.1 \
  -c DCOnly --auth-method ntlm)
kill "$STUB"
