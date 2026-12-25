#!/usr/bin/env bash
# The certificates of the reference (lab only), generated once under lab/out/ and kept:
# a CA, the gateway's certificate, a user certificate of that CA, and a second CA with a
# user certificate the gateway does not trust.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$HERE/../../lib.sh"
OUT="$LAB_CERTS/northwind/strongswan"
[[ -s "$OUT/ca.pem" && -s "$OUT/client-untrusted.pem" ]] && exit 0
mkdir -p "$OUT"
cd "$OUT"

ca() { # name subject
  openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 3650 -keyout "$1.key" -out "$1.pem" \
    -subj "$2" -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1
}
leaf() { # name ca subject extensions
  openssl req -newkey rsa:2048 -nodes -keyout "$1.key" -out "$1.csr" -subj "$3" >/dev/null 2>&1
  printf '%s\n' "$4" > "$1.ext"
  openssl x509 -req -in "$1.csr" -CA "$2.pem" -CAkey "$2.key" -CAcreateserial -sha256 -days 825 \
    -extfile "$1.ext" -out "$1.pem" >/dev/null 2>&1
  rm -f "$1.csr" "$1.ext"
}
ca ca "/C=GB/O=Northwind Trading Ltd/CN=Northwind VPN CA"
ca other-ca "/C=FR/O=Kestrel Analytics SAS/CN=Kestrel CA"
leaf vpn ca "/C=GB/O=Northwind Trading Ltd/CN=vpn.northwind-trading.example" \
  "subjectAltName=DNS:vpn.northwind-trading.example
extendedKeyUsage=serverAuth"
leaf client ca "/C=GB/O=Northwind Trading Ltd/CN=jsmith@northwind-trading.example" \
  "subjectAltName=email:jsmith@northwind-trading.example
extendedKeyUsage=clientAuth"
leaf client-untrusted other-ca "/C=FR/O=Kestrel Analytics SAS/CN=jsmith@northwind-trading.example" \
  "subjectAltName=email:jsmith@northwind-trading.example
extendedKeyUsage=clientAuth"
chmod 0644 ./*.pem ./*.key
