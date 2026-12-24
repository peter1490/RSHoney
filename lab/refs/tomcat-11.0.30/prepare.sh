#!/usr/bin/env bash
# Certificates, the portal application and the accounts of both instances of this reference.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$here/../../lib.sh"
P="$LAB_REFS/_shared/personas"
lab_cert northwind www "$P/northwind/certs/www.cnf"
lab_cert kestrel www "$P/kestrel/certs/www.cnf"
for persona in northwind kestrel; do
  python3 -I "$here/build-app.py" "$here/personas/$persona.env" "$P" "$LAB_CACHE/tomcat-11.0.30/$persona"
done
