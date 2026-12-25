#!/bin/sh
# Runs the modules of windapsearch 0.3.0 and keeps what each prints. Run inside the "tools"
# image (see run.sh) with the binary at /w/windapsearch:
#
#   windapsearch.sh RELAY_IP TARGET_IP OUT_DIR
#
# With --secure that release opens a plain TCP connection to port 636 and speaks LDAP on it,
# so RELAY_IP is a relay that takes plain LDAP on 636 and speaks TLS to the target; the runs
# without --secure go to TARGET_IP itself. The tool writes entries concurrently: the order of its output differs from run to run, on
# the reference as on a candidate, so compare the entries as a set.
set -u
R=${1:?relay address}
T=${2:?target address}
OUT=${3:?output directory}
mkdir -p "$OUT"
cd "$OUT" || exit 1
D=northwind-trading.example
B=DC=northwind-trading,DC=example
U=mlopez@$D
W=Welcome123

run() {
  name=$1
  shift
  dc=$T
  for arg in "$@"; do
    [ "$arg" = --secure ] && dc=$R
  done
  timeout 120 /w/windapsearch --dc "$dc" "$@" > "$name.txt" 2>&1
  status=$?
  printf '\nexit %s\n' "$status" >> "$name.txt"
}

for m in metadata users groups computers admin-objects domain-admins gpos privileged-users \
  unconstrained user-spns; do
  run "$m" --secure -u "$U" -p "$W" -m "$m"
  run "$m-full" --secure -u "$U" -p "$W" -m "$m" --full
done
run members --secure -u "$U" -p "$W" -m members -g "CN=Domain Admins,CN=Users,$B"
run search --secure -u "$U" -p "$W" -m search -s john
run custom --secure -u "$U" -p "$W" -m custom \
  --filter '(&(objectCategory=person)(userAccountControl:1.2.840.113556.1.4.803:=4194304))'
run json-users --secure -j -u "$U" -p "$W" -m users
run anon-metadata -m metadata
run anon-users -m users
run clear-users -u "$U" -p "$W" -m users
run ntlm-users --ntlm -u "NORTHWIND\\mlopez" -p "$W" -m users
run ntlm-secure-users --ntlm --secure -u "NORTHWIND\\mlopez" -p "$W" -m users
run wrongpw --secure -u "$U" -p wrong -m users
