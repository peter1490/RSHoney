#!/bin/sh
# What nmap and p0f make of the target. Shared by inside-observe.sh and inside-check.sh.
#   fingerprint.sh OUTPUT-DIRECTORY INTERFACE [command prefix that enters the prober]
set -u
out=$1 iface=$2
shift 2
"$@" nmap -O -sS -Pn -n -p 80,81 --osscan-guess -d 10.214.0.2 >"$out/nmap4.txt" 2>&1
"$@" nmap -6 -O -sS -Pn -n -p 80,81 --osscan-guess -d fd5a:214::2 >"$out/nmap6.txt" 2>&1
"$@" p0f -i "$iface" "tcp and (host 10.214.0.2 or host fd5a:214::2)" >"$out/p0f.txt" 2>&1 &
p0f=$!
sleep 3
for a in TCP4:10.214.0.2:80 "TCP6:[fd5a:214::2]:80"; do
    (sleep 1) | "$@" socat - "$a,connect-timeout=10" >/dev/null 2>&1
    sleep 1
done
sleep 2
kill -INT "$p0f"
wait "$p0f" 2>/dev/null
exit 0
