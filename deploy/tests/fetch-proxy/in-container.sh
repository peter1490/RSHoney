#!/usr/bin/env bash
# Inside a container with its own network namespace (run.sh). The real
# tinyproxy, the configuration and firewall table the fetch_proxy role renders
# (/render), and the generated zone ruleset of the egress host (/zone.nft).
# The "public internet" is a TUN device nobody reads: what the firewall lets out
# towards it is counted, not delivered.
#
# A kernel with IPv6 off (ipv6.disable=1) has no /proc/sys/net/ipv6 and no IPv6
# sockets: the IPv6 cases cannot run there. They are left out and the script
# ends with 77 (skipped) when everything that did run passed.
set -uo pipefail

fail=0
ok() { echo "ok   $*"; }
bad() { echo "FAIL $*"; fail=1; }

V6=1
[ -d /proc/sys/net/ipv6 ] || V6=0

ip link set lo up
ip addr add 10.66.1.30/32 dev lo # the proxy's private address
ip addr add 10.66.1.20/32 dev lo # a twin host
ip tuntap add dev tun0 mode tun
ip link set tun0 up
ip addr add 93.184.216.1/32 dev tun0 # the proxy host's own public address
ip route add default dev tun0 src 93.184.216.1
if [ $V6 = 1 ]; then
  ip -6 addr add 2606:2800:220:1::1/128 dev tun0 nodad # and its IPv6 address
  ip -6 route add default dev tun0 src 2606:2800:220:1::1
fi
echo "127.0.0.1 name-that-resolves-inward.test" >>/etc/hosts

# Something listens on every local address, so that a refused connection is
# the firewall's doing and not an absent service.
python3 -c '
import socket, threading
def serve(port):
    if socket.has_dualstack_ipv6():
        s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        address = ("::", port)
    else:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        address = ("0.0.0.0", port)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(address); s.listen(64)
    while True:
        c, _ = s.accept()
        with open("/tmp/reached", "a") as f: f.write(f"{port}\n")
        c.close()
for p in (80, 443): threading.Thread(target=serve, args=(p,), daemon=True).start()
threading.Event().wait()
' &

install -d -m 0755 /etc/tinyproxy
install -m 0644 /render/tinyproxy.conf /etc/tinyproxy/tinyproxy.conf
install -m 0644 /render/filter /etc/tinyproxy/filter
install -d -o tinyproxy -g tinyproxy /run/tinyproxy
nft -f /zone.nft || { bad "the zone ruleset does not load"; exit 1; }
tinyproxy -c /etc/tinyproxy/tinyproxy.conf
sleep 1

# connect TARGET [SECONDS] -> the status of the CONNECT ("000" when the proxy got
# no connection within the limit).
connect() {
  curl -s -o /dev/null -m "${2:-3}" -p -x http://10.66.1.30:3128 --interface 10.66.1.20 \
    -w '%{http_connect}' "http://$1/" 2>/dev/null
  true
}
# A rule counts what it accepts as well as what it drops, and a target nobody
# answers looks refused either way: count the TCP packets that do leave the host.
nft -f - <<'NFT' || { bad "the test's own table does not load"; exit 1; }
table inet test_leaves {
  counter tcp_out {}
  chain post {
    type filter hook postrouting priority 300; policy accept;
    oifname "tun0" meta l4proto tcp counter name tcp_out
  }
}
NFT
left() { nft list counter inet test_leaves tcp_out | grep -oE 'packets [0-9]+' | cut -d' ' -f2; }
count() { # comment -> packets its rule counted
  nft -j list table inet rsh_fetch_proxy | python3 -c '
import json, sys
total = 0
for item in json.load(sys.stdin)["nftables"]:
    rule = item.get("rule")
    if rule and rule.get("comment") == sys.argv[1]:
        total += sum(e["counter"]["packets"] for e in rule["expr"] if "counter" in e)
print(total)' "$1"
}

# Without the role's table, the zone ruleset alone lets the proxy reach its own
# host. If this stops being true, the cases below prove nothing.
for target in 127.0.0.1:443 93.184.216.1:80; do
  status=$(connect "$target")
  [ "$status" = 200 ] && ok "without the table, CONNECT $target succeeds (the path the table closes)" ||
    bad "without the table, CONNECT $target gave $status; the test setup is wrong"
done

nft -f /render/rsh-fetch-proxy.nft || { bad "the proxy's table does not load"; exit 1; }
: >/tmp/reached
# The table must hold by itself (its header says so): the refusals run without the
# zone ruleset, which refuses many of the same addresses and would hide a gap.
nft delete table inet rsh_zone

# refused TARGET RULE: the proxy gets no connection, that rule counted it and
# nothing left the host.
# One second each: the first dropped packet counts, and a late connection would
# still show in /tmp/reached.
refused() {
  local before after status out
  out=$(left)
  before=$(count "$2")
  status=$(connect "$1" 1)
  after=$(count "$2")
  out=$(($(left) - out))
  if [ "$status" != 200 ] && [ "$after" -gt "$before" ] && [ "$out" -eq 0 ]; then
    ok "CONNECT $1 refused by $2"
  else
    bad "CONNECT $1: status $status, rule $2 counted $((after - before)), $out packets left the host"
  fi
}
refused 127.0.0.1:443 "own and loopback addresses"
refused 127.0.0.1:80 "own and loopback addresses"
refused name-that-resolves-inward.test:443 "own and loopback addresses"
refused 93.184.216.1:443 "own and loopback addresses"
refused 10.66.1.30:443 "own and loopback addresses"
refused 10.1.2.3:443 forbidden-v4
refused 172.16.0.1:443 forbidden-v4
refused 192.168.1.1:80 forbidden-v4
refused 100.64.0.1:443 forbidden-v4
refused 100.100.100.200:80 forbidden-v4
refused 169.254.169.254:80 forbidden-v4
refused 168.63.129.16:80 forbidden-v4
refused 198.18.0.1:443 forbidden-v4
refused 8.8.8.8:443 forbidden-v4 # an extra network of fetch_proxy_deny_cidrs
# Other spellings of a local address, which the proxy's resolver accepts.
refused 2130706433:443 "own and loopback addresses"
refused 0x7f.1:443 "own and loopback addresses"
refused 0.0.0.0:80 "own and loopback addresses"
# IPv6: loopback, the host's own address, and the forms that carry an IPv4 one.
if [ $V6 = 1 ]; then
  refused '[::1]:443' "own and loopback addresses"
  refused '[2606:2800:220:1::1]:443' "own and loopback addresses"
  refused '[::ffff:127.0.0.1]:443' "own and loopback addresses"
  refused '[::ffff:169.254.169.254]:80' forbidden-v4
  refused '[64:ff9b::a9fe:a9fe]:80' not-global-v6
  refused '[fd00:ec2::254]:80' not-global-v6
  refused '[2002:7f00:1::]:443' forbidden-v6
  refused '[2001:db8::1]:443' forbidden-v6
  refused '[2001:4860::8888]:443' forbidden-v6 # fetch_proxy_deny_cidrs
fi
[ -s /tmp/reached ] && bad "a refused CONNECT reached a local service: $(sort /tmp/reached | uniq -c | tr '\n' ' ')" ||
  ok "no refused CONNECT reached a local service"

nft -f /zone.nft || bad "the zone ruleset does not load again"

# Public destinations on 80 and 443 leave the host.
public=(93.184.216.5:443 93.184.216.5:80)
[ $V6 = 1 ] && public+=('[2606:2800:220:1::5]:443')
for target in "${public[@]}"; do
  before=$(count allowed)
  connect "$target" >/dev/null
  [ "$(count allowed)" -gt "$before" ] && [ "$(left)" -gt 0 ] && ok "CONNECT $target leaves the host" || bad "CONNECT $target did not leave"
done

# Other ports and anything that is not CONNECT: tinyproxy refuses by itself.
for target in 93.184.216.5:22 93.184.216.5:25 93.184.216.5:8080; do
  status=$(connect "$target")
  [ "$status" = 403 ] && ok "CONNECT $target refused (403)" || bad "CONNECT $target gave $status"
done
for url in http://93.184.216.5/ http://93.184.216.5:443/x http://93.184.216.5:22/; do
  status=$(curl -s -o /dev/null -m 3 -x http://10.66.1.30:3128 --interface 10.66.1.20 -w '%{http_code}' "$url")
  [ "$status" = 403 ] && ok "a plain request for $url is refused (403)" || bad "a plain request for $url gave $status"
done

# The filter alone: the same proxy without its ConnectPort lines still refuses
# every other port (two layers, each holding by itself).
sed -e '/^ConnectPort /d' -e 's/^Port .*/Port 3129/' -e 's|^PidFile .*|PidFile "/run/tinyproxy/filter-only.pid"|' \
  /etc/tinyproxy/tinyproxy.conf >/etc/tinyproxy/filter-only.conf
tinyproxy -c /etc/tinyproxy/filter-only.conf
sleep 1
filtered() { curl -s -o /dev/null -m 1 -p -x http://10.66.1.30:3129 --interface 10.66.1.20 -w '%{http_connect}' "http://$1/" 2>/dev/null; true; }
for target in 93.184.216.5:22 93.184.216.5:25 93.184.216.5:8080 93.184.216.5:4430 93.184.216.5:8443; do
  status=$(filtered "$target")
  [ "$status" = 403 ] && ok "the filter alone refuses CONNECT $target" || bad "the filter alone: CONNECT $target gave $status"
done
status=$(filtered 93.184.216.5:443)
[ "$status" != 403 ] && ok "the filter alone lets CONNECT on 443 through (status $status)" || bad "the filter alone refuses port 443"

[ $fail = 0 ] || exit 1
if [ $V6 = 0 ]; then
  echo "SKIPPED: 10 IPv6 cases (this kernel has IPv6 off); every IPv4 case passed"
  exit 77
fi
exit 0
