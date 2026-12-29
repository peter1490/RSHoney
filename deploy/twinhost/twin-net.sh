#!/usr/bin/env bash
# The network slots of the Firecracker twins (README.md beside this file).
#
#   twin-net.sh [-c CONFIG] up       make every slot; anything that fails takes all of it down
#   twin-net.sh [-c CONFIG] down     remove every slot and every rule
#   twin-net.sh [-c CONFIG] check    prove that what `up` makes is there and unchanged
#   twin-net.sh [-c CONFIG] reload   load the host's rules again (after a firewall reload)
#   twin-net.sh [-c CONFIG] slots    the `slots:` list of the twin driver's configuration
#
# Slot i is the network namespace <PREFIX><i>: the guest's tap, a veth to the host, and rules
# in both places. Run as root in the network namespace that is the twin host's.
set -euo pipefail
export LC_ALL=C
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 027

CONFIG=${RSH_TWIN_NET_CONF:-/etc/rsh/twin-net.conf}
MAX_SLOTS=64
# Priorities of the routing rules that keep everything a twin sends from being forwarded.
PREF_RELAY=10989
PREF_DENY=10990

die() { echo "twin-net: $*" >&2; exit 1; }

# ------------------------------------------------------------------ configuration

SLOTS=4
PREFIX=rshtw
RANGE=10.99.0.0/16
GUEST_ADDRESS=
GUEST_PREFIX=24
GATEWAY=
SERVICE_PORTS=22
TAP_UID=65010
TAP_GID=65010
FAKENET_TCP_PORT=19000
FAKENET_DNS_PORT=19053
RELAY_SOURCES=
MAX_CONNECTIONS=512

trim() {
  local s=$1
  s=${s#"${s%%[![:space:]]*}"}
  printf '%s' "${s%"${s##*[![:space:]]}"}"
}

number() { # name value low high
  if ! [[ $2 =~ ^(0|[1-9][0-9]{0,9})$ ]] || (($2 < $3 || $2 > $4)); then
    die "$1: a number from $3 to $4, not '$2'"
  fi
}

ipv4() { # name value
  local part
  [[ $2 =~ ^((25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])$ ]] ||
    die "$1: an IPv4 address, not '$2'"
  for part in ${2//./ }; do [[ $part == 0 || $part != 0* ]] || die "$1: leading zero in '$2'"; done
}

ip_number() { local a b c d; IFS=. read -r a b c d <<<"$1"; echo $(((a << 24) | (b << 16) | (c << 8) | d)); }

load_config() {
  local line key value
  [ -f "$CONFIG" ] || die "no configuration file: $CONFIG"
  while IFS= read -r line || [ -n "$line" ]; do
    line=$(trim "${line%%#*}")
    [ -n "$line" ] || continue
    [[ $line =~ ^([A-Z_]+)=(.*)$ ]] || die "$CONFIG: not KEY=value: $line"
    key=${BASH_REMATCH[1]}
    value=$(trim "${BASH_REMATCH[2]}")
    case $key in
      SLOTS | PREFIX | RANGE | GUEST_ADDRESS | GUEST_PREFIX | GATEWAY | SERVICE_PORTS | TAP_UID | TAP_GID | \
        FAKENET_TCP_PORT | FAKENET_DNS_PORT | RELAY_SOURCES | MAX_CONNECTIONS) printf -v "$key" '%s' "$value" ;;
      *) die "$CONFIG: unknown key $key" ;;
    esac
  done <"$CONFIG"

  number SLOTS "$SLOTS" 1 "$MAX_SLOTS"
  # The prefix names interfaces (15 bytes at most) and is matched with a wildcard in rules.
  [[ $PREFIX =~ ^[a-z][a-z0-9]{2,11}$ ]] || die "PREFIX: 3 to 12 letters and digits, not '$PREFIX'"
  [[ $RANGE =~ ^([0-9]+)\.([0-9]+)\.0\.0/16$ ]] || die "RANGE: a /16 such as 10.99.0.0/16, not '$RANGE'"
  RANGE_BASE=${BASH_REMATCH[1]}.${BASH_REMATCH[2]}
  ipv4 RANGE "$RANGE_BASE.0.0"
  [ -n "$GUEST_ADDRESS" ] && [ -n "$GATEWAY" ] || die "GUEST_ADDRESS and GATEWAY are needed (the persona's: twins/debian)"
  ipv4 GUEST_ADDRESS "$GUEST_ADDRESS"
  ipv4 GATEWAY "$GATEWAY"
  number GUEST_PREFIX "$GUEST_PREFIX" 8 30
  local mask=$((0xffffffff << (32 - GUEST_PREFIX) & 0xffffffff))
  local guest gateway range
  guest=$(ip_number "$GUEST_ADDRESS")
  gateway=$(ip_number "$GATEWAY")
  range=$(ip_number "$RANGE_BASE.0.0")
  (((guest & mask) == (gateway & mask))) || die "GATEWAY is not in the guest's subnet"
  ((guest != gateway)) || die "GUEST_ADDRESS and GATEWAY are the same"
  local common=$((GUEST_PREFIX < 16 ? mask : 0xffff0000))
  (((guest & common) != (range & common))) || die "the guest's subnet overlaps RANGE"
  local port ports=()
  for port in ${SERVICE_PORTS//,/ }; do
    number SERVICE_PORTS "$port" 1 65535
    ports+=("$port")
  done
  ((${#ports[@]} > 0)) || die "SERVICE_PORTS is empty"
  PORTS=$(IFS=,; echo "${ports[*]}")
  number TAP_UID "$TAP_UID" 1 4294967294
  number TAP_GID "$TAP_GID" 1 4294967294
  number FAKENET_TCP_PORT "$FAKENET_TCP_PORT" 1 65535
  number FAKENET_DNS_PORT "$FAKENET_DNS_PORT" 1 65535
  number MAX_CONNECTIONS "$MAX_CONNECTIONS" 0 1000000
  local source sources=()
  for source in ${RELAY_SOURCES//,/ }; do
    [[ $source =~ ^([0-9.]+)(/([0-9]{1,2}))?$ ]] || die "RELAY_SOURCES: addresses or CIDRs, not '$source'"
    ipv4 RELAY_SOURCES "${BASH_REMATCH[1]}"
    [ -z "${BASH_REMATCH[3]}" ] || number RELAY_SOURCES "${BASH_REMATCH[3]}" 8 32
    sources+=("$source")
  done
  RELAYS=$(IFS=,; echo "${sources[*]}")
  TABLE=rsh_slots_$PREFIX
}

host_address() { echo "$RANGE_BASE.$1.1"; }
slot_address() { echo "$RANGE_BASE.$1.2"; }

# ------------------------------------------------------------------ rules

# The host: what a slot sends goes to the fake internet's listeners or nowhere. A drop here
# holds whatever the host's other tables accept; `accept` only ends this table's say.
host_rules() {
  cat <<EOF
table inet $TABLE
delete table inet $TABLE
table inet $TABLE {
  counter redirected { }
  counter input_dropped { }
  counter forward_dropped { }
  chain prerouting {
    type nat hook prerouting priority dstnat - 10; policy accept;
    iifname "$PREFIX*" ip saddr $RANGE udp dport 53 counter name "redirected" redirect to :$FAKENET_DNS_PORT
    iifname "$PREFIX*" ip saddr $RANGE meta l4proto tcp counter name "redirected" redirect to :$FAKENET_TCP_PORT
  }
  chain input {
    type filter hook input priority filter - 10; policy accept;
    iifname != "$PREFIX*" iifname != "lo" tcp dport $FAKENET_TCP_PORT drop
    iifname != "$PREFIX*" iifname != "lo" udp dport $FAKENET_DNS_PORT drop
    iifname != "$PREFIX*" return
    meta nfproto ipv6 counter name "input_dropped" drop
    ct state invalid counter name "input_dropped" drop
    ct state established,related accept
    ip saddr $RANGE ct status dnat tcp dport $FAKENET_TCP_PORT accept
    ip saddr $RANGE ct status dnat udp dport $FAKENET_DNS_PORT accept
    counter name "input_dropped" drop
  }
  chain forward {
    type filter hook forward priority filter - 10; policy accept;
    iifname "$PREFIX*" oifname "$PREFIX*" counter name "forward_dropped" drop
    iifname "$PREFIX*" ct state established,related accept
    iifname "$PREFIX*" counter name "forward_dropped" drop
    oifname "$PREFIX*" ct state established,related accept
$([ -z "$RELAYS" ] || echo "    oifname \"$PREFIX*\" ip saddr { $RELAYS } tcp dport { $PORTS } ct state new accept")
    oifname "$PREFIX*" counter name "forward_dropped" drop
  }
}
EOF
}

# A slot's namespace: the service ports come in, TCP and DNS go out, everything else is
# dropped. These rules do not depend on the host's firewall.
slot_rules() { # i
  local host slot
  host=$(host_address "$1")
  slot=$(slot_address "$1")
  cat <<EOF
table inet rsh_slot {
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    iifname "up0" ip daddr $slot tcp dport { $PORTS } dnat ip to $GUEST_ADDRESS
    iifname "tap0" ip saddr $GUEST_ADDRESS ip daddr { $GATEWAY, $slot } udp dport 53 dnat ip to $host
    iifname "tap0" ip saddr $GUEST_ADDRESS ip daddr { $GATEWAY, $slot } tcp dport 53 dnat ip to $host
  }
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    oifname "tap0" snat ip to $GATEWAY
    oifname "up0" ip saddr $GUEST_ADDRESS snat ip to $slot
  }
  chain input {
    type filter hook input priority filter; policy drop;
  }
  chain output {
    type filter hook output priority filter; policy drop;
  }
  chain forward {
    type filter hook forward priority filter; policy drop;
    ct state invalid drop
    iifname "tap0" oifname "up0" ip saddr $GUEST_ADDRESS ct state established,related accept
$([ -z "$RELAYS" ] || echo "    iifname \"tap0\" ip daddr { $RELAYS } drop")
    iifname "tap0" oifname "up0" ip saddr $GUEST_ADDRESS meta l4proto tcp ct state new jump guest_new
    iifname "tap0" oifname "up0" ip saddr $GUEST_ADDRESS udp dport 53 ct state new jump guest_new
    iifname "up0" oifname "tap0" ip daddr $GUEST_ADDRESS ct state established,related accept
    iifname "up0" oifname "tap0" ip daddr $GUEST_ADDRESS tcp dport { $PORTS } ct status dnat accept
  }
  chain guest_new {
$([ "$MAX_CONNECTIONS" = 0 ] || echo "    ct count over $MAX_CONNECTIONS drop")
    accept
  }
}
EOF
}

# ------------------------------------------------------------------ up and down

in_slot() { local ns=$PREFIX$1; shift; ip netns exec "$ns" "$@"; }
netns_exists() { [ -e "/run/netns/$1" ]; }

add_routing_rules() { # i
  local veth=$PREFIX$1 source
  del_routing_rules "$veth"
  # Replies of relayed connections from another machine are the only thing routed onwards.
  for source in ${RELAYS//,/ }; do
    ip -4 rule add pref "$PREF_RELAY" iif "$veth" to "$source" lookup main
  done
  # Local delivery (what the redirect makes of everything) comes before this rule.
  ip -4 rule add pref "$PREF_DENY" iif "$veth" unreachable
}

del_routing_rules() { # veth
  local pref
  for pref in "$PREF_RELAY" "$PREF_DENY"; do
    while ip -4 rule del pref "$pref" iif "$1" 2>/dev/null; do :; done
  done
}

setup_slot() { # i
  local i=$1 ns=$PREFIX$1 veth=$PREFIX$1 host slot
  host=$(host_address "$i")
  slot=$(slot_address "$i")
  ip netns add "$ns"
  # IPv6 off before any interface exists, so that none ever gets an address.
  in_slot "$i" sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1 \
    net.ipv4.ip_forward=1 net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.default.send_redirects=0
  # Rules first: nothing is up before they hold.
  slot_rules "$i" | in_slot "$i" nft -f -
  add_routing_rules "$i"
  in_slot "$i" ip tuntap add dev tap0 mode tap user "$TAP_UID" group "$TAP_GID"
  ip link add "$veth" type veth peer name up0 netns "$ns"
  sysctl -qw "net.ipv6.conf.$veth.disable_ipv6=1" "net.ipv4.conf.$veth.send_redirects=0"
  ip addr add "$host/30" dev "$veth"
  in_slot "$i" ip addr add "$slot/30" dev up0
  in_slot "$i" ip addr add "$GATEWAY/$GUEST_PREFIX" dev tap0
  in_slot "$i" ip link set lo up
  in_slot "$i" ip link set up0 up
  in_slot "$i" ip link set tap0 up
  ip link set "$veth" up
  in_slot "$i" ip route add default via "$host"
}

cmd_down() {
  local i name
  for ((i = 0; i < MAX_SLOTS; i++)); do
    name=$PREFIX$i
    # The link first: it cuts the slot off even if a process still holds the namespace.
    if ip link show dev "$name" >/dev/null 2>&1; then ip link del "$name" || true; fi
    if netns_exists "$name"; then ip netns del "$name" || true; fi
    del_routing_rules "$name"
  done
  # The rules last, once no link is left for them to guard.
  if nft list table inet "$TABLE" >/dev/null 2>&1; then nft delete table inet "$TABLE"; fi
}

anything_left() {
  local i
  for ((i = 0; i < MAX_SLOTS; i++)); do
    netns_exists "$PREFIX$i" && return 0
    ip link show dev "$PREFIX$i" >/dev/null 2>&1 && return 0
  done
  nft list table inet "$TABLE" >/dev/null 2>&1
}

cmd_up() {
  local i
  if anything_left; then
    if cmd_check >/dev/null 2>&1; then
      echo "twin-net: already up"
      return 0
    fi
    echo "twin-net: removing what an earlier run left"
    cmd_down
  fi
  UP_DONE=
  trap 'if [ -z "$UP_DONE" ]; then echo "twin-net: failed, taking everything down" >&2; set +e; cmd_down; fi' EXIT
  trap 'exit 1' INT TERM HUP
  # The host's rules hold before the first link exists.
  host_rules | nft -f -
  # Another machine reaches the twins by routing through this one.
  [ -z "$RELAYS" ] || sysctl -qw net.ipv4.ip_forward=1
  for ((i = 0; i < SLOTS; i++)); do setup_slot "$i"; done
  UP_DONE=1
  echo "twin-net: $SLOTS slot(s) up"
}

cmd_reload() {
  local i
  host_rules | nft -f -
  for ((i = 0; i < SLOTS; i++)); do
    if netns_exists "$PREFIX$i"; then add_routing_rules "$i"; fi
  done
}

# ------------------------------------------------------------------ check

FAILED=0
fail() { echo "FAIL $*"; FAILED=1; }
same() { # what expected actual
  [ "$2" = "$3" ] && return 0
  fail "$1"
  diff <(printf '%s\n' "$2") <(printf '%s\n' "$3") | sed 's/^/     /' | head -20
}

cmd_check() {
  local i ns veth host slot links address scratch expected actual found source
  FAILED=0
  # Every test runs, whatever the ones before it found.
  set +e
  # What the rules should read as once loaded: load them into a namespace of their own.
  scratch=$PREFIX-check-$$
  ip netns add "$scratch" || { set -e; fail "cannot make the namespace $scratch"; return 1; }

  host_rules | ip netns exec "$scratch" nft -f -
  expected=$(ip netns exec "$scratch" nft -s list table inet "$TABLE")
  if actual=$(nft -s list table inet "$TABLE" 2>/dev/null); then
    same "host: table inet $TABLE is not what was loaded" "$expected" "$actual"
  else
    fail "host: table inet $TABLE is missing (no drop holds)"
  fi

  for ((i = 0; i < SLOTS; i++)); do
    ns=$PREFIX$i veth=$PREFIX$i
    host=$(host_address "$i")
    slot=$(slot_address "$i")
    if ! netns_exists "$ns"; then
      fail "slot $i: no namespace $ns"
      continue
    fi
    links=$(in_slot "$i" ip -o link show | awk -F': ' '{sub(/@.*/, "", $2); print $2}' | sort | tr '\n' ' ')
    same "slot $i: interfaces" "lo tap0 up0 " "$links"
    # The tap's own data: the link has a "group" of its own too.
    address=$(in_slot "$i" ip -d -j link show dev tap0 2>/dev/null)
    address=${address#*'"info_data":'}
    [[ $address == *'"type":"tap"'* ]] || fail "slot $i: tap0 is not a tap"
    [[ $address =~ \"user\":\"?([^\",}]+) ]] && found=${BASH_REMATCH[1]} || found=
    [ "$found" = "$TAP_UID" ] || [ "$found" = "$(id -nu "$TAP_UID" 2>/dev/null)" ] || fail "slot $i: tap0 is not owned by uid $TAP_UID"
    [[ $address =~ \"group\":\"?([^\",}]+) ]] && found=${BASH_REMATCH[1]} || found=
    [ "$found" = "$TAP_GID" ] || [ "$found" = "$(getent group "$TAP_GID" | cut -d: -f1)" ] || fail "slot $i: tap0 is not owned by gid $TAP_GID"
    same "slot $i: address of tap0" "$GATEWAY/$GUEST_PREFIX" "$(in_slot "$i" ip -4 -o addr show dev tap0 | awk '{print $4}')"
    same "slot $i: address of up0" "$slot/30" "$(in_slot "$i" ip -4 -o addr show dev up0 | awk '{print $4}')"
    same "slot $i: default route" "default via $host dev up0" "$(trim "$(in_slot "$i" ip -4 route show default)")"
    [ -z "$(in_slot "$i" ip -6 addr show)" ] || fail "slot $i: has an IPv6 address"
    [ "$(in_slot "$i" sysctl -n net.ipv6.conf.all.disable_ipv6)" = 1 ] || fail "slot $i: IPv6 is on"

    ip netns exec "$scratch" nft flush ruleset
    slot_rules "$i" | ip netns exec "$scratch" nft -f -
    expected=$(ip netns exec "$scratch" nft -s list ruleset)
    actual=$(in_slot "$i" nft -s list ruleset)
    same "slot $i: rules of the namespace" "$expected" "$actual"

    if ! ip link show dev "$veth" >/dev/null 2>&1; then
      fail "slot $i: no host link $veth"
      continue
    fi
    [[ $(ip -o link show dev "$veth") == *'UP'*'LOWER_UP'* ]] || fail "slot $i: host link $veth is down"
    same "slot $i: address of $veth" "$host/30" "$(ip -4 -o addr show dev "$veth" | awk '{print $4}')"
    [ -z "$(ip -6 -o addr show dev "$veth")" ] || fail "slot $i: $veth has an IPv6 address"
    [[ $(ip -4 rule show pref "$PREF_DENY") =~ iif\ $veth\ .*unreachable ]] || fail "slot $i: no routing rule refusing to forward from $veth"
    expected=0
    for source in ${RELAYS//,/ }; do expected=$((expected + 1)); done
    found=$(ip -4 rule show pref "$PREF_RELAY" | grep -c "iif $veth " || true)
    same "slot $i: routing rules towards the relay sources" "$expected" "$found"
  done

  # A slot beyond SLOTS (the configuration was lowered) is not one this check vouches for.
  for ((i = SLOTS; i < MAX_SLOTS; i++)); do
    if netns_exists "$PREFIX$i" || ip link show dev "$PREFIX$i" >/dev/null 2>&1; then
      fail "slot $i exists, but SLOTS is $SLOTS"
    fi
  done

  # Not a failure: with nothing listening, a twin reaches nothing at all.
  if [ -z "$(ss -Hltn "sport = :$FAKENET_TCP_PORT" 2>/dev/null)" ]; then
    echo "note: nothing listens on tcp/$FAKENET_TCP_PORT (the fake internet): twins reach nothing"
  fi
  if [ -z "$(ss -Hlun "sport = :$FAKENET_DNS_PORT" 2>/dev/null)" ]; then
    echo "note: nothing listens on udp/$FAKENET_DNS_PORT (the fake internet's DNS)"
  fi
  ip netns del "$scratch"
  set -e
  [ "$FAILED" != 0 ] || echo "ok: $SLOTS slot(s), rules in place, nothing is forwarded from a twin"
  return "$FAILED"
}

cmd_slots() {
  local i
  echo "slots:"
  for ((i = 0; i < SLOTS; i++)); do
    echo "  - { netns: /run/netns/$PREFIX$i, tap: tap0, address: $(slot_address "$i") }"
  done
}

# ------------------------------------------------------------------ main

if [ "${1:-}" = -c ]; then
  CONFIG=${2:?-c needs a file}
  shift 2
fi
cmd=${1:-}
case $cmd in
  up | down | check | reload | slots) ;;
  *) die "usage: twin-net.sh [-c CONFIG] up|down|check|reload|slots" ;;
esac
load_config
if [ "$cmd" != slots ]; then
  [ "$(id -u)" = 0 ] || die "run as root"
  for tool in ip nft sysctl ss flock awk diff; do
    command -v "$tool" >/dev/null || die "missing tool: $tool"
  done
  # One run at a time for these slots (the unit, the periodic check, an operator).
  exec 9>"/run/twin-net-$PREFIX.lock"
  flock -w 60 9 || die "another run holds the lock"
fi
"cmd_$cmd"
