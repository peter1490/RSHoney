#!/usr/bin/env bash
# The network slots of the Firecracker twins (README.md beside this file).
#
#   twin-net.sh [-c CONFIG] up       make every slot; anything that fails takes all of it down
#   twin-net.sh [-c CONFIG] down     remove every slot and every rule; needs no usable CONFIG
#   twin-net.sh [-c CONFIG] check    prove that what `up` makes is there and unchanged; host
#                                    rules that are gone are restored as `reload` does
#   twin-net.sh [-c CONFIG] reload   load the host's rules again; if they were gone, cut the
#                                    slots, forget every connection, then join them again
#   twin-net.sh [-c CONFIG] slots    the `slots:` list of the twin driver's configuration
#
# `up`, `check` and `reload` end in `down` when the configuration cannot be used.
#
# Slot i is the network namespace <PREFIX><i>: the guest's tap, a veth to the host, and rules
# in both places. Run as root in the network namespace that is the twin host's.
set -euo pipefail
export LC_ALL=C
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 027

CONFIG=${RSH_TWIN_NET_CONF:-/etc/rsh/twin-net.conf}
MAX_SLOTS=64
DEFAULT_PREFIX=rshtw
DEFAULT_RANGE=10.99.0.0/16
# What `up` made, for `down`: one directory per network namespace.
STATE_ROOT=/run/rsh-twin-net
# The routing rules that keep everything a twin sends from being forwarded. Preference 0,
# after the `local` table: whatever is added later, with or without a preference, comes
# after them, and `ip rule flush` keeps them. `check` refuses a rule that is before them.
PREF=0
# The route that swallows what this machine still sends to a slot while the slots are cut.
# The last of its prefix, so that it replaces nobody's route.
HOLD_METRIC=4278198272
# How long a twin's connection stays tracked once closed, half-open or an unanswered or
# answered datagram (seconds), and how long an idle open one does.
CLOSED_SECONDS=10
IDLE_SECONDS=3600
# The connection tracking timeouts of a slot's namespace.
SLOT_TIMEOUTS="tcp_timeout_syn_sent=$CLOSED_SECONDS tcp_timeout_syn_recv=$CLOSED_SECONDS
  tcp_timeout_established=$IDLE_SECONDS tcp_timeout_fin_wait=$CLOSED_SECONDS
  tcp_timeout_close_wait=$CLOSED_SECONDS tcp_timeout_last_ack=$CLOSED_SECONDS
  tcp_timeout_time_wait=$CLOSED_SECONDS tcp_timeout_close=$CLOSED_SECONDS
  udp_timeout=$CLOSED_SECONDS udp_timeout_stream=$CLOSED_SECONDS"

die() { echo "twin-net: $*" >&2; exit 1; }

# ------------------------------------------------------------------ configuration

SLOTS=4
PREFIX=$DEFAULT_PREFIX
RANGE=$DEFAULT_RANGE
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
NEW_CONNECTIONS_PER_SECOND=50
NEW_CONNECTIONS_BURST=1000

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
        FAKENET_TCP_PORT | FAKENET_DNS_PORT | RELAY_SOURCES | MAX_CONNECTIONS | NEW_CONNECTIONS_PER_SECOND | \
        NEW_CONNECTIONS_BURST) printf -v "$key" '%s' "$value" ;;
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
  # Slot i's user is TAP_UID + i. 65534 is nobody, 65535 and 4294967295 mean "no user".
  local last=$((TAP_UID + SLOTS - 1))
  ((last <= 4294967294 && (last < 65534 || TAP_UID > 65535))) ||
    die "TAP_UID: the $SLOTS slot(s) need the users $TAP_UID to $last, which leaves the usable ones"
  number FAKENET_TCP_PORT "$FAKENET_TCP_PORT" 1 65535
  number FAKENET_DNS_PORT "$FAKENET_DNS_PORT" 1 65535
  number MAX_CONNECTIONS "$MAX_CONNECTIONS" 0 1000000
  number NEW_CONNECTIONS_PER_SECOND "$NEW_CONNECTIONS_PER_SECOND" 1 100000
  number NEW_CONNECTIONS_BURST "$NEW_CONNECTIONS_BURST" 1 100000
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
# Each slot's machine runs as a user of its own: one that is taken over reaches no other.
slot_uid() { echo $((TAP_UID + $1)); }

# ------------------------------------------------------------------ rules

# The host: what a slot sends goes to the fake internet's listeners or nowhere. A drop here
# holds whatever the host's other tables accept; `accept` only ends this table's say. A
# packet is never accepted for belonging to a connection alone: which side opened it
# (`ct direction`) is always asked, because it may date from a time without these rules.
host_rules() {
  local from_relays="" to_relays=""
  if [ -n "$RELAYS" ]; then
    from_relays="    iifname \"$PREFIX*\" ip daddr { $RELAYS } tcp sport { $PORTS } ct direction reply ct state established accept
    iifname \"$PREFIX*\" ip daddr { $RELAYS } meta l4proto icmp ct state related accept"
    to_relays="    oifname \"$PREFIX*\" ip saddr { $RELAYS } tcp dport { $PORTS } ct direction original accept
    oifname \"$PREFIX*\" ip saddr { $RELAYS } meta l4proto icmp ct state related accept"
  fi
  cat <<EOF
table inet $TABLE
delete table inet $TABLE
table inet $TABLE {
  counter redirected { }
  counter input_dropped { }
  counter forward_dropped { }
  # Every state is given, so that the listing does not depend on a namespace's defaults.
  ct timeout twin_tcp {
    protocol tcp
    l3proto ip
    policy = { syn_sent : $CLOSED_SECONDS, syn_recv : $CLOSED_SECONDS, established : $IDLE_SECONDS, fin_wait : $CLOSED_SECONDS, close_wait : $CLOSED_SECONDS, last_ack : $CLOSED_SECONDS, time_wait : $CLOSED_SECONDS, close : $CLOSED_SECONDS, retrans : $CLOSED_SECONDS, unack : $CLOSED_SECONDS }
  }
  ct timeout twin_udp {
    protocol udp
    l3proto ip
    policy = { unreplied : $CLOSED_SECONDS, replied : $CLOSED_SECONDS }
  }
  chain shorten {
    type filter hook prerouting priority mangle; policy accept;
    iifname "$PREFIX*" meta l4proto tcp ct state new ct timeout set "twin_tcp"
    iifname "$PREFIX*" meta l4proto udp ct state new ct timeout set "twin_udp"
  }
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
    # Replies to what this machine opened to a twin's service port.
    tcp sport { $PORTS } ct direction reply ct state established accept
    meta l4proto icmp ct state related accept
    # All a twin opens ends at the listeners. TCP aimed at the listener needs no redirect
    # (and then has no NAT to show): it is accepted like every other port.
    ip saddr $RANGE tcp dport $FAKENET_TCP_PORT ct direction original accept
    ip saddr $RANGE udp dport $FAKENET_DNS_PORT ct direction original ct status dnat accept
    counter name "input_dropped" drop
  }
  chain forward {
    type filter hook forward priority filter - 10; policy accept;
    iifname "$PREFIX*" oifname "$PREFIX*" counter name "forward_dropped" drop
$from_relays
    iifname "$PREFIX*" counter name "forward_dropped" drop
$to_relays
    oifname "$PREFIX*" counter name "forward_dropped" drop
  }
}
EOF
}

# A slot's namespace: the service ports come in, TCP and DNS go out, everything else is
# dropped. These rules do not depend on the host's firewall.
slot_rules() { # i
  local host slot count="" relays=""
  host=$(host_address "$1")
  slot=$(slot_address "$1")
  [ "$MAX_CONNECTIONS" = 0 ] || count="    ct count over $MAX_CONNECTIONS drop"
  [ -z "$RELAYS" ] || relays="    iifname \"tap0\" ip daddr { $RELAYS } ct direction original drop"
  cat <<EOF
table arp rsh_slot_arp {
  chain input {
    type filter hook input priority filter; policy accept;
    # The guest asking for its gateway, or answering it, and nothing else: the namespace
    # answers for no other address and learns no other neighbour.
    iifname "tap0" arp saddr ip $GUEST_ADDRESS arp daddr ip $GATEWAY accept
    iifname "tap0" drop
  }
}
table inet rsh_slot {
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    iifname "up0" ip daddr $slot tcp dport { $PORTS } dnat ip to $GUEST_ADDRESS
    iifname "tap0" ip saddr $GUEST_ADDRESS ip daddr { $GATEWAY, $slot } udp dport 53 dnat ip to $host
    iifname "tap0" ip saddr $GUEST_ADDRESS ip daddr $GATEWAY tcp dport 53 dnat ip to $host
    # The slot's own address answers like any other.
    iifname "tap0" ip saddr $GUEST_ADDRESS ip daddr $slot meta l4proto tcp dnat ip to $host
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
    # A twin opens nothing towards the machines that may reach it.
$relays
    # From the guest: what it opened, the replies of its service ports, ICMP errors.
    iifname "tap0" oifname "up0" ip saddr $GUEST_ADDRESS meta l4proto tcp ct direction original ct state new jump guest_new
    iifname "tap0" oifname "up0" ip saddr $GUEST_ADDRESS meta l4proto tcp ct direction original ct state established accept
    iifname "tap0" oifname "up0" ip saddr $GUEST_ADDRESS udp dport 53 ct direction original ct state new jump guest_new
    iifname "tap0" oifname "up0" ip saddr $GUEST_ADDRESS udp dport 53 ct direction original ct state established accept
    iifname "tap0" oifname "up0" ip saddr $GUEST_ADDRESS tcp sport { $PORTS } ct status dnat ct direction reply accept
    iifname "tap0" oifname "up0" ip saddr $GUEST_ADDRESS meta l4proto icmp ct state related accept
    # To the guest: the answers to what it opened, and the service ports.
    iifname "up0" oifname "tap0" ip daddr $GUEST_ADDRESS ct direction reply ct state established,related accept
    iifname "up0" oifname "tap0" ip daddr $GUEST_ADDRESS tcp dport { $PORTS } ct status dnat accept
    iifname "up0" oifname "tap0" ip daddr $GUEST_ADDRESS meta l4proto icmp ct state related accept
  }
  chain guest_new {
$count
    limit rate over $NEW_CONNECTIONS_PER_SECOND/second burst $NEW_CONNECTIONS_BURST packets drop
    accept
  }
}
EOF
}

# ------------------------------------------------------------------ what `up` recorded

recorded_prefixes() {
  local file name
  for file in "$STATE"/*.slots; do
    [ -e "$file" ] || continue
    name=${file##*/}
    name=${name%.slots}
    [[ $name =~ ^[a-z][a-z0-9]{2,11}$ ]] && echo "$name"
  done
  return 0
}

recorded() { sed -n "s|^$2=||p" "$STATE/$1.slots" 2>/dev/null || true; } # prefix key

write_record() {
  (
    umask 077
    printf 'RANGE=%s\nSLOTS=%s\n' "$RANGE" "$SLOTS" >"$STATE/$PREFIX.new"
    mv -f "$STATE/$PREFIX.new" "$STATE/$PREFIX.slots"
  )
}

matches_record() {
  [ "$(recorded_prefixes)" = "$PREFIX" ] && [ "$(recorded "$PREFIX" RANGE)" = "$RANGE" ] &&
    [ "$(recorded "$PREFIX" SLOTS)" = "$SLOTS" ]
}

# ------------------------------------------------------------------ up and down

in_slot() { local ns=$PREFIX$1; shift; ip netns exec "$ns" "$@"; }
netns_exists() { [ -e "/run/netns/$1" ]; }
link_exists() { ip link show dev "$1" >/dev/null 2>&1; }

# The routing rules as listed. (Read whole, then searched: `grep -q` at the end of a pipe
# can fail it under pipefail.)
has_refusal() { # veth
  grep -qE "^$PREF:.* iif $1( \[detached\])? unreachable" <<<"$(ip -4 rule show)"
}

routing_rules_right() { # veth
  local rules source count=0
  rules=$(ip -4 rule show)
  for source in ${RELAYS//,/ }; do
    grep -qE "^$PREF:.* to ${source%/32} iif $1( \[detached\])? lookup main" <<<"$rules" || return 1
    count=$((count + 1))
  done
  has_refusal "$1" && [ "$(grep -cE "iif $1( \[detached\])? lookup main" <<<"$rules")" = "$count" ]
}

add_routing_rules() { # i
  local veth=$PREFIX$1 source
  # Left alone when they are there: added again, they would come after rules added since.
  routing_rules_right "$veth" && return 0
  del_routing_rules "$veth"
  # Replies of relayed connections from another machine are the only thing routed onwards.
  for source in ${RELAYS//,/ }; do
    ip -4 rule add pref "$PREF" iif "$veth" to "$source" lookup main
  done
  # Local delivery (what the redirect makes of everything) comes before this rule.
  ip -4 rule add pref "$PREF" iif "$veth" unreachable
}

del_routing_rules() { # veth
  while ip -4 rule del pref "$PREF" iif "$1" 2>/dev/null; do :; done
}

# Routing rules evaluated before the twins' refusal that could match what a slot sends.
# Only those of preference 0 can be, and only the ones that were there first.
earlier_rules() {
  local rules last line rule bits range
  range=$(ip_number "$RANGE_BASE.0.0")
  rules=$(ip -4 rule show | grep "^$PREF:" || true)
  last=$(grep -nE "iif ${PREFIX}[0-9]+( \[detached\])? unreachable" <<<"$rules" | tail -n 1 | cut -d: -f1 || true)
  [ -z "$last" ] || rules=$(head -n "$last" <<<"$rules")
  while read -r line; do
    [ -n "$line" ] || continue
    rule=$(trim "${line#*:}")
    [ "$rule" != "from all lookup local" ] || continue
    # The twins' own.
    [[ ! $rule =~ ^from\ all\ iif\ ${PREFIX}[0-9]+(\ \[detached\])?\ unreachable$ ]] || continue
    if [[ $rule =~ ^from\ all\ to\ ([0-9./]+)\ iif\ ${PREFIX}[0-9]+(\ \[detached\])?\ lookup\ main$ ]]; then
      [[ ",${RELAYS//\/32/}," != *",${BASH_REMATCH[1]},"* ]] || continue
    fi
    if [[ $rule != not\ * ]]; then
      # It forwards nothing, or names another link or a source outside the slots.
      [[ $rule == *" unreachable" || $rule == *" prohibit" || $rule == *" blackhole" ]] && continue
      if [[ $rule =~ \ iif\ ([^ ]+) ]]; then
        [[ ${BASH_REMATCH[1]} == "$PREFIX"* ]] || continue
      fi
      if [[ $rule =~ ^from\ ([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)(/([0-9]+))?(\ |$) ]]; then
        bits=${BASH_REMATCH[3]:-32}
        ((bits <= 16)) || bits=16
        (((($(ip_number "${BASH_REMATCH[1]}") ^ range) >> (32 - bits)) == 0)) || continue
      fi
    fi
    echo "$line"
  done <<<"$rules"
}

setup_slot() { # i
  local i=$1 ns=$PREFIX$1 veth=$PREFIX$1 host slot name
  local timeouts=()
  host=$(host_address "$i")
  slot=$(slot_address "$i")
  ip netns add "$ns"
  # IPv6 off before any interface exists, so that none ever gets an address.
  in_slot "$i" sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1 \
    net.ipv4.ip_forward=1 net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.default.send_redirects=0 \
    net.ipv4.conf.all.arp_announce=2
  # Rules first: nothing is up before they hold.
  slot_rules "$i" | in_slot "$i" nft -f -
  for name in $SLOT_TIMEOUTS; do timeouts+=("net.netfilter.nf_conntrack_$name"); done
  in_slot "$i" sysctl -qw "${timeouts[@]}"
  add_routing_rules "$i"
  in_slot "$i" ip tuntap add dev tap0 mode tap user "$(slot_uid "$i")" group "$TAP_GID"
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

# This machine's sockets to the slots, then what connection tracking holds of them.
forget_connections() { # range
  local direction state states=()
  for state in established syn-sent syn-recv fin-wait-1 fin-wait-2 close-wait last-ack closing; do
    states+=(state "$state")
  done
  ss -Ktn "${states[@]}" dst "$1" >/dev/null 2>&1
  [ -z "$(ss -Htn "${states[@]}" dst "$1")" ] || return 1
  for direction in -s -d; do
    # (conntrack exits 1 when there was nothing to delete)
    conntrack -D "$direction" "$1" >/dev/null 2>&1
    [ -z "$(conntrack -L "$direction" "$1" 2>/dev/null)" ] || return 1
  done
}

# Cuts every slot, loads the host's rules, forgets every connection, joins the slots again:
# a connection opened while a rule was missing must not go on. Twins survive.
restore() {
  local i
  # What this machine still sends to a cut slot must not take the default route.
  ip -4 route replace blackhole "$RANGE" metric "$HOLD_METRIC" || return 1
  for ((i = 0; i < SLOTS; i++)); do ip link set "$PREFIX$i" down || return 1; done
  host_rules | nft -f - || return 1
  [ -z "$RELAYS" ] || sysctl -qw net.ipv4.ip_forward=1 || return 1
  for ((i = 0; i < SLOTS; i++)); do add_routing_rules "$i" || return 1; done
  forget_connections "$RANGE" || return 1
  for ((i = 0; i < SLOTS; i++)); do
    in_slot "$i" conntrack -F >/dev/null 2>&1 || return 1
    ip link set "$PREFIX$i" up || return 1
  done
  ip -4 route del blackhole "$RANGE" metric "$HOLD_METRIC"
}

# Needs no usable configuration: what `up` recorded, else the default prefix and every table
# of ours that is loaded. Links go first: that cuts a slot off whatever else fails.
cmd_down() {
  local -
  set +e
  if ! command -v ip >/dev/null || ! command -v nft >/dev/null; then
    echo "twin-net: down: needs ip and nft" >&2
    return 1
  fi
  local known prefixes prefix name range ranges i had_link ours="" left=0
  known=$(recorded_prefixes | tr '\n' ' ')
  [ -z "$known" ] || ours=1
  prefixes=$known
  [ -z "$CONFIGURED" ] || prefixes+=" $PREFIX"
  if [ -z "$known" ]; then
    prefixes+=" $DEFAULT_PREFIX $(nft list tables 2>/dev/null | sed -n 's/^table inet rsh_slots_\([a-z][a-z0-9]*\)$/\1/p')"
  fi
  prefixes=$(for name in $prefixes; do echo "$name"; done | sort -u)
  ranges=$(for name in $known; do recorded "$name" RANGE; done)
  [ -n "$ranges" ] || ranges=$RANGE

  for prefix in $prefixes; do
    for ((i = 0; i < MAX_SLOTS; i++)); do
      name=$prefix$i
      had_link=""
      if link_exists "$name"; then
        had_link=1 ours=1
        ip link del "$name"
      fi
      # A namespace's name is the whole machine's, not this network's: remove only one that
      # is known to be ours.
      if netns_exists "$name" && { [ -n "$had_link" ] || [[ " $known " == *" $prefix "* ]] ||
        { [ -n "$CONFIGURED" ] && [ "$prefix" = "$PREFIX" ]; }; }; then
        ip netns del "$name"
      fi
      del_routing_rules "$name"
      link_exists "$name" && left=1
    done
  done
  for range in $ranges; do
    [ -n "$ours" ] && [[ $range =~ ^[0-9]+\.[0-9]+\.0\.0/16$ ]] || continue
    ip -4 route del blackhole "$range" metric "$HOLD_METRIC" 2>/dev/null
    command -v conntrack >/dev/null && forget_connections "$range"
  done
  # The rules last, once no link is left for them to guard.
  if [ "$left" = 0 ]; then
    for prefix in $prefixes; do
      if nft list table inet "rsh_slots_$prefix" >/dev/null 2>&1; then
        nft delete table inet "rsh_slots_$prefix" || left=1
      fi
    done
  fi
  if [ "$left" = 0 ]; then
    rm -f "$STATE"/*.slots "$STATE"/*.new
  else
    echo "twin-net: down: something is left" >&2
  fi
  return "$left"
}

anything_left() {
  local i
  [ -z "$(recorded_prefixes)" ] || return 0
  for ((i = 0; i < MAX_SLOTS; i++)); do
    netns_exists "$PREFIX$i" && return 0
    link_exists "$PREFIX$i" && return 0
  done
  nft list table inet "$TABLE" >/dev/null 2>&1
}

cmd_up() {
  local i earlier
  earlier=$(earlier_rules)
  if [ -n "$earlier" ]; then
    echo "twin-net: routing rules come before the twins' deny and can match their traffic:" >&2
    printf '     %s\n' "$earlier" >&2
    cmd_down
    exit 1
  fi
  if anything_left; then
    if matches_record && cmd_check >/dev/null; then
      echo "twin-net: already up"
      return 0
    fi
    echo "twin-net: removing what an earlier run left"
    cmd_down
  fi
  UP_DONE=
  trap 'if [ -z "$UP_DONE" ]; then echo "twin-net: failed, taking everything down" >&2; set +e; cmd_down; fi' EXIT
  trap 'exit 1' INT TERM HUP
  # What `down` will need, before the first link exists.
  write_record
  # The host's rules hold before the first link exists.
  host_rules | nft -f -
  # Another machine reaches the twins by routing through this one.
  [ -z "$RELAYS" ] || sysctl -qw net.ipv4.ip_forward=1
  for ((i = 0; i < SLOTS; i++)); do setup_slot "$i"; done
  UP_DONE=1
  echo "twin-net: $SLOTS slot(s) up"
}

cmd_reload() {
  if ! matches_record; then
    echo "twin-net: reload: nothing is up as this configuration says: taking every slot down" >&2
    cmd_down
    exit 1
  fi
  RELOADED=
  trap 'if [ -z "$RELOADED" ]; then echo "twin-net: reload failed, taking everything down" >&2; set +e; cmd_down; fi' EXIT
  trap 'exit 1' INT TERM HUP
  cmd_check || exit 1
  RELOADED=1
}

# ------------------------------------------------------------------ check

FAILED=0
fail() { echo "FAIL $*"; FAILED=1; }
same() { # what expected actual
  [ "$2" = "$3" ] && return 0
  fail "$1"
  diff <(printf '%s\n' "$2") <(printf '%s\n' "$3") | sed 's/^/     /' | head -20
}

# Prints the rules on stdin as nft lists them once loaded, in a namespace of their own.
render() {
  ip netns exec "$SCRATCH" nft flush ruleset &&
    ip netns exec "$SCRATCH" nft -f - &&
    ip netns exec "$SCRATCH" nft -s list ruleset
}

host_table_right() {
  local actual
  actual=$(nft -s list table inet "$TABLE" 2>/dev/null) && [ "$HOST_LISTING" = "$actual" ]
}

# Reads only: the interfaces, rules and settings of what `up` made.
verify() {
  local i ns veth host slot links address expected actual found name
  FAILED=0
  if actual=$(nft -s list table inet "$TABLE" 2>/dev/null); then
    same "host: table inet $TABLE is not what was loaded" "$HOST_LISTING" "$actual"
  else
    fail "host: table inet $TABLE is missing (no drop holds)"
  fi
  found=$(earlier_rules)
  [ -z "$found" ] || fail "routing rules come before the twins' deny and can match their traffic: $found"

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
    name=$(slot_uid "$i")
    [ "$found" = "$name" ] || [ "$found" = "$(id -nu "$name" 2>/dev/null)" ] || fail "slot $i: tap0 is not owned by uid $name"
    [[ $address =~ \"group\":\"?([^\",}]+) ]] && found=${BASH_REMATCH[1]} || found=
    [ "$found" = "$TAP_GID" ] || [ "$found" = "$(getent group "$TAP_GID" | cut -d: -f1)" ] || fail "slot $i: tap0 is not owned by gid $TAP_GID"
    same "slot $i: address of tap0" "$GATEWAY/$GUEST_PREFIX" "$(in_slot "$i" ip -4 -o addr show dev tap0 | awk '{print $4}')"
    same "slot $i: address of up0" "$slot/30" "$(in_slot "$i" ip -4 -o addr show dev up0 | awk '{print $4}')"
    same "slot $i: default route" "default via $host dev up0" "$(trim "$(in_slot "$i" ip -4 route show default)")"
    [ -z "$(in_slot "$i" ip -6 addr show)" ] || fail "slot $i: has an IPv6 address"
    [ "$(in_slot "$i" sysctl -n net.ipv6.conf.all.disable_ipv6)" = 1 ] || fail "slot $i: IPv6 is on"
    for name in $SLOT_TIMEOUTS; do
      same "slot $i: nf_conntrack_${name%=*}" "${name#*=}" "$(in_slot "$i" sysctl -n "net.netfilter.nf_conntrack_${name%=*}")"
    done

    expected=$(slot_rules "$i" | render)
    actual=$(in_slot "$i" nft -s list ruleset)
    same "slot $i: rules of the namespace" "$expected" "$actual"

    if ! link_exists "$veth"; then
      fail "slot $i: no host link $veth"
      continue
    fi
    [[ $(ip -o link show dev "$veth") == *'UP'*'LOWER_UP'* ]] || fail "slot $i: host link $veth is down"
    same "slot $i: address of $veth" "$host/30" "$(ip -4 -o addr show dev "$veth" | awk '{print $4}')"
    [ -z "$(ip -6 -o addr show dev "$veth")" ] || fail "slot $i: $veth has an IPv6 address"
    has_refusal "$veth" || fail "slot $i: no routing rule refusing to forward from $veth"
    routing_rules_right "$veth" || fail "slot $i: the routing rules of $veth are not as made"
  done

  # A slot beyond SLOTS is not one this check vouches for.
  for ((i = SLOTS; i < MAX_SLOTS; i++)); do
    if netns_exists "$PREFIX$i" || link_exists "$PREFIX$i"; then
      fail "slot $i exists, but SLOTS is $SLOTS"
    fi
  done

  warnings
  return "$FAILED"
}

# Not failures.
warnings() {
  local max bound
  # What the slots can make this machine track at once: open, burst, and recently closed.
  bound=$((SLOTS * (MAX_CONNECTIONS + NEW_CONNECTIONS_BURST + NEW_CONNECTIONS_PER_SECOND * CLOSED_SECONDS)))
  max=$(sysctl -n net.netfilter.nf_conntrack_max 2>/dev/null || echo 0)
  if ((MAX_CONNECTIONS == 0)); then
    echo "warning: MAX_CONNECTIONS=0: the open connections of a twin are not bounded"
  elif ((2 * bound > max)); then
    echo "warning: net.netfilter.nf_conntrack_max is $max and $SLOTS slot(s) may track $bound connections:" \
      "raise it to $((2 * bound)) or lower the limits"
  fi
  # With nothing listening, a twin reaches nothing at all.
  if [ -z "$(ss -Hltn "sport = :$FAKENET_TCP_PORT" 2>/dev/null)" ]; then
    echo "note: nothing listens on tcp/$FAKENET_TCP_PORT (the fake internet): twins reach nothing"
  fi
  if [ -z "$(ss -Hlun "sport = :$FAKENET_DNS_PORT" 2>/dev/null)" ]; then
    echo "note: nothing listens on udp/$FAKENET_DNS_PORT (the fake internet's DNS)"
  fi
}

cmd_check() {
  local -
  set +e
  local status
  if ! matches_record; then
    if [ -z "$(recorded_prefixes)" ]; then
      echo "FAIL nothing is up (no record of an \`up\`)"
    else
      echo "FAIL the configuration is not the one the slots were made with: taking every slot down"
    fi
    cmd_down
    return 1
  fi
  forget_stopped_checks
  SCRATCH=$PREFIX-check-$$
  if ! ip netns add "$SCRATCH"; then
    fail "cannot make the namespace $SCRATCH"
    return 1
  fi
  check_and_restore
  status=$?
  ip netns del "$SCRATCH"
  [ "$status" != 0 ] || echo "ok: $SLOTS slot(s), rules in place, nothing is forwarded from a twin"
  return "$status"
}

# A check that was stopped leaves its empty namespace: remove those whose process is gone.
forget_stopped_checks() {
  local path name
  for path in /run/netns/"$PREFIX"-check-*; do
    name=${path##*/}
    [[ ${name#"$PREFIX-check-"} =~ ^[0-9]+$ ]] || continue
    [ -d "/proc/${name##*-}" ] || ip netns del "$name"
  done
}

# A host table that is gone or changed is loaded again, which cuts every connection.
check_and_restore() {
  local i
  HOST_LISTING=$(host_rules | render) || return 1
  if ! host_table_right; then
    echo "warning: host table inet $TABLE was missing or changed: cutting the slots and dropping their connections" >&2
    if ! restore; then
      echo "FAIL the host's rules could not be restored: taking every slot down"
      cmd_down
      return 1
    fi
  else
    # Routing rules removed with the firewall table intact.
    for ((i = 0; i < SLOTS; i++)); do add_routing_rules "$i"; done
  fi
  verify
}

cmd_slots() {
  local i
  echo "slots:"
  for ((i = 0; i < SLOTS; i++)); do
    echo "  - { netns: /run/netns/$PREFIX$i, tap: tap0, address: $(slot_address "$i"), uid: $(slot_uid "$i") }"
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

# Read in a subshell first: `down` must work whatever the file says.
CONFIGURED=
if reason=$( (load_config) 2>&1); then
  load_config
  CONFIGURED=1
fi
if [ "$cmd" = slots ]; then
  [ -n "$CONFIGURED" ] || { echo "$reason" >&2; exit 1; }
  cmd_slots
  exit 0
fi

[ "$(id -u)" = 0 ] || die "run as root"
STATE=$STATE_ROOT/$(stat -Lc %i /proc/self/ns/net)
mkdir -p "$STATE"
chmod 700 "$STATE_ROOT" "$STATE"
# One run at a time (the unit, the periodic check, an operator).
exec 9>"$STATE/lock"
if ! flock -w 60 9; then
  # Taking down cannot wait for ever.
  [ "$cmd" = down ] || die "another run holds the lock"
  echo "twin-net: another run holds the lock: taking down anyway" >&2
fi

if [ "$cmd" != down ]; then
  if [ -z "$CONFIGURED" ]; then
    echo "$reason" >&2
    echo "twin-net: the configuration cannot be used: taking every slot down" >&2
    cmd_down
    exit 1
  fi
  for tool in ip nft sysctl ss conntrack awk diff getent; do
    command -v "$tool" >/dev/null || {
      echo "twin-net: missing tool: $tool: taking every slot down" >&2
      cmd_down
      exit 1
    }
  done
fi
"cmd_$cmd"
