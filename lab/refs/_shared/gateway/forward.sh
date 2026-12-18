#!/bin/sh
# Lab gateway: the only container of a reference attached to both the internal
# (no egress) network and a normal bridge. Docker does not publish ports of
# containers that sit only on an internal network, so this forwards each
# published port, byte for byte, to a service on the internal network.
#
# FORWARDS="18000=web-a:80 18001=web-a:443"   listen_port=target_host:target_port
#
# socat options:
#   fork,reuseaddr   one child per connection
#   nodelay          both legs, so the forwarder does not add Nagle delays
#   -t 120           after one side half-closes, keep the other direction open
#                    up to 120 s so responses sent after a client FIN still pass
# Known differences from a direct connection: the server sees the gateway's
# internal address as the client; a client RST reaches the server as a close.
set -eu
[ -n "${FORWARDS:-}" ] || { echo "FORWARDS is empty" >&2; exit 1; }
for f in $FORWARDS; do
  listen="${f%%=*}"
  target="${f#*=}"
  echo "forward 0.0.0.0:$listen -> $target"
  socat -t 120 "TCP-LISTEN:$listen,fork,reuseaddr,nodelay,backlog=256" "TCP:$target,nodelay" &
done
trap 'kill $(jobs -p) 2>/dev/null; exit 0' TERM INT
wait
