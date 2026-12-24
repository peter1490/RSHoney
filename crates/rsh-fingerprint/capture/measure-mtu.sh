#!/usr/bin/env bash
# Measure the MSS that Linux puts in a SYN over several link types, for data/mtu-linux.json.
# Everything happens in private network namespaces; needs root, iproute2, tcpdump, python3.
#
#   unshare -n -m bash capture/measure-mtu.sh <outdir>
#   tshark -r <outdir>/ethernet.pcap -Y tcp.flags.syn==1 -T fields -e tcp.options.mss_val
set -eu
out=$1
mount --make-rprivate /
mount -t tmpfs tmpfs /run
ip netns add b
ip link set lo up
ip link add v0 type veth peer name v1
ip link set v1 netns b
ip addr add 10.9.9.1/24 dev v0
ip link set v0 up
ip netns exec b sh -c 'ip addr add 10.9.9.2/24 dev v1; ip link set v1 up; ip link set lo up'
ip link add vx0 type vxlan id 7 remote 10.9.9.2 local 10.9.9.1 dev v0 dstport 4789
ip addr add 10.8.8.1/24 dev vx0
ip link set vx0 up
ip netns exec b sh -c 'ip link add vx1 type vxlan id 7 remote 10.9.9.1 local 10.9.9.2 dev v1 dstport 4789; ip addr add 10.8.8.2/24 dev vx1; ip link set vx1 up'
ip -o link show | awk '{print $2, $4, $5}' > "$out/links.txt"
server='import socket,sys
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((sys.argv[1], 8099)); s.listen(4)
while True:
    c,_=s.accept(); c.close()'
ip netns exec b python3 -I -c "$server" 10.9.9.2 & P1=$!
ip netns exec b python3 -I -c "$server" 10.8.8.2 & P2=$!
python3 -I -c "$server" 127.0.0.1 & P3=$!
sleep 1
for pair in "v0 10.9.9.2 ethernet" "vx0 10.8.8.2 vxlan" "lo 127.0.0.1 loopback"; do
  set -- $pair
  tcpdump -i "$1" -U -s 0 -w "$out/$3.pcap" "tcp port 8099" 2>/dev/null & T=$!
  sleep 1
  python3 -I -c "import socket; socket.create_connection(('$2', 8099), 3).close()"
  sleep 1
  kill -INT $T; wait $T 2>/dev/null || true
done
kill $P1 $P2 $P3
