# Names and addresses of the capture rig. Sourced by up.sh, down.sh and the capture scripts.
NET=rsh-attrib-net
SUBNET=10.237.77.0/24
HOST_IP=10.237.77.1
WEB_IP=10.237.77.10
SSH_IP=10.237.77.11
FTP_IP=10.237.77.12
WEB=rsh-attrib-web
SSHD=rsh-attrib-ssh
FTPD=rsh-attrib-ftp
TLS_IP=10.237.77.13
TLSD=rsh-attrib-tls
# Plain HTTP port of the web target that the TLS terminator forwards to, so that the
# requests of TLS clients are visible on the bridge byte for byte.
TLS_PLAIN_PORT=8081
SOCAT_IMAGE=alpine/socat:1.8.1.3@sha256:2443f596b9f49110a2c7de7d55cf64f5398caa1943b9552ff11469afab3137ed
NGINX_IMAGE=nginx:1.30.9-alpine@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce
SSH_IMAGE=rshlab/openssh:10.0p1-7-deb13u4
FTP_IMAGE=rshlab/vsftpd:3.0.5-0.2

# The host side of the rig's bridge.
rig_iface() {
  printf 'br-%s' "$(docker network inspect -f '{{.Id}}' "$NET" | cut -c1-12)"
}

# cap <label> <command...>: run a command while capturing the bridge into $WORK/pcap/<label>.pcap
cap() {
  local label="$1"; shift
  mkdir -p "$WORK/pcap" "$WORK/log"
  local iface pcap pid
  iface="$(rig_iface)"
  pcap="$WORK/pcap/$label.pcap"
  tcpdump -i "$iface" -s 0 -U -w "$pcap" "not arp and not ip6" >"$WORK/log/$label.tcpdump" 2>&1 &
  pid=$!
  sleep 1.0
  { echo "\$ $*"; "$@"; echo "exit=$?"; } >"$WORK/log/$label.log" 2>&1 || true
  sleep 1.0
  kill -INT "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
  local n
  n="$(tcpdump -r "$pcap" 2>/dev/null | wc -l)"
  echo "$label: $n packets"
}
