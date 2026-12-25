#!/usr/bin/env bash
# Start the capture rig: an internal Docker network with three targets (web, SSH, FTP).
# Usage: WORK=<scratch dir> capture/up.sh
# Images: nginx:1.30.9-alpine (digest pinned below) and the lab references built from
# lab/refs/openssh-10.0p1 and lab/refs/vsftpd-3.0.5.
set -euo pipefail
: "${WORK:?set WORK to a scratch directory}"
here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib.sh
source "$here/lib.sh"

mkdir -p "$WORK/conf" "$WORK/keys"
if [[ ! -s "$WORK/conf/cert.pem" ]]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=web.capture.example \
    -addext "subjectAltName=DNS:web.capture.example" \
    -keyout "$WORK/conf/key.pem" -out "$WORK/conf/cert.pem" 2>/dev/null
fi
printf 'admin:%s\n' "$(openssl passwd -apr1 'capture-rig-only')" > "$WORK/conf/htpasswd"
for t in rsa ecdsa ed25519; do
  [[ -s "$WORK/keys/ssh_host_${t}_key" ]] || ssh-keygen -q -t "$t" -N '' -C '' -f "$WORK/keys/ssh_host_${t}_key"
done

docker network inspect "$NET" >/dev/null 2>&1 || docker network create --internal --subnet "$SUBNET" "$NET" >/dev/null
docker rm -f "$WEB" "$SSHD" "$FTPD" "$TLSD" >/dev/null 2>&1 || true
docker run -d --name "$WEB" --network "$NET" --ip "$WEB_IP" --cap-drop NET_RAW --memory 128m \
  -v "$here/nginx.conf:/etc/nginx/conf.d/default.conf:ro" -v "$WORK/conf:/etc/rsh:ro" "$NGINX_IMAGE" >/dev/null
docker run -d --name "$SSHD" --network "$NET" --ip "$SSH_IP" --cap-drop NET_RAW --memory 256m \
  -e RSHLAB_PENALTY_EXEMPT="$HOST_IP" -v "$WORK/keys:/run/rshlab/hostkeys:ro" "$SSH_IMAGE" >/dev/null
docker run -d --name "$FTPD" --network "$NET" --ip "$FTP_IP" --cap-drop NET_RAW --memory 128m --init \
  -v "$WORK/conf:/etc/vsftpd/tls:ro" "$FTP_IMAGE" >/dev/null
docker run -d --name "$TLSD" --network "$NET" --ip "$TLS_IP" --cap-drop NET_RAW --memory 64m \
  -v "$WORK/conf:/etc/rsh:ro" "$SOCAT_IMAGE" \
  OPENSSL-LISTEN:443,fork,reuseaddr,cert=/etc/rsh/cert.pem,key=/etc/rsh/key.pem,verify=0 "TCP:$WEB_IP:$TLS_PLAIN_PORT" >/dev/null
sleep 3
docker ps --filter "name=rsh-attrib-" --format '{{.Names}} {{.Status}}'
