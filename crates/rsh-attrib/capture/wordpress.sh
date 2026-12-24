#!/usr/bin/env bash
# What a real browser sends while somebody uses a WordPress site: pages as a visitor, a
# comment, a forgotten password, a wrong and a right log-in, the administration pages with
# an edited post, a new post and an uploaded picture, and the log-out.
#
# Headless Chrome (on the host, `CHROME=<binary>`) drives a container of the image of the
# lab reference `wordpress-7.2.0` (persona northwind; lab/up.sh builds the image and the
# certificates) through capture/tls_record.py, which records every request byte for byte.
# The container has its own name and internal network and is removed at the end.
# Usage: WORK=<scratch dir> capture/wordpress.sh
# Writes $WORK/wordpress/requests.jsonl (the records of extract.py: run, head, body).
set -euo pipefail
: "${WORK:?set WORK to a scratch directory}"
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../../.." && pwd)"
chrome="${CHROME:-google-chrome}"
out="$WORK/wordpress"
mkdir -p "$out"
rm -rf "$out/requests.jsonl" "$out/chrome-profile"
persona="$repo/lab/refs/_shared/wordpress/personas/northwind.sh"
user="$(sed -n 's/^WP_ADMIN_USER="\(.*\)"$/\1/p' "$persona")"
password="$(sed -n 's/^WP_ADMIN_PASSWORD="\(.*\)"$/\1/p' "$persona")"
image="$(sed -n 's/^ *image: \(rshlab\/wordpress-lamp:.*\)$/\1/p' "$repo/lab/refs/wordpress-7.2.0/compose.yaml")"

relay=
down() {
  [ -z "$relay" ] || kill "$relay" 2>/dev/null || true
  docker rm -f rsh-attrib-wp >/dev/null 2>&1 || true
  docker network rm rsh-attrib-wp-net >/dev/null 2>&1 || true
}
trap down EXIT
down
docker network create --internal rsh-attrib-wp-net >/dev/null
docker run -d --name rsh-attrib-wp --network rsh-attrib-wp-net --init --cap-drop NET_RAW \
  --ulimit core=1:1 --memory 1g --hostname nwt-wp01 --domainname northwind-trading.example \
  -e RSHLAB_PERSONA=northwind -e WP_CORE_ARCHIVE=wordpress-7.2.tar.gz \
  -e WP_SERVER_NAME=www.northwind-trading.example \
  -e WP_SERVER_ADMIN=webmaster@northwind-trading.example \
  -v "$repo/lab/out/cache/wordpress:/rshlab/cache:ro" \
  -v "$repo/lab/refs/_shared/wordpress/personas:/rshlab/personas:ro" \
  -v "$repo/lab/out/certs/northwind/www:/etc/apache2/tls:ro" \
  "$image" >/dev/null
# Seeding takes one to two minutes on an idle machine.
for _ in $(seq 1 300); do
  if docker exec rsh-attrib-wp test -f /var/lib/rshlab/seeded 2>/dev/null; then break; fi
  sleep 3
done
docker exec rsh-attrib-wp test -f /var/lib/rshlab/seeded
ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' rsh-attrib-wp)"

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=www.northwind-trading.example \
  -keyout "$out/relay.key" -out "$out/relay.crt" 2>/dev/null
# A port that is free now.
port="${PORT:-$(python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')}"
python3 -I "$here/tls_record.py" "$out/relay.crt" "$out/relay.key" "$port" "$ip" 443 \
  www.northwind-trading.example "$out/requests.jsonl" &
relay=$!
sleep 1
kill -0 "$relay" 2>/dev/null || { echo "the relay did not start" >&2; exit 1; }

python3 -I "$here/browse_wp.py" "$chrome" https://www.northwind-trading.example "$port" \
  "$out/requests.jsonl.label" "$user" "$password" "$out"

python3 -I -c 'import collections, json, sys
runs = collections.Counter(json.loads(l)["run"] for l in open(sys.argv[1], encoding="utf-8"))
print(sum(runs.values()), "requests:", dict(runs))' "$out/requests.jsonl"
