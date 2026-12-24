#!/usr/bin/env bash
# What ordinary login clients and password guessers send, recorded byte for byte by
# capture/listen.py on the loopback interface. The listener answers every request with a
# page holding `Invalid`, which the guessers take as a refused password.
# Usage: WORK=<scratch dir> capture/logins.sh
# Writes $WORK/logins/requests.jsonl (the records of extract.py: run, head, body).
set -euo pipefail
: "${WORK:?set WORK to a scratch directory}"
here="$(cd "$(dirname "$0")" && pwd)"
out="$WORK/logins"
mkdir -p "$out"
rm -f "$out/requests.jsonl" "$out/hydra.restore"
H=127.0.0.1
# A port that is free now (PORT=<n> to choose one).
PORT="${PORT:-$(python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')}"
users="$here/users.txt" passwords="$here/passwords.txt"

python3 -I "$here/listen.py" "$H" "$PORT" "$out/requests.jsonl" &
listener=$!
trap 'kill "$listener" 2>/dev/null || true' EXIT
sleep 1
kill -0 "$listener" 2>/dev/null || { echo "the listener did not start" >&2; exit 1; }

run() {
  echo "$1" >"$out/requests.jsonl.label"
  shift
  (cd "$out" && "$@") >>"$out/clients.log" 2>&1 || true
  sleep 1
}
# hydra_form <path:body:condition>: two users against one form.
hydra_form() {
  hydra -I -t 2 -l admin -P "$passwords" -s "$PORT" "$H" http-post-form "$1"
}
: >"$out/clients.log"

run hydra-wp hydra_form '/wp-login.php:log=^USER^&pwd=^PASS^&wp-submit=Log+In&redirect_to=%2Fwp-admin%2F&testcookie=1:F=Invalid'
run hydra-signin hydra_form '/signin.php:username=^USER^&password=^PASS^:F=Invalid'
run hydra-auth hydra_form '/account/auth:username=^USER^&password=^PASS^:F=Invalid'
run hydra-members hydra_form '/members/index.php:username=^USER^&password=^PASS^&submit=Login:F=Invalid'
run hydra-login hydra_form '/login:username=^USER^&password=^PASS^:F=Invalid'
run hydra-admin hydra_form '/admin/index.php:username=^USER^&password=^PASS^&action=login:F=Invalid'
run hydra-index hydra_form '/index.php:user=^USER^&pass=^PASS^&login=1:F=Invalid'
run hydra-json hydra_form '/api/login:{"username"\:"^USER^","password"\:"^PASS^"}:H=Content-Type\: application/json:F=Invalid'
run hydra-django hydra_form '/admin/login/:csrfmiddlewaretoken=abc123&username=^USER^&password=^PASS^&next=%2Fadmin%2F:F=Invalid'
run hydra-get hydra -I -t 2 -l admin -P "$passwords" -s "$PORT" "$H" http-get-form '/login.php:username=^USER^&password=^PASS^:F=Invalid'
run hydra-users hydra -I -t 2 -L "$users" -p password -s "$PORT" "$H" http-post-form '/user/login:name=^USER^&pass=^PASS^&form_id=user_login_form&op=Log+in:F=Invalid'

run ffuf-login ffuf -s -w "$passwords" -u "http://$H:$PORT/login" -X POST -H 'Content-Type: application/x-www-form-urlencoded' -d 'username=admin&password=FUZZ' -t 2
run ffuf-signin ffuf -s -w "$passwords" -u "http://$H:$PORT/signin.php" -X POST -d 'username=admin&password=FUZZ' -t 2
run nmap-form nmap -n -Pn -sT -p "$PORT" --script +http-form-brute \
  --script-args "userdb=$users,passdb=$passwords,brute.firstonly=true,brute.threads=1,unpwdb.timelimit=20s,http-form-brute.path=/account/auth,http-form-brute.uservar=username,http-form-brute.passvar=password,http-form-brute.onfailure=Invalid" "$H"

curl_login() {
  local b="http://$H:$PORT"
  curl -sS -m 5 -d 'log=admin&pwd=admin&wp-submit=Log+In&redirect_to=%2Fwp-admin%2F&testcookie=1' -b 'wordpress_test_cookie=WP%20Cookie%20check' "$b/wp-login.php"
  curl -sS -m 5 -d 'username=admin&password=admin' "$b/login"
  curl -sS -m 5 -d 'username=alice&password=correct-horse&remember=on' "$b/signin.php"
  curl -sS -m 5 -d 'username=bob&email=bob%40example.com&password=s3cret&password2=s3cret' "$b/signup"
  curl -sS -m 5 -d 'email=alice%40example.com&password=hunter2' "$b/account/auth"
  curl -sS -m 5 -H 'Content-Type: application/json' -d '{"username":"admin","password":"admin"}' "$b/api/login"
  curl -sS -m 5 -H 'Content-Type: application/json' -d '{"email":"alice@example.com","password":"hunter2"}' "$b/api/v1/auth/login"
  curl -sS -m 5 -H 'Content-Type: text/xml; charset=utf-8' -H 'SOAPAction: ""' -d '<?xml version="1.0"?><Envelope><Body><ping/></Body></Envelope>' "$b/service"
  curl -sS -m 5 -H 'X-Forwarded-Host: www.example.com' -H 'X-Forwarded-Proto: https' "$b/"
  curl -sS -m 5 -H 'X-Requested-With: XMLHttpRequest' -d 'action=heartbeat&_nonce=0a1b2c3d' "$b/wp-admin/admin-ajax.php"
  curl -sS -m 5 -F 'username=admin' -F 'password=admin' "$b/members/index.php"
}
run curl-login curl_login

run requests-login python3 -I - "http://$H:$PORT" <<'EOF'
import sys
import requests

base = sys.argv[1]
with requests.Session() as s:
    s.trust_env = False
    s.post(base + "/login", data={"username": "admin", "password": "admin"}, timeout=5)
    s.post(base + "/signin.php", data={"username": "admin", "password": "admin", "submit": "Login"}, timeout=5)
    s.post(base + "/api/login", json={"username": "admin", "password": "admin"}, timeout=5)
    s.post(base + "/signup", data={"username": "carol", "password": "pw", "confirm": "pw"}, timeout=5)
    s.get(base + "/index.php", params={"username": "admin", "password": "admin"}, timeout=5)
EOF

python3 -I - "$out/requests.jsonl" <<'EOF'
import collections, json, sys
runs = collections.Counter(json.loads(l)["run"] for l in open(sys.argv[1], encoding="utf-8"))
print(sum(runs.values()), "requests:", dict(runs))
EOF
