# shellcheck shell=bash
# Keys, credentials and TLS material of the local demo, generated under $RUN.
# Sourced by demo.sh and by deploy/tests/config (which checks the demo's
# configuration against them). Needs RUN, BIN (rsh-api), PY and DEMO_FARM_NODE.

hex32() { openssl rand -hex 32; }

make_secrets() {
  (
    umask 077
    mkdir -p "$RUN/api" "$RUN/api/rules" "$RUN/honeytokens" "$RUN/workers" "$RUN/tls" "$RUN/farm"
    [ -s "$RUN/api/fleet-signing.key" ] || hex32 >"$RUN/api/fleet-signing.key"
    # The keys that seal what the API stores ([sealing] key_file, `<key id> <64 hex>`).
    [ -s "$RUN/api/sealing.key" ] || printf 'demo-1 %s\n' "$(hex32)" >"$RUN/api/sealing.key"
    # The farm signs its recording manifests with its own key; the API gets the public half.
    [ -s "$RUN/farm/recorder.key" ] || hex32 >"$RUN/farm/recorder.key"
    printf -- '- { key_id: %s, public_key: "%s" }\n' "$DEMO_FARM_NODE" \
      "$(RSH_API_SIGNING_KEY_FILE="$RUN/farm/recorder.key" "$BIN/rsh-api" --print-signing-key |
        "${PY[@]}" -c 'import json,sys; print(json.load(sys.stdin)["public_key"])')" >"$RUN/api/recorder-keys.yaml"
    if [ ! -s "$RUN/honeytokens/keyring.yaml" ]; then
      printf '# Demo honeytoken keyring (generated; read by rsh-api and rsh-workers).\n- { id: 1, secret: "%s", state: active }\n' \
        "$(hex32)" >"$RUN/honeytokens/keyring.yaml"
    fi
    if [ ! -s "$RUN/workers/credintel-keys.yaml" ]; then
      printf '# Demo credential-intelligence keys (generated).\nencryption:\n  - { id: demo-enc-1, key_hex: "%s", current: true }\npeppers:\n  - { id: demo-pep-1, key_hex: "%s", current: true }\n' \
        "$(hex32)" "$(hex32)" >"$RUN/workers/credintel-keys.yaml"
    fi
    # A planted (honey) credential for credential intelligence: a fictional service account
    # with a random secret. The attack presents it once; nothing else knows it.
    if [ ! -s "$RUN/workers/honey-credentials.yaml" ]; then
      printf '# Demo honey credential (generated; read by rsh-workers and the attack).\n- id: honey-demo-backup\n  username: svc-backup\n  secret: "%s"\n  planted_at: "web-01:/srv/backup/.env"\n  planted_on: "2026-12-01T00:00:00Z"\n  campaign: demo-planting\n' \
        "hc-$(openssl rand -hex 8)" >"$RUN/workers/honey-credentials.yaml"
    fi
    # TLS for the API front (the farm pulls over https only): a local CA and a leaf for
    # 127.0.0.1, renewed when older than 20 days.
    if [ ! -s "$RUN/tls/api.pem" ] || [ -n "$(find "$RUN/tls/api.pem" -mtime +20 2>/dev/null)" ]; then
      cd "$RUN/tls"
      openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem \
        -days 30 -subj "/CN=RSHoney demo local CA" \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
      openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout api.key -out api.csr \
        -subj "/CN=localhost" 2>/dev/null
      printf 'subjectAltName=IP:127.0.0.1,DNS:localhost\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n' >api.ext
      openssl x509 -req -in api.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out api.pem -days 25 \
        -extfile api.ext 2>/dev/null
      rm -f api.csr api.ext ca.srl
    fi
  )
}
