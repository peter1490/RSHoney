#!/bin/sh
# Signs a profile bundle with the deployment's bundle signing key, the only key the farm
# accepts (config/farm.yaml.tmpl, catalog.bundle_keys and require_bundle_signature).
#
# Writes `signature.yaml` (rsh-profile, a detached Ed25519 signature over the bytes of
# manifest.yaml) on standard output:
#
#   sign-bundle.sh KEY.pem KEY_ID manifest.yaml > signature.yaml
#
# The `init` job signs the bundles the stack ships with it. An operator signs a release
# before uploading it with the `sign` service of compose.yaml (README, Signed profiles).
#
# The signature covers the manifest only; the manifest holds the digest of every other file,
# and the farm checks both. Read what you sign: a signed handler runs on the farm.
set -eu

[ "$#" -eq 3 ] || { echo "usage: sign-bundle.sh KEY.pem KEY_ID manifest.yaml" >&2; exit 2; }
key=$1
key_id=$2
manifest=$3
[ -s "$manifest" ] || { echo "sign-bundle: error: $manifest is empty or missing" >&2; exit 1; }
sig="$(mktemp)"
trap 'rm -f "$sig"' EXIT
openssl pkeyutl -sign -rawin -inkey "$key" -in "$manifest" -out "$sig"
printf 'algorithm: ed25519\nkey_id: %s\nsignature: %s\n' "$key_id" "$(openssl base64 -A -in "$sig")"
