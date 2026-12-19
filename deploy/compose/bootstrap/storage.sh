#!/bin/sh
# `storage` job of deploy/compose: gives the farm its own object-store user, which
# can only write recordings into the captures bucket. Runs as uid 65532 in the
# object store's own image (its `rc` client), on the platform network.
# Idempotent: run on every `docker compose up`.
#
# The farm's key comes from the init job (farm-config volume, read-only here).
# The store's root key reaches rc through RC_HOST_store, never on a command line.
#
# What the farm may do (rsh-store's S3 client, as rsh-farm's recorder uses it):
#   sha256/*   content-addressed recordings: write, check whether one exists (HEAD
#              needs s3:GetObject), tag. No delete, no listing.
#   staging/*  uploads whose digest is known only at the end: write in parts, copy
#              into sha256/, delete, abort.
set -eu

FARM=/run/rsh/farm
BUCKET=rsh-captures
POLICY=farm-recordings-writer

say() { printf 'storage: %s\n' "$*"; }
die() { printf 'storage: error: %s\n' "$*" >&2; exit 1; }

[ -s "$FARM/s3-access-key-id" ] && [ -s "$FARM/s3-secret-access-key" ] \
  || die "no farm key in $FARM (the init job creates it)"
key="$(cat "$FARM/s3-access-key-id")"
secret="$(cat "$FARM/s3-secret-access-key")"

RC_HOST_store="http://${S3_ROOT_ACCESS_KEY:?}:${S3_ROOT_SECRET_KEY:?}@s3:9000"
RC_CONFIG_DIR=/tmp/rc
export RC_HOST_store RC_CONFIG_DIR

cat >/tmp/policy.json <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "Recordings",
      "Effect": "Allow",
      "Action": ["s3:PutObject", "s3:GetObject", "s3:PutObjectTagging"],
      "Resource": ["arn:aws:s3:::$BUCKET/sha256/*"]
    },
    {
      "Sid": "Staging",
      "Effect": "Allow",
      "Action": [
        "s3:PutObject", "s3:GetObject", "s3:PutObjectTagging", "s3:DeleteObject",
        "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts"
      ],
      "Resource": ["arn:aws:s3:::$BUCKET/staging/*"]
    }
  ]
}
EOF

i=0
until rc admin info server store >/dev/null 2>&1; do
  i=$((i + 1))
  [ "$i" -le 30 ] || die "the object store does not answer (docker compose logs s3)"
  sleep 2
done

rc admin policy create store "$POLICY" /tmp/policy.json >/dev/null \
  || die "creating policy $POLICY failed"
# The secret is on this command line for the time of one call, in this container only.
rc admin user add store "$key" "$secret" >/dev/null || die "creating user $key failed"
rc admin policy attach store "$POLICY" --user "$key" >/dev/null 2>&1 \
  || rc admin user info store "$key" --json | jq -e --arg p "$POLICY" 'tostring | contains($p)' >/dev/null \
  || die "attaching policy $POLICY to $key failed"
say "farm user $key may write recordings to $BUCKET (policy $POLICY)"

# Users of earlier farm keys (a recreated farm-config volume) lose their access.
for old in $(rc admin user ls store --json | jq -r '.users[]?.accessKey | select(startswith("rsh-farm-"))' | sort -u); do
  [ "$old" = "$key" ] && continue
  rc admin user rm store "$old" >/dev/null && say "removed the earlier farm user $old"
done
rm -f /tmp/policy.json
say "done"
