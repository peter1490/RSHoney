#!/bin/sh
# `seed` job of deploy/compose: registers the fleet with the API and gives the
# farm node its credential. Runs as uid 65532 in the tools image, inside the
# gateway's network namespace (the API is on its loopback, 127.0.0.1:8081).
# Idempotent: run on every `docker compose up`.
#
#   1. waits for the API, then reads the bootstrap API key it minted;
#   2. registers the profile versions the decoys bind (409 = already there);
#   3. renders the fleet definition and applies it (`rsh fleet apply`), holding back the
#      decoys whose internet exposure two people have not approved yet; skipped while a kill
#      switch other than on a session or the twin farm is engaged;
#   4. publishes the desired state;
#   5. issues the farm node's credential when it has none or it is old.
#
# Internet exposure (RSH_DECOY_EXPOSURE external_*) is a two-person change that only people
# can request, approve and execute (rsh-api, approvals). This job never requests it, never
# works around it and never undoes it: a decoy waiting for it keeps its current exposure and
# does not serve (paused, or a draft when new), and narrowing an approved exposure is refused.
set -eu

API=http://127.0.0.1:8081
KEY_FILE=/run/rsh/bootstrap/api-key
FARM=/run/rsh/farm
TTL_DAYS="${RSH_NODE_CREDENTIAL_DAYS:-365}"
RENEW_AFTER_DAYS=$((TTL_DAYS / 2))

say() { printf 'seed: %s\n' "$*"; }
die() { printf 'seed: error: %s\n' "$*" >&2; exit 1; }

# api METHOD PATH [JSON] -> body on stdout; HTTP status in $STATUS_FILE
STATUS_FILE=/tmp/seed.status
api() {
  if [ -n "${3:-}" ]; then
    curl -sS --max-time 30 -o /tmp/seed.body -w '%{http_code}' -X "$1" \
      -H "Authorization: Bearer $TOKEN" -H 'Accept: application/json' \
      -H 'Content-Type: application/json' --data "$3" "$API$2" >"$STATUS_FILE"
  else
    curl -sS --max-time 30 -o /tmp/seed.body -w '%{http_code}' -X "$1" \
      -H "Authorization: Bearer $TOKEN" -H 'Accept: application/json' "$API$2" >"$STATUS_FILE"
  fi
  cat /tmp/seed.body
}
status() { cat "$STATUS_FILE"; }

# --- 1. API ready, bootstrap key present -----------------------------------------------------
i=0
until curl -sf -o /dev/null --max-time 3 "$API/readyz"; do
  i=$((i + 1))
  [ "$i" -le 120 ] || die "the API is not ready after 4 minutes (docker compose logs api)"
  sleep 2
done
[ -s "$KEY_FILE" ] || die "the API wrote no bootstrap key to $KEY_FILE"
TOKEN="$(cat "$KEY_FILE")"
say "API ready"

# --- 2. profile versions ---------------------------------------------------------------------
# "development": no bundle has passed a release gate (README, The decoys).
for profile in $RSH_PROFILES; do
  digest="$(sha256sum "/etc/rsh/profiles/$profile/manifest.yaml" | cut -d' ' -f1)"
  body="$(jq -cn --arg p "$profile" --arg d "$digest" \
    '{profile: $p, bundle_sha256: $d, channel: "development",
      notes: "deploy/compose: shipped with the stack, no release gate passed"}')"
  api POST /api/v1/profile-versions "$body" >/dev/null
  case "$(status)" in
    2??) say "profile version $profile registered" ;;
    409) say "profile version $profile already registered" ;;
    *) cat /tmp/seed.body >&2; die "registering $profile answered $(status)" ;;
  esac
done

# --- 3. fleet --------------------------------------------------------------------------------
EXPOSURE="${RSH_DECOY_EXPOSURE:-internal}"
case "$EXPOSURE" in
  internal | external_unattributed | external_branded | lab) ;;
  *) die "RSH_DECOY_EXPOSURE must be internal, external_unattributed, external_branded or lab, not \"$EXPOSURE\"" ;;
esac
# Every step of the fleet definition. Not run while a switch holds (below).
apply_fleet() {
  rsh_api() { RSH_API_URL="$API" RSH_API_KEY_FILE="$KEY_FILE" rsh "$@"; }

  # Every decoy of the template wants RSH_DECOY_EXPOSURE and `active` (config/fleet.yaml.tmpl).
  # shellcheck disable=SC2016 # a literal ${ to match, not an expansion
  ids="$(grep -o '\${EXPOSURE_[A-Za-z0-9_]*}' "$RSH_FLEET_TEMPLATE" | sed 's/^\${EXPOSURE_//; s/}$//' | sort -u)"
  for id in $ids; do
    export "EXPOSURE_$id=$EXPOSURE" "LIFECYCLE_$id=active"
  done
  python3 -I /opt/rsh/render.py "$RSH_FLEET_TEMPLATE" /tmp/fleet.yaml
  rsh_api --output json fleet plan -f /tmp/fleet.yaml >/tmp/plan.json || die "rsh fleet plan failed"

  # Never undo an approved internet exposure: the decoys would stay published as internal ones.
  narrowed="$(jq -r '.changes[] | select(.action == "replace" and .kind == "decoys") | .key as $k
    | .changes[] | select(.field == "exposure")
    | select((.from // "" | tostring | startswith("external_")) and (.to | tostring | startswith("external_") | not))
    | "  \($k): \(.from) -> \(.to)"' /tmp/plan.json)"
  [ -z "$narrowed" ] || die "these decoys are internet-facing, RSH_DECOY_EXPOSURE=$EXPOSURE would narrow them:
$narrowed
Set RSH_DECOY_EXPOSURE in .env to their exposure, or narrow them in the console first. Nothing was changed."

  # Decoys waiting for a two-person exposure approval keep their exposure and are held back.
  # The plan lists a gate under `changes` until its request is filed, under `waiting` after.
  jq -r '[.changes[] | select(.action == "create" and .kind == "decoys") | .key] as $new
    | (.changes + (.waiting // []))[] | select(.action == "approval" and .approval_kind == "decoy.exposure")
    | [.key, (.from | tostring), .state, (.approval_id // "-"),
       (.key as $k | if ($new | index($k)) == null then "existing" else "new" end)] | @tsv' \
    /tmp/plan.json >/tmp/gates.tsv
  : >/tmp/held
  while IFS="$(printf '\t')" read -r key from state approval new; do
    if [ "$new" = new ]; then
      lifecycle=draft
    else
      lifecycle="$(api GET "/api/v1/decoys/$key" | jq -r '.lifecycle // .spec.lifecycle // empty')"
      case "$(status)" in 2??) ;; *) die "reading decoy $key answered $(status)" ;; esac
      case "$lifecycle" in active | deploying | burned | rotating) lifecycle=paused ;; esac
    fi
    export "EXPOSURE_$key=$from" "LIFECYCLE_$key=$lifecycle"
    case "$state" in
      to_file) what="nobody has requested it yet" ;;
      pending) what="request $approval waits for a second person's approval" ;;
      approved) what="request $approval is approved: its requester or approver executes it" ;;
      conflict) what="request $approval asks for a different change: withdraw or reject it first" ;;
      *) what="waits for an earlier request on this decoy" ;;
    esac
    printf '%s\t%s\t%s\n' "$key" "$lifecycle" "$what" >>/tmp/held
  done </tmp/gates.tsv

  if [ -s /tmp/held ]; then
    python3 -I /opt/rsh/render.py "$RSH_FLEET_TEMPLATE" /tmp/fleet.yaml
  fi
  rsh_api --yes fleet apply -f /tmp/fleet.yaml --reason "deploy/compose seed" \
    || die "rsh fleet apply failed (exit $?)"
  say "fleet applied (exposure $EXPOSURE)"
}

# While a switch on decoys, sensors or everything is engaged (a restored backup may hold one),
# the API refuses to activate what it covers and to set its sensor active again. The job would
# fail, and compose would not start the farm, also for what no switch covers. So the definition
# is not applied then: what is stopped stays so, everything else stays as it is.
switches="$(api GET '/api/v1/kill-switches?q=state%3Aengaged%20-scope%3Asession&limit=500')"
case "$(status)" in 2??) ;; *) die "reading the kill switches answered $(status)" ;; esac
engaged="$(printf '%s' "$switches" | jq -r '[(.items[] | select(.scope != "twin_farm") | .id),
  (.next_cursor // empty | "and more")] | join(" ")')"
if [ -n "$engaged" ]; then
  say "kill switch engaged ($engaged): the fleet definition is NOT applied; decoys, sensors and nodes stay as they are"
  say "once it is released, run 'docker compose up -d' again"
else
  apply_fleet
fi

# --- 4. desired state ------------------------------------------------------------------------
pub="$(api POST /api/v1/desired-state/publish)"
case "$(status)" in 2??) ;; *) printf '%s\n' "$pub" >&2; die "publishing answered $(status)" ;; esac
say "desired state published (generation $(printf '%s' "$pub" | jq -r .generation), key $(printf '%s' "$pub" | jq -r .key_id))"

# --- 5. node credential ----------------------------------------------------------------------
if [ -s "$FARM/node-token" ] && [ -z "$(find "$FARM/node-token" -mtime +"$RENEW_AFTER_DAYS" 2>/dev/null)" ]; then
  say "node credential of $RSH_FARM_NODE kept"
else
  cred="$(api POST "/api/v1/farm-nodes/$RSH_FARM_NODE/credentials" "{\"ttl_days\": $TTL_DAYS}")"
  case "$(status)" in 2??) ;; *) die "issuing the node credential answered $(status)" ;; esac
  (umask 077; printf '%s\n' "$cred" | jq -er .token >"$FARM/node-token.tmp")
  mv -f "$FARM/node-token.tmp" "$FARM/node-token"
  say "node credential $(printf '%s' "$cred" | jq -r .id) issued to $RSH_FARM_NODE ($TTL_DAYS days)"
fi
rm -f /tmp/seed.body /tmp/fleet.yaml /tmp/plan.json /tmp/gates.tsv

# --- what people still have to do --------------------------------------------------------------
if [ -s /tmp/held ]; then
  say "held back until two people approve internet exposure ($EXPOSURE):"
  while IFS="$(printf '\t')" read -r key lifecycle what; do
    name="$(api GET "/api/v1/decoys/$key" | jq -r '.name // .spec.name // empty')"
    printf '  - %s (%s, %s): %s\n' "${name:-$key}" "$key" "$lifecycle" "$what"
  done </tmp/held
  say "for each one, in the console: one person opens the decoy (Fleet > Decoys) and requests"
  say "the exposure, a second person approves it (Admin > Approvals), one of them executes it."
  say "Then run 'docker compose up -d' again: the decoys go live once their change is executed."
elif [ "$EXPOSURE" = internal ] || [ "$EXPOSURE" = lab ]; then
  case "${RSH_DECOY_BIND:-127.0.0.1}" in
    127.* | ::1 | localhost) ;;
    *) say "warning: the decoys are declared $EXPOSURE and published on ${RSH_DECOY_BIND}." ;
       say "warning: if that address is reachable from the internet, every scanner raises a critical alert" ;
       say "warning: (crit.internal-decoy); set RSH_DECOY_EXPOSURE (README, Exposing the decoys)." ;;
  esac
fi
rm -f /tmp/held
say "done"
