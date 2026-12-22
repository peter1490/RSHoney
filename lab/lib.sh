#!/usr/bin/env bash
# shellcheck disable=SC2034  # LAB_* variables are used by the scripts that source this file
# Shared helpers for lab/up.sh, lab/down.sh, lab/status.sh and the per-reference
# prepare.sh hooks. Source it; do not execute it.
#
# Conventions (see lab/README.md):
#   - a reference lives in lab/refs/<ref>/ with compose.yaml, README.md and one
#     <variant>/target.yaml per instance;
#   - its compose project name is "rshlab-" + <ref> with dots replaced by dashes;
#   - everything generated at run time (certificates, caches, tool output) goes
#     under lab/out/, which is git-ignored.

set -euo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAB_REFS="$LAB_DIR/refs"
LAB_OUT="$LAB_DIR/out"
LAB_CACHE="$LAB_OUT/cache"
LAB_CERTS="$LAB_OUT/certs"
# The checkout these scripts belong to. Networks are labelled with it (compose.yaml), so that
# lab/down.sh removes what this checkout started and nothing of another.
RSHLAB_CHECKOUT="$(cd "$LAB_DIR/.." && pwd -P)"
export RSHLAB_CHECKOUT

lab_die() { echo "lab: $*" >&2; exit 1; }
lab_log() { echo "lab: $*" >&2; }

# lab_project <ref> -> compose project name
lab_project() {
  local ref="$1"
  echo "rshlab-${ref//./-}" | tr '[:upper:]' '[:lower:]'
}

# lab_owned <container id> -> true when this checkout started it: compose records the
# directory a project was started from, and `rsh-lab import-misses` labels its containers.
lab_owned() {
  local dir run
  dir="$(docker inspect --format '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' "$1" 2>/dev/null)" || return 1
  run="$(docker inspect --format '{{index .Config.Labels "rshlab.checkout"}}' "$1" 2>/dev/null)" || return 1
  [[ "$run" == "$RSHLAB_CHECKOUT" ]] && return 0
  [[ -n "$dir" ]] && dir="$(cd "$dir" 2>/dev/null && pwd -P)" && [[ "$dir" == "$RSHLAB_CHECKOUT"/lab/refs/* ]]
}

# lab_foreign <project> -> names of its containers that this checkout did not start
lab_foreign() {
  local id
  for id in $(docker ps -aq --filter "label=com.docker.compose.project=$1"); do
    lab_owned "$id" || docker inspect --format '{{.Name}}' "$id" | tr -d /
  done
}

# lab_refs -> every reference directory name (skips _shared helpers)
lab_refs() {
  local d
  for d in "$LAB_REFS"/*/; do
    d="${d%/}"; d="${d##*/}"
    [[ "$d" == _* ]] && continue
    [[ -f "$LAB_REFS/$d/compose.yaml" ]] && echo "$d"
  done
}

lab_ref_dir() {
  local ref="$1"
  [[ -n "$ref" && "$ref" != */* && "$ref" != .* ]] || lab_die "invalid reference name: '$ref'"
  local dir="$LAB_REFS/$ref"
  [[ -f "$dir/compose.yaml" ]] || lab_die "unknown reference '$ref' (no $dir/compose.yaml). Known: $(lab_refs | tr '\n' ' ')"
  echo "$dir"
}

lab_compose() {
  local ref="$1"; shift
  local dir; dir="$(lab_ref_dir "$ref")"
  docker compose --project-directory "$dir" -f "$dir/compose.yaml" -p "$(lab_project "$ref")" "$@"
}

# lab_fetch <url> <sha256> <dest>: download once into the cache, verify the hash.
lab_fetch() {
  local url="$1" sha="$2" dest="$3"
  mkdir -p "$(dirname "$dest")"
  if [[ -f "$dest" ]] && echo "$sha  $dest" | shasum -a 256 -c - >/dev/null 2>&1; then
    return 0
  fi
  lab_log "fetching $url"
  curl -fsSL --retry 3 -o "$dest.part" "$url" || lab_die "download failed: $url"
  if ! echo "$sha  $dest.part" | shasum -a 256 -c - >/dev/null 2>&1; then
    local got; got="$(shasum -a 256 "$dest.part" | cut -d' ' -f1)"
    rm -f "$dest.part"
    lab_die "sha256 mismatch for $url: expected $sha, got $got"
  fi
  mv "$dest.part" "$dest"
}

# lab_cert <persona> <name> <openssl-req-config>
# Creates a self-signed certificate once and keeps it in lab/out/certs/<persona>/<name>/.
# The key and certificate are reused on every bring-up so captures stay comparable;
# delete the directory to rotate them. Writes fingerprint.txt next to them.
lab_cert() {
  local persona="$1" name="$2" cnf="$3"
  local dir="$LAB_CERTS/$persona/$name"
  [[ -f "$cnf" ]] || lab_die "missing certificate config $cnf"
  if [[ ! -s "$dir/cert.pem" || ! -s "$dir/key.pem" ]]; then
    mkdir -p "$dir"
    lab_log "generating certificate $persona/$name"
    openssl req -x509 -config "$cnf" -newkey rsa:2048 -nodes -sha256 \
      -days 825 -keyout "$dir/key.pem" -out "$dir/cert.pem" >/dev/null 2>&1 \
      || lab_die "openssl failed for $cnf"
    # Readable by the unprivileged service users inside the containers.
    chmod 0644 "$dir/cert.pem" "$dir/key.pem"
    {
      openssl x509 -in "$dir/cert.pem" -noout -subject -issuer -serial -startdate -enddate
      openssl x509 -in "$dir/cert.pem" -noout -fingerprint -sha256
    } > "$dir/fingerprint.txt"
  fi
}

# lab_stamp_tree <dir> <YYYYmmddHHMM.SS in UTC>: fixed mtimes so Last-Modified,
# ETag and directory listings do not depend on when the checkout happened.
lab_stamp_tree() {
  local dir="$1" stamp="$2"
  [[ -d "$dir" ]] || lab_die "missing directory $dir"
  find "$dir" -exec env TZ=UTC touch -h -t "$stamp" {} +
}

# lab_require_docker: fail early with a readable message.
lab_require_docker() {
  command -v docker >/dev/null 2>&1 || lab_die "docker not found"
  docker info >/dev/null 2>&1 || lab_die "docker daemon not reachable"
}

# lab_ssh_hostkeys <dir>: OpenSSH host keys (rsa 3072, ecdsa 256, ed25519),
# generated once and kept, like the certificates. The key fingerprints are
# identity facts of the instance.
lab_ssh_hostkeys() {
  local dir="$1"
  mkdir -p "$dir"
  local t
  for t in rsa ecdsa ed25519; do
    if [[ ! -s "$dir/ssh_host_${t}_key" ]]; then
      lab_log "generating ssh host key $t in $dir"
      case "$t" in
        rsa) ssh-keygen -q -t rsa -b 3072 -N '' -C '' -f "$dir/ssh_host_rsa_key" ;;
        ecdsa) ssh-keygen -q -t ecdsa -b 256 -N '' -C '' -f "$dir/ssh_host_ecdsa_key" ;;
        ed25519) ssh-keygen -q -t ed25519 -N '' -C '' -f "$dir/ssh_host_ed25519_key" ;;
      esac
    fi
  done
  for t in rsa ecdsa ed25519; do ssh-keygen -l -E sha256 -f "$dir/ssh_host_${t}_key.pub"; done > "$dir/fingerprints.txt"
}
