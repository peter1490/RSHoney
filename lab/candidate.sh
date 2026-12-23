#!/usr/bin/env bash
# Put a host-built candidate (a decoy engine listening on 127.0.0.1 of this machine) behind
# the same gateway hop as a lab reference, so that captures and tool runs see it the way they
# see a reference.
#
#   lab/candidate.sh up <name> <service>=<port>:<host-port>[@<published-port>]... \
#                       [--like <ref>[/<variant>]] [--host <name>]
#   lab/candidate.sh down <name>|all
#   lab/candidate.sh status
#
#   <name>         lower-case letters, digits and dashes (at most 32), e.g. ssh or redis-8
#   <service>       service name in the target definition (http, https, ssh, smtp, ...)
#   <port>          the port the service has inside a reference (22, 80, 443, 6379, ...):
#                   tool containers on the candidate's lab network connect to it there
#   <host-port>     the candidate's port on 127.0.0.1 of this machine
#   <published-port> 127.0.0.1 port of the gateway for the capture rig (default: chosen by
#                   Docker; read it from the target definition)
#   --like          copy identity, persona facts and host name from that reference's target
#                   definition (variant a by default); only ports and deployment change
#   --host          the value of {{target.host}} when there is no --like (default localhost)
#
# What `up` creates (all removed by `down`):
#   compose project rshlab-cand-<name>: one container, the lab's socat gateway
#     (refs/_shared/gateway/forward.sh, same pinned image as every reference), attached to
#     - rshlab-cand-<name>_lab: an internal network 10.231.N.0/24 (N from 200 up, the first
#       free one), the gateway at 10.231.N.10 listening on each <port>; tool wrappers join it
#       (lab/tools/nmap.sh cand-<name>, ...);
#     - rshlab-cand-<name>_edge: a bridge, so Docker can publish the gateway on 127.0.0.1 and
#       the gateway can reach the host (host.docker.internal).
#   lab/out/candidates/<name>/compose.yaml, target.yaml (lab/corpus/FORMAT.md §3) and
#   ports.txt.
# A replica of a bundle to put behind it:
#   rsh-lab serve-bundle --bundle <bundle> --tls-persona <persona.yaml>   (prints its ports)
#
# Names: references are rshlab-<ref>, engine crates use their crate name, candidates are
# rshlab-cand-<name> and live under lab/out/candidates/, so none can collide. No reference is
# named cand-*. `lab/down.sh all` also removes candidates (it sweeps every rshlab-* object).
#
# Response times through this hop are not comparable with a reference's: the candidate is on the
# host, a reference in a container. Use it for tools and captures, not for timing.
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

GATEWAY_IMAGE="alpine/socat:1.8.1.3@sha256:2443f596b9f49110a2c7de7d55cf64f5398caa1943b9552ff11469afab3137ed"
CAND_ROOT="$LAB_OUT/candidates"

usage() { sed -n '2,40p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }

cand_name() {
  [[ "$1" =~ ^[a-z0-9][a-z0-9-]{0,31}$ ]] || lab_die "invalid candidate name '$1' (lower-case letters, digits, dashes; at most 32)"
  echo "$1"
}
cand_project() { echo "rshlab-cand-$1"; }
cand_compose() {
  local name="$1"; shift
  local dir="$CAND_ROOT/$name"
  [[ -f "$dir/compose.yaml" ]] || lab_die "candidate '$name' is not up (no $dir/compose.yaml)"
  docker compose --project-directory "$dir" -f "$dir/compose.yaml" -p "$(cand_project "$name")" "$@"
}

# First free 10.231.N.0/24 with N in 200..254 (references use small N).
free_subnet() {
  local used n
  # shellcheck disable=SC2046  # one network id per word
  used="$(docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' $(docker network ls -q) 2>/dev/null | tr ' ' '\n')"
  for n in $(seq 200 254); do
    grep -qx "10.231.$n.0/24" <<<"$used" || { echo "$n"; return 0; }
  done
  lab_die "no free 10.231.N.0/24 for a candidate (N 200-254 all in use)"
}

# Rewrites a reference target definition for the candidate: ref, description, service ports,
# product.deployment. Everything else (host, persona facts, product identity) is kept.
rewrite_target() {
  local src="$1" name="$2" net="$3" compose_rel="$4" ports="$5" endpoints="$6" like="$7"
  awk -v name="$name" -v net="$net" -v compose="$compose_rel" -v ports="$ports" \
      -v endpoints="$endpoints" -v like="$like" '
    BEGIN {
      n = split(ports, p, " ");
      for (i = 1; i <= n; i++) { split(p[i], kv, "="); pub[kv[1]] = kv[2] }
      m = split(endpoints, e, " ");
    }
    function deployment(indent,   i) {
      print indent "compose: " compose
      print indent "service: gateway"
      print indent "network: " net
      for (i = 1; i <= m; i++) { split(e[i], kv, "="); print indent "internal_" kv[1] ": gateway:" kv[2] }
      print indent "published_via: \"lab candidate gateway (socat) to 127.0.0.1 of the host; the candidate sees clients as the host side of Docker'"'"'s host networking\""
    }
    /^ref:/ { print "ref: cand-" name; next }
    /^description:/ { print "description: \"candidate " name " behind the lab gateway, persona of " like "\""; next }
    /^[a-z_]+:/ { in_services = ($1 == "services:"); in_product = ($1 == "product:"); in_dep = 0 }
    in_product && /^  deployment:/ { print; deployment("    "); in_dep = 1; next }
    in_dep && /^    ([a-z_]+:|#)/ { next }
    in_dep && /^      / { next }
    in_dep && /^  [a-z_]+:/ { in_dep = 0 }
    in_services && /^  [a-z0-9_]+:/ {
      svc = $1; sub(/:$/, "", svc)
      if (!(svc in pub)) next
      line = $0; sub(/port: [0-9]+/, "port: " pub[svc], line); print line; next
    }
    { print }
  ' "$src"
}

minimal_target() {
  local name="$1" net="$2" compose_rel="$3" ports="$4" endpoints="$5" host="$6"
  local kv
  echo "# Lab candidate $name (lab/candidate.sh), lab/corpus/FORMAT.md v1 form."
  echo "ref: cand-$name"
  echo "variant: A"
  echo "description: \"candidate $name behind the lab gateway\""
  echo "product:"
  echo "  deployment:"
  echo "    compose: $compose_rel"
  echo "    service: gateway"
  echo "    network: $net"
  for kv in $endpoints; do echo "    internal_${kv%%=*}: gateway:${kv#*=}"; done
  echo "    published_via: \"lab candidate gateway (socat) to 127.0.0.1 of the host\""
  echo "host: $host"
  echo "services:"
  for kv in $ports; do echo "  ${kv%%=*}: { host: \"127.0.0.1\", port: ${kv#*=} }"; done
}

cmd_up() {
  [[ $# -ge 2 ]] || usage
  local name; name="$(cand_name "$1")"; shift
  local maps=() like="" host="localhost"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --like) like="${2:?--like needs <ref>[/<variant>]}"; shift 2 ;;
      --host) host="${2:?--host needs a name}"; shift 2 ;;
      *=*) maps+=("$1"); shift ;;
      *) usage ;;
    esac
  done
  [[ ${#maps[@]} -gt 0 ]] || lab_die "no <service>=<port>:<host-port> mapping"
  lab_require_docker
  local dir="$CAND_ROOT/$name" project; project="$(cand_project "$name")"
  if [[ -n "$(docker ps -aq --filter "label=com.docker.compose.project=$project")" ]]; then
    lab_die "candidate '$name' is already up (lab/candidate.sh down $name first)"
  fi

  local like_file="" like_label=""
  if [[ -n "$like" ]]; then
    local lref="${like%%/*}" lvar="a"
    [[ "$like" == */* ]] && lvar="$(echo "${like#*/}" | tr '[:upper:]' '[:lower:]')"
    like_file="$(lab_ref_dir "$lref")/$lvar/target.yaml"
    [[ -f "$like_file" ]] || lab_die "no target definition $like_file"
    like_label="$lref/$lvar"
  fi

  local forwards="" publish="" endpoints="" svc_ports="" m svc rest port hport pub
  for m in "${maps[@]}"; do
    svc="${m%%=*}"; rest="${m#*=}"
    [[ "$svc" =~ ^[a-z][a-z0-9_]*$ ]] || lab_die "invalid service name '$svc' in '$m'"
    [[ "$rest" =~ ^([0-9]+):([0-9]+)(@([0-9]+))?$ ]] || lab_die "invalid mapping '$m' (<service>=<port>:<host-port>[@<published-port>])"
    port="${BASH_REMATCH[1]}"; hport="${BASH_REMATCH[2]}"; pub="${BASH_REMATCH[4]:-}"
    if ! (exec 3<>"/dev/tcp/127.0.0.1/$hport") 2>/dev/null; then
      lab_log "warning: nothing accepts connections on 127.0.0.1:$hport yet (service $svc)"
    fi
    forwards="${forwards:+$forwards }$port=host.docker.internal:$hport"
    publish="$publish      - \"127.0.0.1:${pub}:$port\""$'\n'
    endpoints="${endpoints:+$endpoints }$svc=$port"
    svc_ports="${svc_ports:+$svc_ports }$svc=$port"
  done

  local n; n="$(free_subnet)"
  mkdir -p "$dir"
  cat > "$dir/compose.yaml" <<EOF
# Generated by lab/candidate.sh for candidate $name. Removed by lab/candidate.sh down $name.
name: $project

services:
  gateway:
    image: $GATEWAY_IMAGE
    entrypoint: ["/bin/sh", "/forward.sh"]
    restart: "no"
    labels:
      rshlab.checkout: "$RSHLAB_CHECKOUT"
    environment:
      FORWARDS: "$forwards"
    volumes:
      - $LAB_REFS/_shared/gateway/forward.sh:/forward.sh:ro
    extra_hosts:
      - "host.docker.internal:host-gateway"
    ports:
$publish    networks:
      lab:
        ipv4_address: 10.231.$n.10
      edge: {}

networks:
  lab:
    internal: true
    labels:
      rshlab.checkout: "$RSHLAB_CHECKOUT"
    ipam:
      config: [{ subnet: 10.231.$n.0/24 }]
  edge:
    labels:
      rshlab.checkout: "$RSHLAB_CHECKOUT"
EOF
  lab_log "candidate $name: starting $project on 10.231.$n.0/24"
  cand_compose "$name" up -d --wait --wait-timeout 120 >/dev/null

  # Published ports as Docker chose them.
  local published="" p
  for m in $svc_ports; do
    svc="${m%%=*}"; port="${m#*=}"
    p="$(cand_compose "$name" port gateway "$port" | head -n1)"
    p="${p##*:}"
    [[ "$p" =~ ^[0-9]+$ ]] || lab_die "could not read the published port of $svc ($port)"
    published="${published:+$published }$svc=$p"
  done

  local compose_rel="lab/out/candidates/$name/compose.yaml"
  local net="${project}_lab"
  if [[ -n "$like_file" ]]; then
    { echo "# Generated by lab/candidate.sh from $like_label: only ref, description, service ports and"
      echo "# product.deployment differ from the reference's target definition."
      rewrite_target "$like_file" "$name" "$net" "$compose_rel" "$published" "$endpoints" "$like_label"
    } > "$dir/target.yaml"
  else
    minimal_target "$name" "$net" "$compose_rel" "$published" "$endpoints" "$host" > "$dir/target.yaml"
  fi
  {
    for m in "${maps[@]}"; do
      svc="${m%%=*}"; rest="${m#*=}"; rest="${rest%%@*}"
      for p in $published; do [[ "${p%%=*}" == "$svc" ]] && echo "$svc 127.0.0.1:${p#*=} -> gateway 10.231.$n.10:${rest%%:*} -> host 127.0.0.1:${rest#*:}"; done
    done
  } > "$dir/ports.txt"
  cat "$dir/ports.txt"
  echo "target: ${dir#"$(dirname "$LAB_DIR")"/}/target.yaml"
}

cmd_down() {
  [[ $# -eq 1 ]] || usage
  lab_require_docker
  if [[ "$1" == "all" ]]; then
    local d
    for d in "$CAND_ROOT"/*/; do
      [[ -f "$d/compose.yaml" ]] || continue
      d="${d%/}"; cmd_down "${d##*/}"
    done
    return 0
  fi
  local name; name="$(cand_name "$1")"
  local foreign; foreign="$(lab_foreign "$(cand_project "$name")")"
  [[ -z "$foreign" ]] || lab_die "candidate '$name' was started by another checkout: left alone"
  lab_log "candidate $name: down"
  cand_compose "$name" down --volumes --remove-orphans --timeout 5
  local f
  for f in compose.yaml target.yaml ports.txt; do
    rm -f "${CAND_ROOT:?}/$name/$f"
  done
  rmdir "$CAND_ROOT/$name" 2>/dev/null || true
}

cmd_status() {
  lab_require_docker
  local d any=0
  for d in "$CAND_ROOT"/*/; do
    [[ -f "$d/ports.txt" ]] || continue
    any=1; d="${d%/}"
    echo "${d##*/}:"; sed 's/^/  /' "$d/ports.txt"
  done
  [[ $any -eq 1 ]] || echo "no candidate up"
  docker ps -a --filter 'name=^rshlab-cand-' --format '  container {{.Names}} ({{.Status}}) {{.Ports}}'
}

[[ $# -ge 1 ]] || usage
case "$1" in
  up) shift; cmd_up "$@" ;;
  down) shift; cmd_down "$@" ;;
  status) shift; cmd_status ;;
  *) usage ;;
esac
