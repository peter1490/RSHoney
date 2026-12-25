#!/usr/bin/env bash
# Run Suricata over recorded pcaps and keep its EVE records.
#
#   capture/suricata/run.sh <image> <rules file> <out dir> <pcap>...
#
# Writes <out dir>/<pcap name>.eve.json. The targets of the capture rig are the home net, so
# rules see the client on the bridge as external.
set -euo pipefail
image="$1" rules="$2" out="$3"
shift 3
mkdir -p "$out"
home='[10.237.77.10/32,10.237.77.11/32,10.237.77.12/32,10.237.77.13/32]'
alert=outputs.1.eve-log.types.0.alert
for pcap in "$@"; do
  name="$(basename "$pcap" .pcap)"
  work="$(mktemp -d)"
  docker run --rm --name rsh-attrib-suricata --network none --memory 2g \
    -v "$(realpath "$pcap"):/in.pcap:ro" -v "$(realpath "$rules"):/in.rules:ro" \
    -v "$work:/out" "$image" \
    suricata -r /in.pcap -S /in.rules -l /out -k none \
    --set "vars.address-groups.HOME_NET=$home" \
    --set 'vars.address-groups.EXTERNAL_NET=!$HOME_NET' \
    --set "$alert.metadata.app-layer=true" \
    --set "$alert.metadata.flow=true" \
    --set "$alert.metadata.rule.metadata=true" \
    --set "$alert.metadata.rule.reference=true" \
    >"$out/$name.log" 2>&1 || { echo "suricata failed on $name, see $out/$name.log" >&2; exit 1; }
  cp "$work/eve.json" "$out/$name.eve.json"
  rm -rf "$work"
  echo "$name: $(grep -c '"event_type":"alert"' "$out/$name.eve.json" || true) alerts"
done
