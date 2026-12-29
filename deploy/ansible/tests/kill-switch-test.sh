#!/usr/bin/env bash
# Runs playbooks/kill-switch.yml against one machine: a container with its own
# network namespace (no network at all), so that nft changes only its ruleset.
# The kill directory and /etc/nftables.d are small file systems of their own, to
# be filled. Skips (exit 77) when Docker or the image is missing:
#   docker build -t rsh-deploy-killswitch:local -f kill-switch.Dockerfile .
# Usage: kill-switch-test.sh [IMAGE [CONTAINER-NAME]]
# The systemd steps (rsh-farm restart, rsh-twin-contain) are skipped.
set -u
if [ "${1:-}" != --inside ]; then
  HERE=$(cd "$(dirname "$0")" && pwd)
  DEPLOY=$(cd "$HERE/../.." && pwd)
  IMAGE=${1:-rsh-deploy-killswitch:local}
  NAME=${2:-rsh-deploy-killswitch-$$}
  command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1 || { echo "SKIP: Docker not available"; exit 77; }
  docker image inspect "$IMAGE" >/dev/null 2>&1 || { echo "SKIP: image $IMAGE not present"; exit 77; }
  trap 'docker rm -f "$NAME" >/dev/null 2>&1' EXIT INT TERM
  timeout 600 docker run --rm --name "$NAME" --network none --cap-add NET_ADMIN --memory 1g \
    --tmpfs /var/lib/rsh-farm:size=1m --tmpfs /etc/nftables.d:size=64k \
    -v "$DEPLOY:/deploy:ro" "$IMAGE" bash /deploy/ansible/tests/kill-switch-test.sh --inside
  exit
fi

export ANSIBLE_HOME=/tmp/ansible ANSIBLE_LOCAL_TEMP=/tmp/ansible ANSIBLE_REMOTE_TEMP=/tmp/ansible
export ANSIBLE_CONFIG=/deploy/ansible/ansible.cfg
PB=/deploy/ansible/playbooks/kill-switch.yml
TABLE_FILE=/etc/nftables.d/10-rsh-kill.nft
STATE=/var/lib/rsh-farm
D1=dcy_01h455vb4pex5vsknk084sn02q
D2=dcy_01h455vb4pex5vsknk084sn02r
mkdir -p /etc/rsh/farm
cat >/tmp/inventory.yml <<Y
all:
  children:
    farm:
      hosts:
        farm-test: {ansible_connection: local, ansible_python_interpreter: /usr/bin/python3}
Y
FAILS=0
pass() { echo "PASS $1"; }
flunk() { echo "FAIL $1"; FAILS=$((FAILS + 1)); }
pb() { # expected(ok|fail) label extra...
  local want=$1 label=$2
  shift 2
  ansible-playbook -i "${INVENTORY:-/tmp/inventory.yml}" "$PB" --skip-tags service \
    -e ansible_become=false "$@" >"/tmp/$label.log" 2>&1
  local rc=$?
  if { [ "$want" = ok ] && [ $rc -eq 0 ]; } || { [ "$want" = fail ] && [ $rc -ne 0 ]; }; then
    pass "$label (rc=$rc)"
  else
    flunk "$label (rc=$rc, wanted $want)"
    tail -30 "/tmp/$label.log"
  fi
}
check() { local label=$1; shift; if "$@" >/dev/null 2>&1; then pass "$label"; else flunk "$label"; fi; }
table() { nft list table inet rsh_kill; }
in_table() { table | grep -qF -- "$1"; }
not_in_table() { ! table | grep -qF -- "$1"; }
absent() { [ ! -e "$1" ]; }
says() { grep -qF -- "$2" "/tmp/$1.log"; }
reset() { nft flush ruleset; rm -rf "$STATE"/* "$STATE"/.[!.]* /etc/nftables.d/* 2>/dev/null; true; }
kill_decoy() { pb "$1" "$2" -e "{\"kill_scope\":\"decoy\",\"kill_decoys\":[$3]}" "${@:4}"; }

echo "## bad requests change nothing"
pb fail no-scope
pb fail decoy-without-ids -e '{"kill_scope":"decoy"}'
pb fail decoy-only-addresses -e '{"kill_scope":"decoy","kill_addresses":["198.51.100.130/32"]}'
kill_decoy fail decoy-path '"../../etc/passwd"'
pb fail decoy-string -e kill_scope=decoy -e kill_decoys=$D1
pb fail sensor-without-addresses -e '{"kill_scope":"sensor"}'
pb fail everything-address -e '{"kill_scope":"sensor","kill_addresses":["0.0.0.0/0","0::/0"]}'
pb fail host-name -e '{"kill_scope":"sensor","kill_addresses":["sensor-eu-1.example"]}'
check nothing-made absent "$STATE/kill"
check no-table absent "$TABLE_FILE"

echo "## a node whose farm.yaml does not name the files"
kill_decoy fail decoy-unread "\"$D1\""
check made-anyway test -f "$STATE/kill/$D1"
check says-not-stopped says decoy-unread "DECOY NOT STOPPED HERE"

printf 'safety:\n  decoy_kill_dir: %s/kill\n  kill_file: %s/KILL\n' "$STATE" "$STATE" >/etc/rsh/farm/farm.yaml
kill_decoy ok decoy "\"$D1\",\"$D2\"" -e '{"kill_addresses":["198.51.100.130/32","2001:db8::7/128"]}'
kill_decoy ok decoy-again "\"$D1\",\"$D2\""
check decoy-again-changes-no-file says decoy-again "changed=0"
check decoy-1 test -f "$STATE/kill/$D1"
check decoy-2 test -f "$STATE/kill/$D2"
check readable-by-rsh-farm test "$(stat -c %a "$STATE/kill"):$(stat -c %a "$STATE/kill/$D2")" = 755:644
check no-node-file absent "$STATE/KILL"
check addr4 in_table 198.51.100.130
check addr6 in_table 2001:db8::7
check no-plane not_in_table kill:plane

echo "## a sensor, then a range containing it, then spellings of the same"
pb ok sensor -e '{"kill_scope":"sensor","kill_addresses":["203.0.113.5"]}'
pb ok sensor-range -e '{"kill_scope":"sensor","kill_addresses":["203.0.113.0/24"]}'
check range in_table 203.0.113.0/24
pb ok sensor-inside-range -e '{"kill_scope":"sensor","kill_addresses":["203.0.113.5/32","::ffff:203.0.113.9","203.0.113.77/24"]}'
check older-kept in_table 198.51.100.130

echo "## drops added by hand (the runbook) survive the next run"
nft add rule inet rsh_kill input udp dport 51820 drop
nft add element inet rsh_kill addr4 '{ 198.51.100.77/32 }'
nft add element inet rsh_kill addr6 '{ 2001:db8:5::/64 }'
kill_decoy ok after-hand "\"$D1\""
check hand-hub in_table "udp dport 51820"
check hand-addr4 in_table 198.51.100.77
check hand-addr6 in_table 2001:db8:5::/64
check hand-recorded grep -q "kill-address 198.51.100.77" "$TABLE_FILE"
check hand-plane-recorded grep -q "kill-plane on" "$TABLE_FILE"
# What a reboot would load.
nft flush ruleset
check record-loads nft -f "$TABLE_FILE"
check record-has-hand in_table 198.51.100.77

echo "## one bad value does not keep the good ones"
pb fail mixed -e '{"kill_scope":"sensor","kill_addresses":["192.0.2.44","sensor-eu-1.example","192.0.2.300"]}'
check mixed-good in_table 192.0.2.44
check mixed-names-bad says mixed "sensor-eu-1.example, 192.0.2.300"
kill_decoy fail mixed-decoys "\"nonsense\",\"$D2\""
check mixed-decoy-good test -f "$STATE/kill/$D2"
check mixed-decoy-named says mixed-decoys "nonsense"

echo "## clear"
pb ok clear -e kill_scope=clear
check decoys-lifted test "$(ls -A "$STATE/kill" | wc -l)" = 0
check dir-stays test -d "$STATE/kill"
check no-addr not_in_table 198.51.100.130
check no-plane-after not_in_table kill:plane
check no-hub not_in_table "udp dport 51820"

echo "## contained twins stay contained until they are lifted by name"
MARK=/var/lib/rsh-twin-contained
echo "2026-01-01T00:00:00Z contained: test" >"$MARK"
pb ok clear-contained -e kill_scope=clear
check marker-kept test -f "$MARK"
check says-contained says clear-contained "TWINS STAY CONTAINED"
pb ok zone-contained -e kill_scope=zone
check marker-kept-by-zone test -f "$MARK"
pb ok clear-twins -e kill_scope=clear -e kill_clear_twins=true
check marker-lifted absent "$MARK"
check says-no-more test "$(grep -c 'TWINS STAY CONTAINED' /tmp/clear-twins.log)" = 0

echo "## the farm file system is full"
reset
dd if=/dev/zero of="$STATE/fill" bs=4k 2>/dev/null
check farm-full test "$(df -k "$STATE" | awk 'NR==2 {print $4}')" = 0
pb ok full-state -e kill_scope=all
check full-state-hub in_table "udp dport 51820"
check full-state-node-file test -f "$STATE/KILL"

echo "## the node file cannot be made"
reset
pb fail no-node-file -e kill_scope=all -e farm_state_dir=/nowhere/at/all
check still-cut in_table "udp dport 51820"
check still-recorded grep -q "kill-plane on" "$TABLE_FILE"
check names-the-failure says no-node-file "node kill file NOT made"

echo "## the file system of the nftables file is full"
reset
dd if=/dev/zero of=/etc/nftables.d/fill bs=4k 2>/dev/null
pb fail full-etc -e kill_scope=all
check full-etc-hub in_table "udp dport 51820"
check full-etc-node-file test -f "$STATE/KILL"
check full-etc-says says full-etc "a reboot loses it"

echo "## the decoy directory cannot be made: the address is dropped all the same"
reset
: >"$STATE/kill"
kill_decoy fail no-decoy-dir "\"$D1\"" -e '{"kill_addresses":["198.51.100.130"]}'
check no-decoy-dir-drop in_table 198.51.100.130
check no-decoy-dir-says says no-decoy-dir "decoy kill files NOT all made"

echo "## nft cannot load: rsh-farm is stopped all the same"
reset
pb fail no-load -e kill_scope=all -e farm_hub_port=notaport
check no-load-node-file test -f "$STATE/KILL"
check no-load-says says no-load "drop rules NOT loaded"

echo "## a lookup that fails is said, not taken for 'no twins here'"
reset
[ ! -e /etc/systemd ] || mv /etc/systemd /etc/systemd.aside
: >/etc/systemd # the unit's path then fails with "not a directory"
pb fail no-unit-lookup -e kill_scope=zone
check no-unit-lookup-says says no-unit-lookup "could not look for rsh-twin-contain.service"
check no-unit-lookup-cut in_table "udp dport 51820"
mv /etc/systemd /tmp/systemd.spent
[ ! -e /etc/systemd.aside ] || mv /etc/systemd.aside /etc/systemd
pb fail no-marker-lookup -e kill_scope=clear -e kill_twin_marker=/etc/rsh/farm/farm.yaml/marker
check no-marker-lookup-says says no-marker-lookup "could not look whether the twins are contained"

echo "## an inventory without farm nodes"
printf 'all:\n  hosts:\n    other: {ansible_connection: local}\n' >/tmp/other.yml
INVENTORY=/tmp/other.yml pb fail empty-inventory -e kill_scope=all
check says-nothing-stopped says empty-inventory "NOTHING WAS STOPPED ON ANY FARM NODE"
INVENTORY=/tmp/other.yml pb fail empty-inventory-decoy -e "{\"kill_scope\":\"decoy\",\"kill_decoys\":[\"$D1\"]}"

echo "## the live table listing"
cd /deploy/ansible/playbooks/filter_plugins && PYTHONDONTWRITEBYTECODE=1 python3 - <<'PY' && pass filter-functions || flunk filter-functions
import json
from rsh_kill import rsh_kill_address, rsh_kill_live
assert rsh_kill_address("203.0.113.5/32") == "203.0.113.5"
assert rsh_kill_address("::ffff:203.0.113.5") == "203.0.113.5"
assert rsh_kill_address("2001:DB8::1/64") == "2001:db8::/64"
for bad in ["", "a.example", "0.0.0.0/0", "::/0", "fe80::1%eth0", "5", None, "1.2.3.4 }; flush ruleset"]:
    assert rsh_kill_address(bad) == "", bad
listing = {"nftables": [
    {"set": {"name": "addr4", "elem": ["192.0.2.1", {"prefix": {"addr": "192.0.2.0", "len": 25}},
                                       {"range": ["198.51.100.1", "198.51.100.9"]},
                                       {"elem": {"val": "192.0.2.200", "comment": "by hand"}}]}},
    {"rule": {"chain": "input", "expr": [{"match": {"op": "==", "left": {"payload":
        {"protocol": "udp", "field": "dport"}}, "right": {"set": [51820, 4500]}}}, {"drop": None}]}},
]}
got = rsh_kill_live(json.dumps(listing), "51820")
assert got == {"addresses": ["192.0.2.1", "192.0.2.0/25", "198.51.100.1-198.51.100.9", "192.0.2.200"],
               "hub_dropped": True, "complete": True}, got
assert not rsh_kill_live(json.dumps(listing), 1)["hub_dropped"]
for unknown in ['{"nftables":[{"set":{"name":"addr4","elem":[{"new":1}]}}]}', "not json", "[]"]:
    assert rsh_kill_live(unknown, 51820)["complete"] is False, unknown
PY

echo "failures: $FAILS"
exit $((FAILS > 0))
