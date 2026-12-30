# Kill switches (docs/07 §2.4) — target: effective within 60 s

Anyone who can see an attack can stop it. Making the platform more exposed again takes two
people. When something fails, things stay stopped.

There are two independent ways to stop something. Use the console first; use the
infrastructure switches when the console, the control plane or a node's connection to it is
not working, or when the console reports that a switch did not reach a node.

## Console (application switches)

Engage in the console or with `POST /api/v1/kill-switches` (`scope`, `target`, `reason`).
The control plane publishes a signed list; every farm node asks for it every 5 s
(`safety.kill_list` in `farm.yaml`) and every sensor every 15 s. It is applied whether or not
the desired state can be published. With the defaults a farm switch is in force within 17 s
while the node can reach the control plane.

| Scope | Effect |
|---|---|
| Session | ends that one session and destroys its twin |
| Decoy | stops every version of the decoy: its sessions end, new ones are refused |
| Sensor / sensor group | ends the sessions of their decoys and takes the sensors' tunnel keys away |
| Twin farm | freezes the twins; Replica continues |
| Global | every node serves nothing |

The "end session" action of the console engages a session switch.

A target that does not exist is refused (`404`). A switch on something with nothing deployed
under it is accepted and says so in `notice`.

**Check that it arrived.** `GET /api/v1/kill-switches/{id}` lists under `nodes` each farm
node and sensor (the console does not show this yet):

| Status | Meaning |
|---|---|
| `applied` | it reported a list that carries the switch |
| `pending` | it polls and has not reported such a list |
| `silent` | nothing heard from it for 90 s, or ever; `reported_at` says when last |
| `ahead` | it holds a newer list than the control plane: see "After a restore" below |

`list_status` is what the node says of its list (`applied`, `stale`, `refused`, `unreachable`,
`missing`). A node that is `pending` after 60 s or `silent` has to be stopped with a switch
below. So does every node while the switch carries `publication_error` (the list could not be
published; the field goes away once a list carries the switch). `desired_state_error` alone
does not delay the switch. `not_changed` names records that could not be updated; what is
published follows the switches, not the records.

### When the nodes cannot reach the control plane

Switches made in the console then do not arrive: use the infrastructure switches below. Farm
nodes and sensors keep serving what they have and release nothing. They warn once the newest
list is 300 s old, and **stop everything once it is 24 h old**, or at once if they have never
heard one. So an outage longer than a day takes the decoys down. Farm nodes need NTP: one
whose clock is more than 300 s ahead releases nothing and reports the list as stale. The
farm settings are `safety.kill_list.max_age_ms`, `dark_after_ms` (at most 24 h) and
`max_clock_skew_ms`. The control plane signs the list again as nodes pull it; a
control plane that did not would make every node go dark after 24 h. For the
order of an upgrade see [farm-upgrade.md](farm-upgrade.md).

A farm node tells an outage from a refusal in its metrics. `rsh_farm_desired_state_unreachable`
and `rsh_farm_kill_list_unreachable` count pulls that delivered nothing (no answer, timeout,
HTTP error, broken body): an outage. `rsh_farm_desired_state_refused` and
`rsh_farm_kill_list_refused` count what arrived and was rejected, and a refused node token: check
the node's token, its clock and the signing key, and if none explains it treat the path to the
control plane as tampered with. `rsh_farm_kill_list_age_seconds` is how old the applied list is,
`rsh_farm_kill_list_stops_everything` is 1 once the node has stopped itself, and
`rsh_farm_kill_switches_unacknowledged` above 0 for more than a minute means the control plane
does not know that the node holds those switches.

**While a switch is engaged** what it stops cannot be brought back another way: the sensor
keeps its tunnel key, addresses and group, stays down and cannot be deleted (retiring it is
allowed), and nothing else may take its key or address; a stopped decoy keeps its addresses
and sensor group and cannot be deleted. Such a change is refused with `409`, naming the
switch.

### Release

Release needs a second person (approval `killswitch.release` on the switch). The request's
summary lists what comes back and what stays stopped. It puts back the states from before the
switch, except what another engaged switch still covers; anything that could not be put back
is in `not_changed`.

To leave decoys paused, the request may say
`"change": {"keep_paused": {"all": true}}` or `{"keep_paused": {"decoys": ["dcy_…"]}}`, and
the requester or the approver can add to it with
`POST /api/v1/kill-switches/{id}/keep-paused` before it is executed. A decoy left paused is
an ordinary paused decoy afterwards.

### Retired and deleted sensors

The kill list names a retired or deleted sensor, and the sensor is served a signed state that
takes it down. Once it reports that it applied this, its credential is revoked. Until then it
is listed under `nodes`. A sensor that never reports keeps its credential until it expires:
revoke it by hand (`DELETE /api/v1/node-credentials/{id}`); a refused sensor goes dark.

### A farm node that restarts

- A stored kill list that is there and cannot be used (empty, damaged, signed with a key the
  node no longer trusts) stops everything until a current list is accepted.
- The age of the last list heard is stored and carries over: restarting does not give a node
  another day.
- A kill file or kill directory that cannot be read at the first look (other than not being
  there) engages the node switch.
- A list that cannot be written to `state_dir` is applied, written again at every poll, and
  reported until it is written: a restart would not know it.

`/readyz` of the node says which of these holds.

## Infrastructure switches

Run from the bastion, in `deploy/ansible/` (`ansible.cfg` forks 10; `strategy: free`).

| Scope | Command | Effect |
|---|---|---|
| Decoy | `ansible-playbook playbooks/kill-switch.yml -e '{"kill_scope":"decoy","kill_decoys":["dcy_…"]}'` | a kill file per decoy on every farm node; rsh-farm reads the directory every second |
| Sensor / group | `ansible-playbook playbooks/kill-switch.yml -e '{"kill_scope":"sensor","kill_addresses":["<public addresses of the sensors>"]}'` | farm nodes drop the sensors' tunnels: their decoys go dark |
| Decoy plane | `ansible-playbook playbooks/kill-switch.yml -e kill_scope=zone` | farm: hub port dropped and node kill file; twin hosts and farms with their own twins: twins **contained**: a marker written, agent stopped, bridges down or slots removed (`rsh-twin-contain`) |
| Global | `ansible-playbook playbooks/kill-switch.yml -e kill_scope=all`, then power off the sensors (provider API per account) | everything above; sensors dark even if a hub were bypassed |
| Lift | `ansible-playbook playbooks/kill-switch.yml -e kill_scope=clear` (two people, after review) | removes every rule and every kill file, including ones made by hand; restarts rsh-farm after a node kill, which re-arms the twin gate. Contained twins **stay contained** |
| Lift the twins too | `ansible-playbook playbooks/kill-switch.yml -e kill_scope=clear -e kill_clear_twins=true` (two people, after review) | all of the above, then removes the containment marker and starts the slots and the agent again (bridge host: brings its bridges up) |

**Read the end of the run.** Every measure is tried whatever the others did, the drop rules
first. A host where anything was not done fails with `NOT EVERYTHING WAS DONE ON THIS HOST`
and the list. A value that is not an address or a decoy id is named there; the other values
are acted on. An inventory without a host in the group `farm` fails the run.

Stopping one decoy **cannot be done with a firewall rule** on the farm: its addresses only
appear inside the sensors' WireGuard tunnels, which end inside rsh-farm (there is no TUN
device to filter). It is done by the file. `kill_addresses` with `kill_scope=decoy` adds a
drop rule as well, which matters only for a decoy that the host's own network carries.

The files are only read if `farm.yaml` names them:

```yaml
safety:
  kill_file: /var/lib/rsh-farm/KILL
  decoy_kill_dir: /var/lib/rsh-farm/kill
```

The playbook ends by checking this and fails a decoy kill on a node that would ignore it
(`DECOY NOT STOPPED HERE`). The `farm` role writes both; a `farm.yaml` made another way has to
name them.

A switch lifted here does not release an application switch, and the other way round.

Automatic: a failed twin egress self-test, or a failed slot check, triggers
`rsh-twin-contain`; a recorder or containment failure on a farm node closes its twin gate
(Replica continues).

## Contained twins stay contained until an operator lifts it

`rsh-twin-contain` (the playbook's `zone` and `all`, a failed slot check or egress self-test,
or `systemctl start rsh-twin-contain.service` by hand) first writes
`/var/lib/rsh-twin-contained`: one line, when and why. While that file is there, neither the
slots nor the twin agent start: not with a restart of rsh-farm or of the host firewall, not
with a converge (the `twin_slots` role says so and leaves them), not after a reboot. So a
failed check is looked at before twins run again.

A failed slot check is one that found the slots not as made, or ran for more than 3 minutes. A
check stopped while it runs, by a restart of the slots or of the host firewall or by a
shutdown, is not one. A converge that changes the slot script or its configuration lets a
running check finish and stops the slots before it writes: if it is cut off there, the slots
stay down until the next converge or a start of `rsh-twin-net.service`. By hand, do the same:
`systemctl stop rsh-twin-net.service` before editing `/etc/rsh/twin-net.conf` or replacing
`/usr/local/sbin/twin-net.sh`, or the next check contains the host.

Read why, on the host, then lift it with `kill_clear_twins=true` above, or by hand:

```sh
cat /var/lib/rsh-twin-contained
rm /var/lib/rsh-twin-contained
systemctl reset-failed
systemctl start rsh-twin-net.service rsh-twin-agent.service
```

On a separate slot host there is no agent: start `rsh-twin-net.service` alone. On a bridge
host, after removing the file, reboot it, or bring its bridges up and start the agent. A
`journalctl -t rsh-twin-contain` line saying the marker is **not written** means the next
reboot brings the twins back: keep the host down or free its disk first.

## Without Ansible (bastion down)

On each farm node, as root:

| To stop | Command |
|---|---|
| One decoy | `install -D -m 0644 /dev/null /var/lib/rsh-farm/kill/<dcy_id>` |
| Everything on the node | `touch /var/lib/rsh-farm/KILL` |
| Everything, if `farm.yaml` names no kill file | `systemctl kill -s SIGUSR1 rsh-farm`, or `systemctl stop rsh-farm` |
| A sensor's tunnel | `nft add element inet rsh_kill addr4 '{ 203.0.113.5/32 }'` (`addr6` for IPv6) |
| Every tunnel | `nft add rule inet rsh_kill input udp dport 51820 drop` |

The twins only, on a twin host or a farm node with its own: `systemctl start rsh-twin-contain`
(it lasts, see above). Last resort: provider console power-off.

**The `nft` commands change only the running kernel: a reboot loses them.** The next run of
the playbook (any scope but `clear`) reads the live table, keeps them and records them in
`/etc/nftables.d/10-rsh-kill.nft`, which makes them survive a reboot. So once the bastion is
back, run it.

A SIGUSR1 kill lasts until rsh-farm restarts; a kill file lasts until it is removed, and
after removing the node kill file rsh-farm needs a restart to use twins again.

## After restoring the control plane from a backup

The restored control plane holds an older list than the nodes. At first they keep every
switch they have and show as `ahead` in the console. **That does not last.** The control
plane signs its list again about every 30 s while a node polls, each time one generation
higher. After about (generation gap x 30 s), possibly less than two minutes, the nodes take
the restored list and drop every switch the backup does not hold: no approval is asked, and
they show as `applied`.

So hold what is stopped with something the control plane cannot release, **before the
restored control plane starts**:

- Single host: `restore` puts the node's kill file on the farm itself
  ([backup-restore.md](backup-restore.md)).
- Elsewhere: save the nodes' kill lists, then run the infrastructure switches above for what
  they hold, or `kill_scope=zone` when in doubt. They cover sensor switches as far as the
  farm goes; a sensor you do not trust is also powered off at the provider.

1. Engage again every switch made after the backup was taken. A copy of a farm node's kill
   list made before the restored control plane started names them (the payload lists every
   switch with its scope and target); the node's own `kill-switches.last.json` is replaced
   once it takes the restored list. Single host, the list as it was at the restore:
   `docker compose -f deploy/compose/compose.yaml run --rm --no-deps -T --entrypoint ls init /var/lib/rsh-farm/state`,
   then `cat` the `kill-switches.last.before-restore-<time>.json` it shows the same way.
2. Check the restored switches (`GET /api/v1/kill-switches`).
3. One person files, a second approves and executes:
   `POST /api/v1/approvals` with `{"kind": "killswitch.release", "object_id": "generation",
   "reason": "…"}`. The list and the desired state are then published under a generation
   past anything the nodes have. It is refused while no node reports a newer list (none is
   needed then).
4. Watch `nodes` turn to `applied`. Only then do two people lift what was put in place
   before the restored control plane started (single host:
   [backup-restore.md](backup-restore.md) step 8; elsewhere `kill_scope=clear`).

If the signing key changed as well, put the new public key on the nodes first. A farm node
that restarts with a stored list it can no longer verify stops everything until it accepts a
fresh one.

## Exposure follows the address

A decoy on an address that is not private, unique-local, loopback, link-local or a
documentation range counts as internet-facing whatever its label says, and needs two people.
The organisation's own public ranges that count as internal are listed by
`GET /api/v1/fleet/internal-ranges` and changed by two people: a `decoy.exposure` request with
`object_id` `internal_ranges` and `change` `{"ranges": ["203.0.113.0/24"]}` (the whole list).

## One runbook per switch

Each: when to use it, how to engage it, how to know it works, how to lift it,
and what to do if it does not arrive. Every release of a console switch is the
same two-person request:

```sh
rsh approvals request --kind killswitch.release --object <switch id> --reason "<why it is safe>"
rsh approvals approve <approval id>   # a second person
rsh approvals execute <approval id>   # the requester
```

### Session

- **When**: one live session must end now (someone at the keyboard of a twin,
  abuse in progress).
- **Engage**: `rsh kill-switch engage --scope session --target <session id> --reason "<why>"`,
  or "end session" in the console.
- **Verify**: `rsh kill-switch get <switch id>` (`applied`); `rsh sessions get <session id>`
  shows its end.
- **Lift**: the two-person release; the ended session does not come back.
- **If it does not arrive**: stop its decoy.

### Decoy

- **When**: a decoy is misused, burned in a harmful way, or its profile misbehaves.
- **Engage**: `rsh kill-switch engage --scope decoy --target <decoy id> --reason "<why>"`.
- **Verify**: `rsh kill-switch get <switch id>`; from a test host, its port no longer
  answers.
- **Lift**: the two-person release (`keep_paused` leaves it paused).
- **If it does not arrive**:
  `ansible-playbook playbooks/kill-switch.yml -e '{"kill_scope":"decoy","kill_decoys":["dcy_…"]}'`.

### Sensor

- **When**: a sensor is suspected compromised or its address is burned.
- **Engage**: `rsh kill-switch engage --scope sensor --target <sensor id> --reason "<why>"`.
- **Verify**: `rsh kill-switch get <switch id>`; its decoys stop answering; the hub
  drops its key.
- **Then**: [replace-compromised-sensor.md](replace-compromised-sensor.md).
- **If it does not arrive**:
  `ansible-playbook playbooks/kill-switch.yml -e '{"kill_scope":"sensor","kill_addresses":["<public address>"]}'`
  and power the sensor off at the provider.

### Sensor group

- **When**: a whole site, provider account or region must stop.
- **Engage**: `rsh kill-switch engage --scope sensor_group --target <group> --reason "<why>"`.
- **Verify** and **lift** as for a sensor, for every sensor of the group.
- **If it does not arrive**: the sensor playbook run above with every address of
  the group.

### Twin farm

- **When**: a containment failure or suspected escape; a bad twin image.
- **Engage**: `rsh kill-switch engage --scope twin_farm --reason "<why>"`.
- **Verify**: `rsh_farm_twin_gate_open` is 0 on every node; the replica keeps serving.
- **Lift**: the two-person release, after the containment self-test passes
  (`ansible-playbook playbooks/twin-egress-selftest.yml`).
- **If it does not arrive**: on the hosts that run the twins
  `systemctl start rsh-twin-contain` (see "Without Ansible"). That contains them until it is
  lifted on each host.

### Global

- **When**: stop everything.
- **Engage**: `rsh kill-switch engage --scope global --reason "<why>"`.
- **Verify**: `rsh kill-switch get <switch id>`; every node `applied`; no decoy
  answers from outside.
- **Lift**: the two-person release; check the fleet view before it: what was
  paused before stays paused.
- **If it does not arrive**: `ansible-playbook playbooks/kill-switch.yml -e kill_scope=all`,
  then power off the sensors.

### Infrastructure: zone, all, clear

- **zone** stops the decoy plane (farm and twin hosts) and keeps the sensors;
  **all** adds the sensors (power them off at the provider as well).
- **Verify**: the end of the run lists what was not done; on each node
  `curl -s http://127.0.0.1:9101/readyz` says why it is not ready.
- **clear** (two people, after review) removes every rule and kill file,
  including ones made by hand. It does not release a console switch, and leaves contained
  twins contained: add `kill_clear_twins=true` to bring them back.

## Monthly drill (docs/07 §7.9)

1. Pick a test decoy; start a probe from an external test host
   (`nc -vz <decoy> 22` every second), record T0.
2. Engage the decoy switch in the console; record when the probe stops answering (T1).
   Pass if T1 − T0 ≤ 60 s. Release it.
3. Repeat with the playbook (`kill_scope=decoy`), then `clear`.
4. Same for one sensor, then `zone` on a non-production window; verify the twin bridges are
   down and the self-test status file reports `fail`.
5. Clear; verify decoys answer again and the twins are still contained. Clear with
   `kill_clear_twins=true`; verify `rsh-twin-egress-selftest` (slot host: `twin-net.sh check`)
   passes.
6. Record the times and anything that needed a manual step.

## What has been tried

Not on real hosts: none exist, and no times were measured. The playbook runs against one
machine in a container with its own network namespace
(`deploy/ansible/tests/kill-switch-test.sh`): files and permissions, the nftables table,
full file systems, hand-made drops, a bad value, a wrong inventory, the containment marker
under `clear`. The service restart and `rsh-twin-contain` steps are skipped there; containment,
what must not undo it and both ways of lifting it were tried on 29 December 2026 on a
systemd-nspawn machine with role `farm` and twin slots. The commands under "Without Ansible" have only
been tried as far as that test uses them. The restore procedure is covered by API tests, not
tried with a real backup of a running platform; what `rsh-backup.sh restore` does with the
farm's volume is tested with a stand-in farm (`deploy/tests/backup/run.sh`).
