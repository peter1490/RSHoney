# Farm node and twin host upgrade (with drain)

Security updates install automatically (`unattended-upgrades`); reboots of
farm nodes and twin hosts are never automatic (`base_auto_reboot: false`).

## Order of a release

Upgrade the readers of the control plane's documents before the control plane.
A farm node refuses a desired-state document that holds a field it does not know
(`rsh_core::fleet` denies unknown fields), so a newer control plane in front of
older farm nodes leaves them on their last document. A sensor ignores fields it
does not know.

0. **Back up** the control plane ([backup-restore.md](backup-restore.md)); note
   the running versions and image digests. This is what a rollback returns to.
1. **Farm nodes** (below), one at a time. They are the sensors' tunnel hub, so
   they also come before the sensors: a hub refuses a heartbeat that holds a
   field it does not know (a problem name it does not know it accepts), and a
   sensor whose heartbeats go unacknowledged rolls back the configuration it
   applies.
2. **Control plane** (rsh-api, then rsh-workers). Migrations run first
   (`rsh-api --config <file> --migrate`; the `migrate` service on a single
   host). It signs the desired state and the kill list again as nodes pull them.
3. **Sensors**, in the same window, by new images
   ([replace-compromised-sensor.md](replace-compromised-sensor.md) has the
   commands).
4. **Twin hosts** (below).

A release whose notes ask for the control plane first (a node that needs
something only a newer control plane serves) is the exception: then the control
plane, and farm nodes right after it.

After each step: no `RshDesiredStateRefused`, `RshFarmKillListStale` or
`RshQuarantinedEvents`, farm `/readyz` ok, `GET /api/v1/farm-nodes` shows every
node on the new generation.

## Rollback

The reverse order: sensors, control plane, farm nodes.

1. **Sensors**, by the previous image, before their hubs go back: a newer sensor
   in front of an older farm node is what the order above avoids. They may stay
   only if the release left the heartbeat as it was; they read the documents of
   the older control plane too.
2. **Control plane** back to the previous version, so that nothing newer is
   signed any more. If the upgrade applied a database migration (the output of
   `--migrate` names each one), the previous version's `--migrate` refuses the
   database, and running on it anyway is untested: restore the backup taken in
   step 0
   ([backup-restore.md](backup-restore.md)), then see
   [kill-switches.md](kill-switches.md), "After restoring the control plane from a
   backup". Switches engaged since the backup must be engaged again. On a single
   host the restore leaves the farm stopped until its step 8; elsewhere stop what
   the nodes hold before the restored control plane starts, as described there.
3. Publish once (`POST /api/v1/desired-state/publish`): documents are stored
   signed, and the last one may hold fields the old nodes refuse.
4. **Farm nodes**, one at a time, with the previous packages or image. A node
   whose stored document it cannot read serves nothing until it pulls a current
   one; that takes seconds with the control plane up.

## Hosts

```sh
ansible-playbook playbooks/farm-upgrade.yml --limit farm --check
ansible-playbook playbooks/farm-upgrade.yml --limit farm
ansible-playbook playbooks/farm-upgrade.yml --limit twin_host
```

One host at a time (`serial: 1`, stop at first failure):

- **Farm node**: stopping the service drains it. rsh-farm stops accepting, lets
  sessions finish for `limits.drain_deadline_ms` (10 s unless `farm_config`
  says otherwise), cancels the rest and flushes its events. Sensors move its
  sources to the other farm nodes of their list once the tunnel is silent for
  `tunnel.dead_after_secs`. With a single farm node, the decoys behind sensors
  do not answer while it is down.
- **Twin host**: the twin agent is stopped if the host has one; after the reboot
  the egress self-test must pass (on a host with slots, `twin-net.sh check`).
- **Farm with its own twins** (`farm_twin_slots_enabled`): its twins end with
  the drain and the reboot, and the slots and the agent come back at boot. Put a
  new image in `twin_slots_image_dir` before the run; the role checks its digests
  and the farm restarts with them.
- Then: upgrade packages, converge `base` and the role, reboot, start the
  service, wait until the farm node answers `/readyz`. A node with a kill switch
  engaged is not ready, and the play stops there.

Do not set a farm node to `draining` in the control plane to drain it: nodes
read that state as a kill (kill-switches.md) and cut their sessions at once.

To give sessions longer, raise `limits.drain_deadline_ms` through the farm
role's variables; the unit's stop timeout follows it. The same value is how long
sessions of a removed decoy may run, so keep it short unless an upgrade needs it.

Twin images and VM monitors are updated with the twin pool (rsh-twin), not here.
Kernel or nftables major upgrades: run `deploy/validate.sh nft-syntax twin-egress`
with the new nftables version first.
