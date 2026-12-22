# Farm node and twin host upgrade (with drain)

Security updates install automatically (`unattended-upgrades`); reboots of
farm nodes and twin hosts are never automatic (`base_auto_reboot: false`).

## Order of a release

1. **Control plane** (rsh-api, rsh-workers). It must run the release that
   signs the kill list again periodically, not only when a switch changes,
   before any sensor with a control flow is deployed: a sensor captures
   nothing once the newest list it heard is older than
   `control.kill_max_age_secs` (one day), however healthy the control plane is.
2. **Farm nodes** (below). They are the sensors' tunnel hub.
3. **Sensors**, in the same window, by new images
   ([replace-compromised-sensor.md](replace-compromised-sensor.md) has the
   commands). A hub refuses a heartbeat that names a problem it does not know:
   an old hub with new sensors loses their heartbeats, so the hub goes first.
4. **Twin hosts** (below).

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
  the egress self-test must pass.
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
