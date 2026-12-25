# Disaster recovery of the control plane (Z3) without touching the decoys

A control-plane outage does not take decoys down (docs/01, availability):
sensors keep their tunnels to the farm; farm nodes keep their last signed
desired state and kill list and spool events (`/var/lib/rsh-farm/spool`, quota
20 GB) while the bus is unreachable; Z3 never initiates towards Z0–Z2, so
rebuilding it needs no change on sensors, farm or twins.

## What the outage takes away

- **The console kill switches.** Use the infrastructure switches, which need
  only the bastion: [kill-switches.md](kill-switches.md)
  (`ansible-playbook playbooks/kill-switch.yml -e kill_scope=zone`).
- **A farm node restart** while the bus is down fails when attacker state is kept
  in the bus (`state.kind: bus_kv`): do not restart farm nodes during the
  outage unless you must.
- **Sensors that pull kill switches** (`control` in `sensor.yaml`) warn after
  5 minutes without a fresh list and go dark after
  `control.kill_max_age_secs`: one day with the default this repository ships.
  An outage longer than that takes them off the air; they come back by
  themselves. Sensors without `control` are not affected.

## Procedure

1. Freeze changes: no exposure or egress changes until Z3 is back.
2. **Before restoring anything, save the kill switches the nodes hold**: copy
   `kill-switches.last.json` and, if present, `kill-switches.additions.json` from
   the state directory of **every** farm node (`/var/lib/rsh-farm/state`): a node
   that was away may hold an older list. The payload of the first lists every
   switch with scope and target, including those engaged after the last backup; the
   second holds switches a node keeps besides that list. No such file: the node
   runs a release that does not store its kill list; take the switches from the
   exported audit log and the case notes.
   **Then, before the restored control plane starts, stop what those lists hold
   with the infrastructure switches** ([kill-switches.md](kill-switches.md)):
   they are what the restored control plane cannot release. When in doubt:
   `ansible-playbook playbooks/kill-switch.yml -e kill_scope=zone` (the decoy
   plane is then down until step 8).
3. `tofu/roots/control-plane`: plan; if the cluster is lost, apply recreates it
   (same VPC connector, same internal load-balancer addresses 10.66.3.10–13 —
   the farm's rulesets and configuration stay valid).
4. Reinstall add-ons (pinned), then `kustomize build overlays/prod | kubectl apply -f -`.
5. Restore PostgreSQL from the object store ([backup-restore.md](backup-restore.md));
   ClickHouse from its backups; NATS JetStream streams and buckets are rebuilt
   empty (attacker-created state kept in the bucket is lost).
6. **Engage again every switch made after the backup was taken** (the list of
   step 2 against `rsh kill-switch ls`):
   `rsh kill-switch engage --scope <scope> --target <target> --reason "re-engaged after restore"`.
   Do not wait: the control plane signs its list again about every 30 s, and
   once its generation passes a node's, the node drops whatever it does not
   list.
7. If a node still reports a newer list than the control plane (`ahead`), two
   people raise the generation:
   `rsh approvals request --kind killswitch.release --object generation --reason "restore"`,
   the second `rsh approvals approve <approval id>`, then
   `rsh approvals execute <approval id>`. It is refused while no node reports a
   newer list.
8. Check: every node shows the switches as applied
   (`GET /api/v1/kill-switches/{id}`, field `nodes`), then two people lift the
   infrastructure switches of step 2
   (`ansible-playbook playbooks/kill-switch.yml -e kill_scope=clear`); the farm reconnects to NATS
   and drains its spool; host telemetry flows again (6514/4317);
   `zonectl.py check-rendered` on the live manifests.
9. Do not run `site.yml` against the farm, twins or sensors as part of this
   procedure.

If the fleet signing key was lost with the control plane, nodes refuse
everything signed with a new one until its public key is installed on them
([rotate-keys.md](rotate-keys.md)). The infrastructure switches work meanwhile.
