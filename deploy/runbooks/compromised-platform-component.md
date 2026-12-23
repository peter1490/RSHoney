# Platform component compromised (docs/07 §7.2)

Anything but a sensor (that is [replace-compromised-sensor.md](replace-compromised-sensor.md)):
a farm node, the fetch proxy, the bus, a store, rsh-api, rsh-workers, the
console, the bastion, a build or a signing key. Signals: `RshDesiredStateRefused`,
`RshWorkerPanics` that follow particular input, host audit alerts, an audit-log
entry nobody can explain, a secret seen where it should not be.

`RshDesiredStateRefused` together with `RshFarmKillPathDown` is usually an outage:
rsh-farm counts a pull that gets no answer as refused. `journalctl -u rsh-farm` says
which: `pull:` is an unreachable or failing control plane
([control-plane-dr.md](control-plane-dr.md)); a signature or an older generation is
this runbook.

Who: on call plus the security lead. Two people for every release or restore.

## 1. Cut what it can reach

| Component | Cut |
|---|---|
| Farm node | `ansible-playbook playbooks/kill-switch.yml -e kill_scope=zone --limit <host>`; then revoke its credential: `GET /api/v1/node-credentials`, `DELETE /api/v1/node-credentials/{id}`; revoke its NATS user and S3 key at the bus and store |
| Twin host | [containment-breach.md](containment-breach.md) |
| Fetch proxy | `systemctl stop tinyproxy` on it: twins keep running, downloads fail |
| Bus, store, workers | scale the workload to 0 (`kubectl -n rsh-workers scale deploy/rsh-workers --replicas 0`); farm nodes spool meanwhile (`RshFarmEventBufferGrowing`) |
| rsh-api or console | close the gateway route; farm nodes and sensors keep their last signed state; use only the infrastructure kill switches |
| Administrator account or API key | disable it at the identity provider; revoke its API keys (`GET /api/v1/admin/api-keys`, `DELETE /api/v1/admin/api-keys/{id}`) |
| Bastion | remove its provider firewall admission; use provider consoles |
| Signing or sealing key | treat everything signed or sealed with it as suspect; go to §3 |

## 2. Preserve

Snapshot volumes and hosts, export logs and the audit log
(`GET /api/v1/admin/audit`) from before the suspected time, record who did
what and when. Open a case (`rsh cases create --title "compromise <component>" --severity critical`).

## 3. Rotate what it could read

Use [rotate-keys.md](rotate-keys.md). What each component holds:

- farm node: hub key, node token, bus credential, S3 write key, recorder signing
  key, decoy certificates;
- rsh-api: database, ClickHouse and S3 credentials, fleet signing key, sealing
  keys, credential keys;
- rsh-workers: database, ClickHouse and S3 credentials, credential keys, bus
  identity.

A compromised **fleet signing key** can command every node: cut with the
infrastructure switches (`kill_scope=all`), install the new public key on every
node and sensor, then sign with the new key.

## 4. Rebuild, do not clean

Build the component again from pinned images and this repository, restore data
only from backups taken before the compromise ([backup-restore.md](backup-restore.md),
[control-plane-dr.md](control-plane-dr.md)), then lift the switches.

## Done when

The entry point is closed, every secret the component could read is rotated,
evidence hashes of recordings made in the window were checked
(`GET /api/v1/sessions/{id}/custody`), and the findings are in the case.
