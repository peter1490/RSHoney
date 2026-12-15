# Runbooks

| Runbook | When |
|---|---|
| [bootstrap.md](bootstrap.md) | First build of an environment, in order |
| [add-sensor.md](add-sensor.md) | New T1 (cloud) or T3 (internal) sensor |
| [replace-compromised-sensor.md](replace-compromised-sensor.md) | A sensor is suspected compromised or burned |
| [rotate-keys.md](rotate-keys.md) | Tunnel, hub, signing, SSH CA, TLS and state keys |
| [kill-switches.md](kill-switches.md) | Stop a decoy, a sensor, the decoy plane or everything; monthly drill |
| [backup-restore.md](backup-restore.md) | State store, events, evidence; retention locks |
| [control-plane-dr.md](control-plane-dr.md) | Rebuild Z3 without touching the decoys |
| [farm-upgrade.md](farm-upgrade.md) | Patch farm nodes and twin hosts with drain |
| [pre-exposure-checklist.md](pre-exposure-checklist.md) | Before any address is exposed (docs/07) |

Conventions: commands run from the bastion unless stated; `<env>` is `prod`
or `dev`; every change to exposure or egress needs two people (docs/07 §4);
`apply` only after a reviewed, encrypted plan file.
