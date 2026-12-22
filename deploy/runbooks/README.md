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

Incidents (docs/07 §7). Each starts from an alert or a report:

| Runbook | When |
|---|---|
| [containment-breach.md](containment-breach.md) | Anything from a decoy or twin reached something it must not |
| [compromised-platform-component.md](compromised-platform-component.md) | A part of the platform other than a sensor is suspected compromised |
| [internal-decoy-hit.md](internal-decoy-hit.md) | An internal (T3) decoy was touched |
| [honeytoken-in-production.md](honeytoken-in-production.md) | A honeytoken was used against a real system |
| [burned-decoy.md](burned-decoy.md) | A decoy has been identified as one |
| [candidate-unknown-flaw.md](candidate-unknown-flaw.md) | An attack that matches no known flaw |
| [missing-signal.md](missing-signal.md) | A scrape target is missing or down, or a farm node is silent |
| [abuse-complaint.md](abuse-complaint.md) | A third party says a decoy address abused them |
| [public-breach-claim.md](public-breach-claim.md) | Someone publishes data they say they took from us |
| [evidence-export.md](evidence-export.md) | Hand evidence to legal or law enforcement, or the recorder fails |

Conventions: commands run from the bastion unless stated; `<env>` is `prod`
or `dev`; every change to exposure or egress needs two people (docs/07 §4);
`apply` only after a reviewed, encrypted plan file.
