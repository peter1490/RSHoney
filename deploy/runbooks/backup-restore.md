# Backup and restore

| What | Single host (deploy/compose) | Cluster | Retention lock (cluster) |
|---|---|---|---|
| PostgreSQL (state store) | `rsh-backup.sh` (logical dump) | CloudNativePG base backups daily + continuous WAL, `backups` bucket | GOVERNANCE 35 days (`retentionPolicy: 35d`) |
| ClickHouse (events) | `rsh-backup.sh` (`BACKUP DATABASE`) | `BACKUP DATABASE … TO S3(…)` nightly (operator job, to add) | GOVERNANCE 35 days |
| NATS JetStream (events in flight, farm state) | `rsh-backup.sh` (files of the stopped server) | streams replicated on the cluster; `nats account backup` before an upgrade (untested here) | — |
| Object store (recordings, artefacts, exports, profiles) | `rsh-backup.sh` (object copy) | provider replication; object lock | `evidence`: COMPLIANCE per docs/06 §8 |
| Keys (fleet signing, sealing, credential keys and peppers, honeytoken keyring, bundle key, local CA) | `rsh-backup.sh` (key volumes) and `.env` | secret store's own backup | — |
| Farm node memory (kill files and kill list, recordings and events not yet sent) | `rsh-backup.sh` (`farm-state`; restored into an empty volume only) | on the node; not backed up | — |
| OpenTofu state | — | bucket versioning, client-side encryption | GOVERNANCE 35 days |
| Configuration | this repository | git remote | — |

COMPLIANCE locks cannot be shortened by anyone, including us: choose the period
with the DPO before the first write (docs/07 §6).

## Single host: back up

```sh
deploy/backup/rsh-backup.sh backup /srv/rsh-backup/<date>
deploy/backup/rsh-backup.sh verify /srv/rsh-backup/<date>
```

The script stops the API, the workers and NATS while it copies, so that the four
stores are cut at one point; decoys keep answering and the farm spools its events.
It starts what it stopped again when it ends, also when it fails; a failed backup
removes its directory and exits non-zero. The directory holds **every secret of
the deployment** (`.env`, keys, captured credentials): mode 0700, encrypt it with
the organisation's tool before it leaves the host, keep it at least 35 days.
Schedule it daily from root's crontab or a systemd timer, and watch for its exit
status.

The development stack (deploy/dev):
`RSH_BACKUP_COMPOSE_FILE=deploy/dev/compose.yaml RSH_BACKUP_ENV_FILE=deploy/dev/.env RSH_BACKUP_VOLUMES= deploy/backup/rsh-backup.sh backup <dir>`
(stop the host binaries first: the script cannot).

## Single host: restore

Replaces the stores' contents with the backup's. On the same host, or a new one
with the same checkout and images (`docker compose -f deploy/compose/compose.yaml build`).

A backup is older than what is stopped now. The farm's volume (`farm-state`)
holds the kill files and the newest signed kill list, and `restore` never
replaces it while it holds something. Keep it: **no `-v` to `down`** on a host whose
farm has run.

Keeping it is not enough. The restored control plane signs its older kill list
again about every 30 s while the farm polls, each time one generation higher.
Once that passes the farm's, the farm takes the list and drops every switch the
backup does not hold, without any approval; this can take less than two minutes.
So `restore` always leaves the farm stopped with the node's kill file, which the
control plane cannot release: **no decoy serves until step 8**.

1. While the farm's volume exists, keep a copy of its kill list with the case
   notes:
   `docker compose -f deploy/compose/compose.yaml run --rm --no-deps -T --entrypoint cat init /var/lib/rsh-farm/state/kill-switches.last.json`.
2. Put the backup's `.env` in place: `install -m 0600 <dir>/env deploy/compose/.env`
   (the stores' passwords are in it; the script refuses another one).
3. `docker compose -f deploy/compose/compose.yaml down`. A store volume that has
   to be emptied (made with other passwords) is removed by name, for example
   `docker volume rm rshoney_postgres-data`. On a new host where the stack was
   started on trial, remove that trial farm's memory too
   (`docker volume rm rshoney_farm-state`), so that `restore` fills it from the
   backup: it keeps any volume that holds something. Never remove the volume of a
   farm that served the deployment.
4. `deploy/backup/rsh-backup.sh restore <dir>`: checks every checksum, restores the
   key volumes, NATS, ClickHouse, PostgreSQL and the object store, and leaves the
   four stores running. The farm comes first: a volume that holds something is
   kept (with a copy of its kill lists as
   `state/kill-switches.*.before-restore-<time>.json`), an empty one (a new host)
   is filled from the backup; either way it gets the node's kill file, also when
   a later step of the restore fails. The farm's volume is the one its container
   mounts, also one made by hand; if the compose file has a farm and nothing is
   found, the script refuses before it replaces anything.
5. `docker compose -f deploy/compose/compose.yaml up -d --wait`. If the restored
   data holds an engaged kill switch (other than on a session or the twin farm),
   `seed` says so and leaves the fleet as the backup had it.
6. [kill-switches.md](kill-switches.md), "After restoring the control plane from
   a backup": switches engaged after the backup must be engaged again. Kill files
   made by hand on a node are in neither the audit log nor the kill list:
   `tar -tf <dir>/volumes/farm-state.tar` names those of the backed-up farm
   (`./KILL`, `./kill/<decoy>`). Where `restore` kept the farm's volume, put back
   the ones that still apply and are missing there.
7. What was withdrawn after the backup is back. First rotate again the keys
   rotated since ([rotate-keys.md](rotate-keys.md); the kill file stays until step
   8, also where a rotation there ends by removing it) and revoke again the node
   credentials and accounts revoked since. Then, after the last `up`, pause again
   the decoys that were paused: each `up` runs `seed`, which sets every decoy
   `active` unless a kill switch is engaged.
8. Once steps 6 and 7 are done, two people lift the node's kill file. First look at it:
   `docker compose -f deploy/compose/compose.yaml run --rm --no-deps -T --entrypoint cat init /var/lib/rsh-farm/KILL`.
   It should say that `rsh-backup.sh restore` engaged it. Anything else means the
   farm was stopped before the restore: find out why before lifting it. Then
   `docker compose -f deploy/compose/compose.yaml run --rm --no-deps -T --entrypoint rm init /var/lib/rsh-farm/KILL`.

Check: sign in; the newest sessions before the backup are there; open a recording
of one; `rsh kill-switch ls`.

## Cluster: restore

- **State file**: restore the previous object version in the bucket;
  `tofu plan` must show no change before anything else.
- **PostgreSQL**: create a new `Cluster` with `bootstrap.recovery` from the
  object store (point in time if needed), check, switch `rsh-api` to it by
  renaming the secret; never restore over the running cluster.
- **ClickHouse**: `RESTORE` into a new database, verify counts, swap.
- **Evidence**: never restored over; read-only copies for cases.

Test restores quarterly into the `dev` environment; record durations.

## What has been tried

`deploy/tests/backup/run.sh` runs `rsh-backup.sh` against the four stores, once
as deploy/dev configures them and once as deploy/compose does (`deploy/tests/backup/run.sh compose`:
its accounts, grants, hardening and key volumes). The API, the workers and the
farm are stand-ins. It covers: seeded rows, events with their materialized views
and roll-up, a JetStream stream with a half-consumed consumer, two objects and a
key volume with its owners and modes, every volume destroyed, restored and
compared by content, then changed and restored over; a backup while files of the
farm's volume come and go; backups that fail at each store and one that is
terminated (the API and the workers run again, nothing half done is left); the
farm's volume kept, filled and half copied, left stopped each time, also by a
restore that fails part way; a farm volume made by hand, without compose's
labels; a farm that mounts no volume (refused) and a compose file without a farm.
Its parts passed on 24 December 2026 (Linux x86_64), the last two groups in a
shortened run of their own. Not covered by it: the full single-host stack with the platform running (so also not
a real farm's reading of the kill file), the cluster methods, a restore onto
another host, and sizes beyond a few megabytes (so no duration to plan with).

A restored object carries the time of the restore as its modification time: what
waits for an object to be old enough waits again from there.
