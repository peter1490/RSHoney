# Backup and restore

| What | Single host (deploy/compose) | Cluster | Retention lock (cluster) |
|---|---|---|---|
| PostgreSQL (state store) | `rsh-backup.sh` (logical dump) | CloudNativePG base backups daily + continuous WAL, `backups` bucket | GOVERNANCE 35 days (`retentionPolicy: 35d`) |
| ClickHouse (events) | `rsh-backup.sh` (`BACKUP DATABASE`) | `BACKUP DATABASE … TO S3(…)` nightly (operator job, to add) | GOVERNANCE 35 days |
| NATS JetStream (events in flight, farm state) | `rsh-backup.sh` (files of the stopped server) | streams replicated on the cluster; `nats account backup` before an upgrade (untested here) | — |
| Object store (recordings, artefacts, exports, profiles) | `rsh-backup.sh` (object copy) | provider replication; object lock | `evidence`: COMPLIANCE per docs/06 §8 |
| Keys (fleet signing, sealing, credential keys and peppers, honeytoken keyring, bundle key, local CA) | `rsh-backup.sh` (key volumes) and `.env` | secret store's own backup | — |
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
The directory holds **every secret of the deployment** (`.env`, keys, captured
credentials): mode 0700, encrypt it with the organisation's tool before it leaves
the host, keep it at least 35 days. Schedule it daily from root's crontab or a
systemd timer, and watch for its exit status.

The development stack (deploy/dev):
`RSH_BACKUP_COMPOSE_FILE=deploy/dev/compose.yaml RSH_BACKUP_ENV_FILE=deploy/dev/.env RSH_BACKUP_VOLUMES= deploy/backup/rsh-backup.sh backup <dir>`
(stop the host binaries first: the script cannot).

## Single host: restore

Replaces the stores' contents with the backup's. On the same host, or a new one
with the same checkout and images (`docker compose -f deploy/compose/compose.yaml build`).

1. Put the backup's `.env` in place: `install -m 0600 <dir>/env deploy/compose/.env`
   (the stores' passwords are in it; the script refuses another one).
2. `docker compose -f deploy/compose/compose.yaml down` (add `-v` for empty volumes).
3. `deploy/backup/rsh-backup.sh restore <dir>`: checks every checksum, restores the
   key volumes, NATS, ClickHouse, PostgreSQL and the object store, and leaves the
   four stores running.
4. `docker compose -f deploy/compose/compose.yaml up -d --wait`.
5. Then [kill-switches.md](kill-switches.md), "After restoring the control plane
   from a backup": switches engaged after the backup must be engaged again.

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
as deploy/dev configures them and once as deploy/compose does (`run.sh compose`:
its accounts, grants, hardening and key volumes, without the RSHoney services):
seeded rows, events with their materialized views and roll-up, a JetStream
stream with a half-consumed consumer, two objects and a key volume with its
owners and modes. Every volume is destroyed, restored and compared by content;
then the stores are changed, restored over, and compared again. It passed on
24 December 2026 (Linux x86_64), the compose stores also as an ordinary member of
the `docker` group. Not tried: the full single-host stack with the platform
running, the cluster methods, a restore onto another host, and sizes beyond a
few megabytes (so no duration to plan with).

A restored object carries the time of the restore as its modification time: what
waits for an object to be old enough waits again from there.
