# Backup and restore

| What | How | Where | Retention lock |
|---|---|---|---|
| OpenTofu state (per boundary) | bucket versioning; state is encrypted client-side | the boundary's own bucket | GOVERNANCE 35 days |
| PostgreSQL (state store) | CloudNativePG base backups daily + continuous WAL | `backups` bucket | GOVERNANCE 35 days (CNPG `retentionPolicy: 35d`) |
| ClickHouse (events) | `BACKUP … TO S3` per partition nightly (operator job, to add) | `backups` bucket | GOVERNANCE 35 days |
| Evidence (recordings, artefacts, case exports) | written once, hashed at capture | `evidence` bucket | COMPLIANCE, per docs/06 §8 (365 days placeholder) |
| Configuration | this repository + secret store backups | git remote; secret store's own backup | — |

COMPLIANCE locks cannot be shortened by anyone, including us: choose the
period with the DPO before the first write (docs/07 §6).

## Restore

- **State file**: restore the previous object version in the bucket;
  `tofu plan` must show no change before anything else.
- **PostgreSQL**: create a new `Cluster` with `bootstrap.recovery` from the
  object store (point in time if needed), check, switch `rsh-api` to it by
  renaming the secret; never restore over the running cluster.
- **ClickHouse**: `RESTORE` into a new table/database, verify counts and
  hashes, swap.
- **Evidence**: never restored over; read-only copies for cases.

Test restores quarterly into the `dev` environment; record durations.
