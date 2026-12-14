# Development data platform (`deploy/dev`)

Everything the RSHoney binaries talk to, on one laptop: event bus, events
store, state store, object store and an OIDC provider, plus optional
Prometheus and Grafana. **Development only**: every credential here is public,
every port is bound to `127.0.0.1`, nothing is hardened for exposure.

```sh
just dev-up               # start and wait until healthy, then create buckets
just dev-ps               # status
just dev-env              # client settings as `export RSH_...` lines
just run rsh-api -- --help   # a binary on the host, with those settings
just dev-logs clickhouse  # follow logs
just dev-migrate          # re-apply deploy/dev/init/**/*.sql to the running stack
just dev-psql             # psql in the state store
just dev-clickhouse       # clickhouse-client in the events store
just dev-up-monitoring    # same + Prometheus and Grafana
just dev-down             # stop, keep data
just dev-reset            # stop and delete volumes (asks first)
```

Without `just` (from the repository root):

```sh
docker compose -f deploy/dev/compose.yaml --env-file deploy/dev/.env.example up -d --wait
docker compose -f deploy/dev/compose.yaml --env-file deploy/dev/.env.example run --rm s3-init
```

Compose project name: `rsh-dev` (containers `rsh-dev-<service>-1`, volumes
`rsh-dev_<name>`).

## Configuration

`.env.example` holds the development values and is checked in. To change
anything (a port that is already taken, for instance), copy it to
`deploy/dev/.env` (git-ignored); `just` prefers `.env` when it exists. Compose
refuses to start if a required variable is missing (`${VAR:?}`).

## Services

| Service | Image | Host port(s) | Role |
|---|---|---|---|
| `nats` | `nats:2.15.3-alpine` | 4222 (client), 8222 (monitoring) | Event bus, JetStream enabled (256 MB memory store, 4 GB file store) |
| `clickhouse` | `clickhouse/clickhouse-server:26.8.65.19-alpine` (LTS) | 8123 (HTTP), 9000 (native) | Events store; database `rsh` |
| `postgres` | `postgres:18.7-alpine` | 5432 | State store; database `rsh`, SCRAM auth, data checksums |
| `s3` | `rustfs/rustfs:1.0.7` | 9900 (S3 API), 9901 (web console) | S3-compatible object store |
| `s3-init` | `rclone/rclone:1.76.1` | – | One-shot: creates the buckets in `S3_BUCKETS` (profile `init`, run by `just dev-up`) |
| `oidc` | `ghcr.io/dexidp/dex:v2.46.1` | 5556 | OIDC provider (issuer `http://127.0.0.1:5556/dex`) |
| `prometheus` | `prom/prometheus:v3.17.0` | 9090 | Profile `monitoring` |
| `grafana` | `grafana/grafana:13.3.3` | 3000 | Profile `monitoring`; sign in with Dex or `admin` / `dev-only-grafana` |

All images are pinned by tag **and** digest; `just check-pins` fails on an
unpinned one. Every service has a health check, a memory limit (ClickHouse
2 GB, the rest 128–512 MB; the core stack idles at about 400 MB),
`no-new-privileges`, and log rotation. NATS, Dex, the bucket job, Prometheus
and Grafana also run with a read-only root filesystem and no capabilities.

Why RustFS for S3: MinIO stopped publishing community images in 2025, so a
maintained, permissively licensed (Apache-2.0) S3 server was needed;
RustFS is configured entirely by environment variables. Any S3 client works
against it with path-style addressing.

Why Dex for OIDC: small (~15 MB of memory), Apache-2.0, configured from one
file, and its static users carry a `groups` claim, which is enough to
exercise every role.

## Accounts

### OIDC users (Dex)

One fake account per role of [docs/05 §4](../../docs/05-admin-backend.md),
plus second approvers for the two-person rule (◐). All share the password
**`rshoney-dev-only`**. Roles travel in the `groups` claim (request the
`groups` scope).

| Email | `groups` | For |
|---|---|---|
| `viewer@rsh-dev.test` | `rsh-viewer` | Viewer |
| `analyst@rsh-dev.test` | `rsh-analyst` | Analyst |
| `intel@rsh-dev.test` | `rsh-intel`, `rsh-grant-cleartext-passwords` | Intel, with the named grant ○ for clear-text attempted passwords |
| `detection@rsh-dev.test` | `rsh-detection` | Detection |
| `deception@rsh-dev.test` | `rsh-deception` | Deception |
| `deception2@rsh-dev.test` | `rsh-deception` | Second Deception approver |
| `admin@rsh-dev.test` | `rsh-admin` | Admin |
| `admin2@rsh-dev.test` | `rsh-admin` | Second Admin approver |
| `auditor@rsh-dev.test` | `rsh-auditor` | Auditor |

### OIDC clients

| Client ID | Type | Use |
|---|---|---|
| `rsh-console` | public, authorization code + PKCE (S256 enforced) | Admin console. No registered redirect URIs: Dex accepts any `http://127.0.0.1:*` or `http://localhost:*` redirect for a public client. Browser origins on ports 5173, 4173 and 8080 may call the token endpoint (CORS). |
| `rsh-cli` | public, device authorization grant | `rsh-cli login` |
| `rsh-api` | confidential (`OIDC_API_CLIENT_SECRET`) | API audience: console and CLI may request `audience:server:client_id:rsh-api` (trusted peers) |
| `rsh-grafana` | confidential (`OIDC_GRAFANA_CLIENT_SECRET`) | Grafana sign-in; `rsh-admin` maps to Grafana Admin, everyone else to Viewer |

Discovery: `http://127.0.0.1:5556/dex/.well-known/openid-configuration`.
The issuer is the URL the browser sees; a container that needs the token
endpoint uses `http://oidc:5556/dex/...` (as Grafana does), while tokens keep
the `127.0.0.1` issuer.

### NATS users

| User | Permissions |
|---|---|
| `rsh-platform` | Everything in the `RSH` account (API, workers, CLI) |
| `rsh-farm` | Write-only (docs/02 §9): may publish, may receive JetStream acks on `_INBOX.>`; may not subscribe to anything else, nor publish to `$JS.API.>`, `$KV.>`, `$SYS.>` |

Anonymous connections are refused. Subject names belong to `rsh-bus`; tighten
the farm's publish allow-list once they are fixed.

### Stores

| Store | User / key | Password / secret |
|---|---|---|
| ClickHouse | `rsh` (access management enabled) | `dev-only-clickhouse` |
| PostgreSQL | `rsh` (superuser) | `dev-only-postgres` |
| S3 | `rsh-dev-access-key` | `dev-only-s3-secret-key` |

Buckets: `rsh-captures`, `rsh-artifacts`, `rsh-samples`, `rsh-profiles`
(`S3_BUCKETS`).

## Client settings for the binaries

`.env.example` ends with proposed `RSH_*` variables for binaries run on the
host (`just run`, `just dev-env`): `RSH_NATS_URL`, `RSH_NATS_USER`,
`RSH_NATS_PASSWORD`, `RSH_CLICKHOUSE_URL`, `RSH_CLICKHOUSE_DATABASE`,
`RSH_CLICKHOUSE_USER`, `RSH_CLICKHOUSE_PASSWORD`, `RSH_DATABASE_URL`,
`RSH_S3_ENDPOINT`, `RSH_S3_REGION`, `RSH_S3_ACCESS_KEY_ID`,
`RSH_S3_SECRET_ACCESS_KEY`, `RSH_OIDC_ISSUER`, `RUST_LOG`. They are a
proposal: crates adopt (or rename) them when they add configuration.

## Schema (init SQL)

`init/clickhouse/` and `init/postgres/` are mounted as the images'
`/docker-entrypoint-initdb.d`. Another agent owns the DDL; the READMEs there
describe the contract: files run once on an empty volume, in lexical order,
and `just dev-migrate` re-applies `*.sql` to a running stack (so statements
must be idempotent).

## Monitoring profile

`just dev-up-monitoring` adds Prometheus (7-day retention) and Grafana with
provisioned datasources (Prometheus, PostgreSQL) and one dashboard
("RSHoney dev stack"). Prometheus scrapes itself, ClickHouse (`:9363`), Dex
(`:5558`), Grafana, and RSHoney binaries on the host listed in
`prometheus/targets/rsh.yaml` (placeholder ports 9101–9104 until each binary
settles its metrics listener). Grafana makes no outbound calls (update checks,
news and plugin pre-installation are off).

## What was verified (2026-12-14, Docker 29.10.1, Compose v5.8.1, arm64)

- `just dev-up` brings every core service to `healthy` and the bucket job
  exits 0; `just dev-reset` leaves no container, volume or network behind.
- NATS: JetStream limits applied; `rsh-platform` connects; `rsh-farm` is
  refused `SUB rsh.events.test` and `PUB $JS.API.STREAM.LIST` but may
  publish; anonymous connections are refused.
- ClickHouse: database `rsh` created on first start, the init directory is
  processed, unauthenticated HTTP is refused (401), memory ~280 MB idle.
- PostgreSQL 18: SCRAM, data checksums on, init directory processed.
- S3: write, read and delete of an object with the dev key; anonymous listing
  refused (403); the bucket job is idempotent.
- Dex: full authorization-code + PKCE login for `admin`, `intel` and
  `auditor` returns ID tokens with the expected `iss`, `aud`, `email` and
  `groups`; a wrong password is refused; a non-local redirect URI is refused;
  an authorization request without PKCE ends in `invalid_request`; CORS and
  security headers present.
- Grafana: both datasources healthy, dashboard provisioned, sign-in through
  Dex gives `admin@rsh-dev.test` the Admin role and `analyst@rsh-dev.test`
  Viewer.
- `just dev-migrate` applies SQL twice without error and fails on a broken
  statement.

## Not verified, known gaps

- x86_64 hosts: images are multi-arch, but the stack was only run on arm64.
- No TLS anywhere, no MFA in Dex (Dex 2.46 has MFA support; not configured).
  Production sign-in uses the organisation's identity provider.
- No ClickHouse datasource in Grafana (needs a plugin download at start-up);
  no NATS metrics (needs `prometheus-nats-exporter`).
- RustFS web console (port 9901) was not exercised beyond start-up.
- The stack does not model zone separation (docs/07 §2.1): everything shares
  one Docker network. That belongs to the deployment code, not to dev.
