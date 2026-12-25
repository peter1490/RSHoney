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
just demo-e2e             # the whole platform end to end: see "Local demo" below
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
`/docker-entrypoint-initdb.d`. Their SQL is generated from `crates/rsh-store`;
the READMEs there describe the contract: files run once on an empty volume, in lexical order,
and `just dev-migrate` re-applies `*.sql` to a running stack (so statements
must be idempotent).

The ClickHouse image runs the `*.sql` files of a new volume without naming a
database, so that first copy of the tables is in `default`, not in `rsh`
(seen with 26.8.65). The tables in `rsh` come from `just dev-migrate` or from
`rsh-api --migrate`.

ClickHouse asks for 262144 open files. A Docker daemon that cannot give that
many refuses to start it (`error setting rlimit type 7`): set
`CLICKHOUSE_NOFILE` in `.env` to what the daemon has (`ulimit -Hn` in a
container).

## Monitoring profile

`just dev-up-monitoring` adds Prometheus (7-day retention) and Grafana with
provisioned datasources (Prometheus, PostgreSQL), the dashboard "RSHoney dev
stack" and, in the folder "RSHoney platform", the six dashboards of the
platform's metrics (`deploy/k8s/base/monitoring/dashboards`, written by
`deploy/tools/dashboards.py`). Prometheus scrapes itself, ClickHouse (`:9363`),
Dex (`:5558`), Grafana, and the RSHoney binaries on the host listed in
`prometheus/targets/rsh.yaml` (rsh-farm `:9101`, rsh-workers `:9102`). Grafana
makes no outbound calls (update checks, news and plugin pre-installation are
off).

On a Linux host `host.docker.internal` is the docker0 address, not the host's
loopback: a binary that listens on `127.0.0.1` is not reachable from
Prometheus. Set `ops: { listen: "172.17.0.1:9102", allow_non_loopback: true }`
(9101 for the farm) to have it scraped; `deploy/tools/dashboards.py` draws
nothing that is not scraped.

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

- x86_64 hosts: the four store images ran there (`deploy/tests/backup`, 24 December
  2026); the monitoring profile and the demo were only run on arm64.
- No TLS anywhere, no MFA in Dex (Dex 2.46 has MFA support; not configured).
  Production sign-in uses the organisation's identity provider.
- No ClickHouse datasource in Grafana (needs a plugin download at start-up);
  no NATS metrics (needs `prometheus-nats-exporter`).
- RustFS web console (port 9901) was not exercised beyond start-up.
- The stack does not model zone separation (docs/07 §2.1): everything shares
  one Docker network. That belongs to the deployment code, not to dev.

## Local demo: the whole platform on this machine (`deploy/dev/demo`)

The data platform above plus `rsh-api`, `rsh-workers` and `rsh-farm`, built in
debug from the working tree and run on the host, with a demo fleet of five
decoys and a scripted attack. **Development only**, like the rest of this
directory: every listener binds `127.0.0.1`, every account and host name is
fictional, and the farm's egress stays at default-deny.

```sh
just demo-up              # build, start the stack (if not running), API, workers, farm
just demo-up --fresh      # the same, after deleting the rsh-dev volumes and the farm node's state
just demo-status          # what runs and where it listens
just demo-attack          # the scripted attack (or some steps: just demo-attack ssh ftp)
just demo-e2e             # down, up --fresh, attack, check everything through the API, down
just demo-logs farm       # follow a log: api, tls, workers, farm
just demo-console         # the console (npm run dev) against the demo's API
just demo-down            # stop what demo-up started, and nothing else
```

Without `just`: `deploy/dev/demo/demo.sh up|status|attack|e2e|logs|down` and
`deploy/dev/demo/console.sh`. `DEMO_SKIP_BUILD=1` reuses the last binaries;
`DEMO_KEEP=1 just demo-e2e` leaves the demo running after the checks;
`DEMO_COMPOSE_PROJECT` names the compose project of the dev stack (default
`rsh-dev`), so that a second stack leaves that one's volumes alone.
Requirements: Docker, cargo, Python 3 (standard library only), openssl, curl,
lsof; the OpenSSH client for the SSH step (without it the step is skipped
and the SSH checks fail);
Node.js 22 for the console.

### What runs

| Part | Where (all `127.0.0.1`) | Notes |
| --- | --- | --- |
| `rsh-api` | `:8081` | development mode; dev API key (role admin) in `.run/api-key` |
| TLS front (`lib/tls_proxy.py`) | `:8443` | the farm pulls its signed desired state over HTTPS only; local CA in `.run/tls/` |
| `rsh-workers` | `:9102` (ops) | the whole pipeline, store sinks on, demo rules in `demo/workers/` |
| `rsh-farm` | `:9101` (ops) | node `demo-farm-1`, features `svc-shell,svc-ftp,svc-mail,svc-redis,svc-postgres,svc-mysql` |
| decoys | http `:28080`, ssh `:22222`, ftp `:22121` (data `:28100-28199`), smtp `:22525`, redis `:26379`, postgresql `:25432`, mysql `:23306` | `bind_map` maps the decoys' documentation addresses (198.51.100.10-14) to loopback |

Ports are set in `demo/demo.env`. Run-time state lives in `deploy/dev/.run/`
(git-ignored): keys (fleet signing key, honeytoken keyring, credential keys),
rendered configuration, logs, pids, copies of the binaries, attack manifests.
`demo down` stops the components it recorded and stops the stack only when
`demo up` started it (`.run/stack-started-by-demo`); a failed `demo up` stops
what it started. Volumes are deleted only by `--fresh` (and by `demo-e2e`), together
with the farm node's state (`.run/farm/state` and its spools): a node that kept the kill list of
a deleted control plane would refuse the lists of the new one.

Start-up order: migrations (`rsh-api --migrate`, retried while the stores
settle), the API, the TLS front, `lib/seed.py` (registers the profile
version, releases kill switches an earlier run left engaged, `rsh fleet
apply` of `demo/fleet.yaml.tmpl`, publishes the desired state, issues the
node credential, mints the honeytoken the attack plants), the workers, then
`rsh-farm --check` and the farm.

The decoys' personas, descriptors and detection rules under `demo/` are
illustrative and marked `UNVERIFIED — not captured from a reference system`;
the profile is the `illustrative-gateway` fixture of `rsh-profile`.

### The attack (`demo/attack`)

Only ever targets `127.0.0.1`; uses `curl` and `ssh` when installed and plain
sockets otherwise. Each run writes `.run/attack/<run>/manifest.json`: every
connection's exact client bytes, every credential tried and whether it was
right, uploads with their SHA-256. Steps:

- **http**: a scan with exploit-shaped requests (`.env`, `.git/config`, path
  traversal, SQL injection, an SSRF-style `?url=` to a documentation address,
  JNDI and Shellshock user agents), basic-auth guessing, and the planted honey
  API key presented to an export URL;
- **ssh**: six wrong passwords, then the persona's account with commands;
- **ftp**: anonymous login, then a honey account, `LIST` and `STOR` of a script;
- **redis**: `INFO`, `AUTH` guesses, the `CONFIG SET dir/dbfilename` + `SET`
  + `SAVE` file-drop sequence, `REPLICAOF` to a documentation address and back;
- **smtp**: an open-relay probe, then `STARTTLS` and `AUTH PLAIN`;
- **postgresql** (SCRAM and MD5) and **mysql** (native and caching_sha2):
  wrong and right logins, then queries.

### What `just demo-e2e` checks

One line per check, `PASS`, `FAIL`, `GAP` (a known platform gap, with its
reason) or `SKIP`; the exit status is non-zero when any check fails. All
through the API with the dev key, except the kill-switch release, which the
API reserves to people (two Dex users sign in with authorization code + PKCE).

| Check | What it asserts |
| --- | --- |
| `live.stream_during_attack` | `GET /api/v1/live/sessions` (server-sent events) delivered decoy sessions while the attack ran |
| `session.<protocol>` | sessions exist for each of the seven protocols |
| `recording.withheld_without_grant`, `recording.withheld_after_grant` | the capture of a session with a credential is refused to the development key, and again once the grant below is revoked |
| `recording.<protocol>` | to a person of the intel role with a named grant for `credentials.cleartext`: the session's recording manifest and `wire.pcapng` download (digests verified), and the client byte stream in the capture equals what the attack sent (SSH: the identification line; the rest is encrypted) |
| `credentials.captured` | every attempt the attack made is captured, right ones `accepted`, wrong ones not |
| `credentials.one_record_per_attempt` | one stored attempt per attempt made, a MySQL login that switches plugin included |
| `credentials.patterns_served`, `.directory_matches_served`, `.honey_credentials_served` | the API serves the attack's credential patterns, the directory matches of the names tried and the use of the planted credential |
| `credentials.reveal_refused` | clear-text reveal without a named grant answers 403 `grant_required` |
| `alerts.raised_by_rules` | alerts raised by `low.bruteforce`, `low.credential-attempt`, `med.file-dropped` and `high.honeytoken-trip`, each naming its rule |
| `actors.clustered` | the attacking source is clustered into actors spanning several sessions |
| `artifacts.ftp_upload` | the uploaded file is an artifact with the same SHA-256 and size, and its sample is held |
| `feeds.pipeline_entries_served` | the pipeline's feed lists the attack's indicators and the uploaded sample |
| `honeytoken.trip_recorded` | the honey API key's use is a token trip on that token |
| `honeytoken.trip_names_place` | the trip read through the API names the token's placement, which is on web-01 |
| `cli.sessions_search_and_get` | `rsh sessions search` and `rsh sessions get` work with the dev key |
| `killswitch.engage_stops_decoy` | `POST /api/v1/kill-switches` on the web decoy: the farm stops listening within seconds and refuses connections |
| `killswitch.release_two_person` | release requested by one person, approved by another, executed: the decoy listens again |
| `audit.sensitive_reads` | the audit log holds the evidence downloads and the refused reveal the checks made |
| `console.list_operations_contract` | the console's live contract test (`console/src/api/live.contract.test.ts`): every list operation the console's modules use, through the console's HTTP transport, validated against the contract (`SKIP` when the console's dependencies are not installed) |

### What the demo proves, and what it does not

It proves that the pieces fit: the farm pulls and verifies a signed desired
state from the API, serves seven protocols, records sessions to the object
store and publishes events on NATS; the workers turn them into sessions,
credentials, alerts, actors, artifacts and token trips in the stores; the API
serves all of it, enforces grants and two-person release, audits reads and
streams live sessions; the CLI and the console's transport work against it.
Two consecutive clean starts pass every check (see below).

It does not prove:

- fidelity: the personas, profile and rules are illustrative, written from
  memory; nothing here says a decoy is indistinguishable from a real product;
- the edge path (`rsh-edge`, sensors, tunnels), twins, the sandbox, sharing
  feeds, reports, integrations, retention: not exercised;
- scale, memory under load, or behaviour across restarts of a running demo;
- the console's pages in a browser: `demo.sh` does not drive them. Two scripts
  of the console do, by hand, against a running demo (`console/README.md`);
- production settings: no TLS between components except the farm's pull,
  development API key, public credentials, one host.

### Verified (2026-12-25, Linux x86_64, Docker 29.10.1)

`demo.sh e2e` from empty volumes on the merged tree: 34 passed, 0 failed, 0
known gaps, 0 skipped. The Docker daemon there may open 20000 files at most, so
it ran with `CLICKHOUSE_NOFILE=20000`.

### Verified earlier (2026-12-23, macOS arm64, Docker 29.10.2)

`demo.sh e2e` from empty volumes on the merged tree: 33 passed, 0 failed, 1
known gap (the MySQL double count, closed since), 0 skipped. On a disk that does not tell `KILL` from `kill`, as macOS's by
default, the farm had held every decoy: its kill file and its kill directory now
have different names.

### Verified earlier (2026-12-16)

`just demo-e2e` twice in a row from a clean start: 26 passed, 0 failed, 0
gaps each time (two to three minutes each with warm build caches); afterwards no
demo process, no listener on the demo ports and no `rsh-dev-*` container
remained. Every listener the demo starts was checked with `lsof` to bind
`127.0.0.1` only.

### Known issues

- A password equal to its user name (`ubuntu`/`ubuntu`) makes the credential
  scrubber redact the user name of that attempt too (`[redacted]`): the
  conservative choice, kept; the check matches such attempts last.
- The contract describes `Surface.transport`'s default (`tcp`) in prose only,
  so `rsh fleet plan` sees a difference unless a definition spells
  `transport: tcp` out; the demo fleet does.
- `rsh-farm`'s recorder stores uploaded files in the captures bucket only; the workers copy a sample into the
  artifacts bucket when the malware stage reads it.
