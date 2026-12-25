# Single-host deployment (`deploy/compose`)

The whole platform on one Docker host, with one compose file: data platform,
control plane, pipeline, farm, console and sign-in. It builds RSHoney from this
working tree.

It suits a pilot, a lab, or one site watched by a small team. It is **not** the
zoned deployment of docs/07 §2.1 (`deploy/ansible`, `deploy/tofu`, `deploy/k8s`):
here the farm, which handles attacker traffic, runs on the same host and Docker
engine as the stores. See [Limits](#limits) before exposing decoys to the
internet.

## Quick start

Requirements: Docker Engine 23+ (BuildKit) with Compose v2, `openssl`, and
8 GB of memory for the Docker engine. Run the commands from the repository
root.

```sh
deploy/compose/setup.sh                                          # once: deploy/compose/.env with fresh secrets
docker compose -f deploy/compose/compose.yaml up -d --build --wait
docker compose -f deploy/compose/compose.yaml ps -a              # init, migrate and seed show "Exited (0)"
```

The first build compiles the Rust workspace in release mode: 5½ minutes on a
14-core machine, longer on smaller ones. Later builds reuse a cache. If the
build runs out of memory, lower `RSH_BUILD_JOBS` in `.env`.

Then open **http://127.0.0.1:8080/** (use `127.0.0.1`, not `localhost`) and sign in
with an account from `deploy/compose/initial-passwords.txt`. Move both passwords
to a password manager, then delete the file.

From another machine, tunnel the console port over SSH and browse to the same
address:

```sh
ssh -L 8080:127.0.0.1:8080 honeypot-host
```

By default the decoys listen on the host's `127.0.0.1` only. To expose them, see
[Exposing the decoys](#exposing-the-decoys).

## Checking a stack

```sh
deploy/compose/check.py            # needs python3, curl, ssh on the host
```

It works through the API and Docker: service health, sign-in of both accounts,
each decoy answering as its captured product, one SSH and one HTTP attack read
back through the API, a kill switch engaged, acknowledged by the farm and
released by two people, refusal of unsigned profile bundles, the farm's egress
block and its fail-closed start. It stops
the farm for about a minute and raises alerts: run it before exposing decoys.
`check.py --list` names the steps; give some to run only those. With another
compose project name, set `COMPOSE_PROJECT_NAME`.

## What runs

| Service | Image | Role | Reachable from |
|---|---|---|---|
| `init` | `rshoney/rsh-tools` | One-shot job: fleet signing key, honeytoken keyring, credential keys, local CA and node-gateway certificate, the farm's object-store key and configuration, the profile bundle signing key and the signed bundles ([bootstrap/init.sh](bootstrap/init.sh)) | No network |
| `storage` | `rustfs/rustfs:1.0.7` | One-shot job: the farm's own object-store user, allowed to write recordings only ([bootstrap/storage.sh](bootstrap/storage.sh)) | – |
| `migrate` | `rshoney/rsh-tools` | One-shot job: `rsh-api --migrate` (store schemas, buckets), retried while the stores start | – |
| `seed` | `rshoney/rsh-tools` | One-shot job: registers the profile versions, applies the fleet with the exposure `RSH_DECOY_EXPOSURE` and holds back decoys whose exposure waits for approval, publishes the desired state, issues the farm node's credential ([bootstrap/seed.sh](bootstrap/seed.sh)) | – |
| `nats` | `nats:2.15.3-alpine` | Event bus (JetStream). Two users: platform, and one for the farm that may only publish under `rsh.farm.>` | platform, farm networks |
| `clickhouse` | `clickhouse-server:26.8` | Events store. The platform's account holds the grants of [rsh-api](../../crates/rsh-api/README.md) only ([config/clickhouse-users.xml](config/clickhouse-users.xml)) | platform network |
| `postgres` | `postgres:18.7-alpine` | State store | platform network |
| `s3` | `rustfs/rustfs:1.0.7` | Object store (recordings, artifacts). The farm has its own user | platform, farm networks |
| `oidc` | `dexidp/dex:v2.46.1` | Sign-in: two local admin accounts ([config/dex.yaml](config/dex.yaml)) | via the gateway, `/dex` |
| `gateway` | `caddy:2.11.9-alpine` | Console, API and Dex on one origin (`127.0.0.1:8080`); the API's node routes for `node-gateway` (`gateway:8444`) ([config/Caddyfile](config/Caddyfile)) | host loopback; platform network |
| `node-gateway` | `caddy:2.11.9-alpine` | The farm's only way to the control plane: TLS with the local CA, the API's `/api/v1/nodes/*` routes and nothing else ([config/node-gateway.Caddyfile](config/node-gateway.Caddyfile)) | farm network |
| `api` | `rshoney/rsh` | `rsh-api` ([config/api.toml](config/api.toml)), in the gateway's network namespace | through the gateway only |
| `console` | `rshoney/console` | Admin console (static build, [deploy/docker/console.Dockerfile](../docker/console.Dockerfile)) | through the gateway only |
| `workers` | `rshoney/rsh` | `rsh-workers`: the pipeline from the bus to the stores, and the alert rules ([config/workers.yaml](config/workers.yaml), [Alerts](#alerts)) | platform network |
| `farm-guard` | `rshoney/rsh-guard` | Host firewall rule: drops every new connection from the farm network to anything outside it; then hands the farm its configuration ([bootstrap/guard.sh](bootstrap/guard.sh)) | host network namespace (`NET_ADMIN` only) |
| `farm` | `rshoney/rsh` | `rsh-farm` with every service group: the decoys ([config/farm.yaml.tmpl](config/farm.yaml.tmpl)) | farm network; decoy ports on `RSH_DECOY_BIND` |
| `cli` | `rshoney/rsh` | Profile `tools`: the `rsh` command line | – |
| `sign` | `rshoney/rsh-tools` | Profile `tools`: signs a profile release ([Signed profiles](#signed-profiles)) | No network |

Start-up order is driven by `depends_on`: `init`, then the stores, then
`storage` and `migrate`, then the API and the workers, then `seed` (once the
API answers `/readyz`), then `farm-guard` and `node-gateway`, then the farm.
The `rshoney/rsh*` images come from one build ([rsh.Dockerfile](rsh.Dockerfile)),
which compiles `rsh-api`, `rsh-workers`, `rsh-farm` (feature `all-services`)
and `rsh` together. `rshoney/rsh-guard` is Debian with nftables and needs no
compilation.

### Networks and trust

- `platform` (internal, no route out of the host): stores, bus, Dex, console,
  gateway, API, workers.
- `farm`: the farm and the three things it may reach:
  - NATS, as a user that publishes its events under `rsh.farm.>` and reads
    and writes its own key-value bucket (`rsh-farm-state`, what attackers
    created in the decoys); it subscribes to its own reply prefix only. The
    NATS monitoring port listens on NATS's own loopback.
  - S3, as its own user (`rsh-farm-…`, key in `farm-config`). It may write and
    read objects under `sha256/` and write and delete them under `staging/` in
    the captures bucket. Nothing else: it cannot list, delete a recording,
    touch another bucket or administer the store.
  - `node-gateway`, which passes the API's node routes (`/api/v1/nodes/*`) to
    the gateway, over TLS with the local CA. The console, the rest of the API
    and Dex are not on this path.

  The gateway, the API, Dex, Postgres and ClickHouse are not on the farm
  network. The farm never receives the stores' passwords, the object store's
  root key, the fleet signing key or the credential keys: only its own
  configuration, object-store key and node token and the local CA
  (`farm-config` volume).
- Nothing leaves the farm network. `farm-guard` keeps a host nftables table,
  `rshoney_guard_<bridge>`, that drops every new connection from the farm's
  bridge (`RSH_FARM_BRIDGE`, default `rsh-farm`) to anything else: the
  internet, the host itself, other Docker networks. Connections to the decoys'
  published ports, and their replies, are not affected. It looks at the table
  every 30 s, puts it back when it is missing or changed, and leaves it in
  place when it stops; its counters show how many connections it dropped since
  the guard last started. As a second layer, the
  network has masquerading off, and the farm's DNS forwarder is an address
  nothing answers on (192.0.2.1): only the farm network's own names resolve,
  so lookups cannot carry data out either.
- The farm starts only behind that rule. Its configuration is in a volume in
  memory (`farm-run`) that `farm-guard` alone fills, once the table is in
  place. After a reboot, Docker starts containers without compose's ordering
  and the table is gone: a farm started first finds no configuration and
  restarts until the guard has done its work; with a guard that cannot install
  the table, it does not start at all.
- The gateway owns the network namespace the API and the `seed`/`cli` jobs
  share. This is why the OIDC issuer, `http://127.0.0.1:8080/dex`, works both
  for the browser (through the published port) and for the API (on its own
  loopback). rsh-api accepts a plain-HTTP issuer only on a loopback address.
- Every RSHoney container runs as uid 65532 with a read-only root filesystem,
  no capabilities and `no-new-privileges`. The runtime image has no shell.
  `farm-guard` is the exception: root with `NET_ADMIN` only, in the host's
  network namespace, read-only, running `nft` from a fixed script.

### Volumes

| Volume | Holds | Losing it means |
|---|---|---|
| `postgres-data`, `clickhouse-data`, `s3-data`, `nats-data` | State, events, recordings and artifacts, events not yet processed | Data loss |
| `control-keys` | Fleet signing key, honeytoken keyring, credential encryption keys and pepper | Sealed credentials can no longer be revealed; honeytokens no longer recognised; the farm must be re-pinned (re-run `init`) |
| `gateway-tls` | Local CA and node-gateway certificate | Re-created by `init` |
| `farm-config` | The farm's object-store key and node token | Re-created by `init`, `storage` and `seed` (the earlier object-store user is removed) |
| `farm-state` | The kill files and the newest signed kill list; the last applied desired state; recordings and events not yet sent; the recorder's chain and event numbers | **Kill files made by hand are gone: put them back before the farm starts.** Unsent recordings and events are lost; the console's switches come again with the next list |
| `farm-conf`, `farm-run` | The farm's configuration as rendered, and the copy `farm-guard` hands over (in memory) | Re-created by `init` and `farm-guard` |
| `bundle-key` | The profile bundle signing key | A new one is created: releases signed with the old key must be signed again |
| `signed-bundles` | The shipped bundles, signed | Re-created by `init` |
| `bootstrap-key` | The API's short-lived bootstrap API key (1 day, admin) | Minted again at each API start |

Back up `control-keys` together with the stores. Volume names carry the
compose project prefix (`rshoney_`).

## Signed profiles

A profile bundle can carry WebAssembly handlers, which run on the farm. The farm
accepts signed bundles only (`require_bundle_signature`), and only signatures of
this deployment's key. `init` creates that key in the `bundle-key` volume, which
the API, the workers and the farm do not mount, and signs a copy of each bundle
the stack ships. So an account with `deception.manage` can upload a release, but
cannot make the farm run it: someone with access to Docker on this host has to
sign it first.

To sign a release before uploading it (read it first: its handlers will run):

```sh
docker compose -f deploy/compose/compose.yaml run --rm -T sign <bundle/manifest.yaml >signature.yaml
mv signature.yaml bundle/signature.yaml
```

The signature covers `manifest.yaml`, which holds the digest of every other
file.

## The decoys

The fleet ([config/fleet.yaml.tmpl](config/fleet.yaml.tmpl)) is the local
demo's: five decoys on seven protocols. Each service answers with what was
captured from the real product:

| Decoy | Protocol | Answers as | Container port | Host port (`.env`) |
|---|---|---|---|---|
| web-01 | HTTP, HTTPS | Apache httpd 2.4.72 (compiled bundle and TLS behaviour, `profiles/`) | 28080, 28443 | `RSH_DECOY_HTTP_PORT`, `RSH_DECOY_HTTPS_PORT` |
| jump-01 | SSH | OpenSSH 10.0, Debian 13 package (transport) | 22222 | `RSH_DECOY_SSH_PORT` |
| files-01 | FTP (+ passive data 28100–28199) | vsftpd 3.0.5, uploads enabled, with its TLS behaviour | 22121 | `RSH_DECOY_FTP_PORT` (`RSH_FTP_DATA_MIN`/`MAX`, same on both sides) |
| mail-01 | SMTP | Postfix 3.10.13, with its TLS behaviour | 22525 | `RSH_DECOY_SMTP_PORT` |
| db-01 | Redis, PostgreSQL, MySQL | Redis 8.12.2, PostgreSQL 18.7, MySQL 8.4.13 | 26379, 25432, 23306 | `RSH_DECOY_REDIS_PORT`, `RSH_DECOY_POSTGRES_PORT`, `RSH_DECOY_MYSQL_PORT` |

The descriptors that wire them are in [catalog/services/](catalog/services/),
the decoys' world personas (names, accounts, site values) in
[catalog/personas/](catalog/personas/). The captured files are read in place
from `profiles/` and the engines' `tests/fixtures`.

web-01 is Apache and not nginx for HTTPS: the captured nginx TLS behaviour offers
HTTP/2, no HTTP/2 persona has been captured, and the farm refuses that pairing.

**Not captured, so still written from memory** (`UNVERIFIED`): the shell behind
an SSH login and its facts, which do not match the OpenSSH banner; MySQL's TLS
behaviour; the certificates; every account, host name and site value; the
farm's bounds on each service.

**No release gate passes**: none of the bundles has been shown to be
indistinguishable from its reference ([profiles/README](../../profiles/README.md)),
so `require_gate_pass` stays `false` and the profile versions are registered on
the `development` channel. What each engine does not reproduce is listed in its
crate's README. Do not count on a decoy to fool a careful attacker.

The FTP decoy has the address `RSH_DECOY_ADDRESS`, the host's address as
clients see it, because FTP passive mode announces it for data connections. The
platform gives every decoy an address of its own, so the others keep
documentation addresses (198.51.100.0/24) that no client connects to.

To run your own fleet, write a fleet definition in the same format (see
`rsh fleet` in [crates/rsh-cli](../../crates/rsh-cli/README.md)) and a catalogue
for it. Then point the `seed` service's `RSH_FLEET_TEMPLATE` and the farm's
catalogue mounts at them, and list its profile versions in `RSH_PROFILES`. The
decoys' addresses must be keys of the farm's `frontend.bind_map`
(`config/farm.yaml.tmpl`); give `${RSH_DECOY_ADDRESS}` to the decoy whose
protocol announces its address (FTP).

### Exposing the decoys

Every decoy has an exposure class, which the platform's governance and the
alert rules use: `internal` (inside your network, where any contact is
suspicious), `external_unattributed` (internet-facing, nothing links it to
your organisation), `external_branded` (internet-facing, on your
organisation's addresses or names) or `lab`. This stack gives all its decoys
the class `RSH_DECOY_EXPOSURE` (default `internal`).

Making a decoy internet-facing is a two-person change in the platform: no
script, API key or `.env` setting does it alone. To expose the decoys:

1. Read [Limits](#limits). Check that exposing a honeypot from this host is
   allowed where it runs (docs/07).
2. In `deploy/compose/.env`, set:
   - `RSH_DECOY_EXPOSURE`: `external_unattributed`, or `external_branded` if
     the address or names are your organisation's;
   - `RSH_DECOY_BIND`: the host interface Docker publishes the decoys' ports on
     (or `0.0.0.0` for all of them);
   - `RSH_DECOY_ADDRESS`: the address attackers connect to. It is the same as
     `RSH_DECOY_BIND` on a host with a public address. Behind NAT (most cloud
     VMs), use the public address here and the private one, or `0.0.0.0`, in
     `RSH_DECOY_BIND`. Never `0.0.0.0` here.

   You can also map the decoys onto the usual ports, for example
   `RSH_DECOY_SSH_PORT=22` (move the host's own SSH daemon first) or
   `RSH_DECOY_HTTP_PORT=80`. The FTP passive range (`RSH_FTP_DATA_MIN`/`MAX`)
   must be reachable on the same port numbers.
3. `docker compose -f deploy/compose/compose.yaml up -d --wait`. `seed` finds
   that each decoy's new exposure needs an approval. It holds every such decoy
   back: the decoy keeps its current exposure and is paused (a draft on a first
   install), so nothing answers on its ports. `docker compose logs seed` lists
   them, with the state of each request.
4. In the console, for each decoy: one person opens it (Fleet > Decoys) and
   requests the exposure change; a second person approves the request (Admin >
   Approvals); either of them executes it. Nobody can approve their own
   request. The command line does the same: `rsh approvals request`,
   `approve`, `execute`.
5. `docker compose -f deploy/compose/compose.yaml up -d --wait` again: `seed`
   finds the new exposure in place and activates the decoys.

The rest of the stack runs normally while decoys are held. `seed` never
narrows an internet-facing decoy: with `RSH_DECOY_EXPOSURE=internal` and
internet-facing decoys, it stops, lists them and changes nothing. Narrow them
in the console first (narrowing needs no approval), then change `.env`.

The console stays on `127.0.0.1` whatever `RSH_DECOY_BIND` says.

On Linux, Docker publishes ports with DNAT, so the farm sees the attacker's real
source address, also with Docker's userland proxy on (the default). Clients on
the Docker host itself are different, because `docker-proxy` carries their
connections:

| Client on the Docker host | The farm sees |
|---|---|
| connects to `127.0.0.1` (the only way in with the default `RSH_DECOY_BIND`) or to the `docker0` address | the gateway of the farm's network |
| connects to another address of the host (its LAN address) | that address |
| a container of another Docker network | the gateway of the farm's network |

So a try from the host shows an internal address, not the tester's; test source
addresses from another machine. Docker Desktop (macOS, Windows) replaces every
source address with an internal one. Use a Linux host for anything but trying
the stack.

## Alerts

The workers load [config/alert-rules.yaml](config/alert-rules.yaml) (pack
`compose`) and [config/alert-engine.yaml](config/alert-engine.yaml). The rules
depend on the decoy's exposure: on an internal decoy any contact matters, while
an internet-facing one is touched by every scanner and only the unusual is
worth an alert.

| Rule | Severity | Decoys | Fires on |
|---|---|---|---|
| `high.honeytoken-trip` | high | all | a honeytoken presented to a decoy |
| `high.new-tool` | high | all | an attacker tool seen for the first time |
| `med.new-file` | medium | internet-facing | a file whose SHA-256 was never seen before |
| `crit.internal-decoy` | critical | `internal` | any session from an outside address |
| `low.bruteforce` | low | `internal`, `lab` | 5 credential attempts in 10 min from one address on one decoy |
| `low.credential-attempt` | low | `internal`, `lab` | a credential attempt |
| `med.file-dropped` | medium | `internal`, `lab` | a file written to the decoy |
| `med.session-credentials` | medium | `internal`, `lab` | a session that ends after 3 or more credential attempts |

The engine closes an alert after 24 h without new evidence and notifies again
after 15 min, 1 h, 4 h and 1 day. It keeps at most 20,000 open alerts (beyond
that the oldest close as `evicted`) and 20,000 groups per rule. The rules are
adapted from the local demo's: tune them to your network. `high.new-tool`
needs attribution rules, which this stack does not configure.

## Monitoring

Profile `monitoring` adds a Prometheus that scrapes the farm and the workers and
evaluates the platform's own alert rules (a closed twin gate, a kill switch, a
failing recorder, lost events, dead letters, a down target:
[k8s/base/monitoring](../k8s/base/monitoring/rsh-alerts.rules.yaml); each names
its runbook):

```sh
docker compose -f deploy/compose/compose.yaml --profile monitoring up -d prometheus
docker compose -f deploy/compose/compose.yaml --profile monitoring exec prometheus \
  promtool query instant http://127.0.0.1:9090 'ALERTS{alertstate="firing"}'
```

It listens on its container's loopback only, because it is on the farm's
network. **Nothing is notified**: there is no Alertmanager. rsh-api's metrics
(an API key with `admin.manage`) and disk usage (node_exporter) are not scraped,
so those rules stay silent here.

## Accounts and access

- **Console:** the two accounts that `setup.sh` created, both with the Admin role.
  Two accounts exist because the API's two-person rule (releasing a kill
  switch, for example) needs a second person. To add people with other roles,
  edit `config/dex.yaml` (the `groups` of docs/05 §4). To use your
  organisation's identity provider, replace the password database with a Dex
  connector. Then run `docker compose up -d oidc`.
- **Changing a password:** compute a hash with
  `docker run --rm -it caddy:2.11.9-alpine caddy hash-password`, put it in `.env`
  between single quotes, then `docker compose up -d oidc`.
- **Command line:**
  ```sh
  docker compose -f deploy/compose/compose.yaml run --rm cli login       # device flow through Dex
  docker compose -f deploy/compose/compose.yaml run --rm cli sessions search
  ```
- **Service secrets** (NATS, stores, S3, Dex client) are in `.env`, mode 600,
  ignored by git. They are written into the volumes on first start: to rotate
  them, change both.

## Operations

```sh
c="docker compose -f deploy/compose/compose.yaml"
$c ps -a                       # state; one-shot jobs show Exited (0)
$c logs -f farm                # one service (JSON logs)
$c up -d --build --wait        # after pulling new code: rebuild and restart what changed
$c run --rm seed               # re-apply the fleet and publish (e.g. after editing it)
$c down                        # stop, keep data
$c down -v                     # stop and DELETE every volume (data, keys)
```

- **Upgrading this deployment** (new compose file or configuration): `$c down`,
  then `$c up -d --build --wait`. `down` first also stops the old API before the
  migration runs; an API of the old version still running would put its delete
  rules back. A plain `up -d` leaves running the services
  whose configuration file changed (NATS, Caddy). And when the farm network's
  options change, Compose 5.8 recreates the network but reattaches the
  services it does not recreate without their names: the farm then cannot
  reach `nats`, `s3` or `node-gateway` (its log says `desired state poll
  failed`). The same applies after changing `RSH_FARM_BRIDGE`.
- After `down -v`, run `setup.sh --force` if you want new secrets. Otherwise the
  existing `.env` is reused.
- The farm keeps the last desired state it applied and refuses an older one.
  If you reset the stores to empty (a new deployment, not a restore) but not
  `farm-state`, remove that volume too. It holds the kill files: see *Volumes*.
- The farm node's credential lasts `RSH_NODE_CREDENTIAL_DAYS` (365 by
  default). Each `up` runs `seed`, which renews the credential once half of
  that time has passed.
- The node-gateway certificate is valid for 397 days. `init` renews it after
  300 days, at the next `up`.
- `farm-guard`'s table stays on the host after `down`, so a farm started by
  hand is still shut in. To remove it once the stack is gone for good:
  `docker run --rm --network host --cap-add NET_ADMIN --entrypoint nft rshoney/rsh-guard:local delete table inet rshoney_guard_rsh_farm`
  (the bridge name, with `-` as `_`).
- `seed` sets every decoy `active` at each `up`, so a decoy paused in the
  console comes back at the next `up`. While a kill switch on a decoy, a sensor,
  a sensor group or everything is engaged, the platform would refuse part of
  that: `seed` then says so and does not apply the fleet definition at all, so
  `up` succeeds and the decoys stay as they are (tested against rsh-api on its
  in-memory stores, `deploy/tests/seed/run.sh`). Run `up` again after the
  release.
- Do not `restart` the gateway alone. The API lives in its network namespace,
  which a restart replaces, and the API then loses its network (the console's
  API calls answer 502). After changing `config/Caddyfile`, recreate both:
  `$c up -d --force-recreate gateway api`.

## Verified

On 2026-12-23, on macOS arm64 with Docker Desktop (Engine 29.10.2, 8 GB VM),
images built from the tree of that day:

- `setup.sh`, then `up -d --wait` from empty volumes: healthy in under 30 s
  with the images built. `init`, `migrate`, `storage` and `seed` exit 0; 5
  decoys run. With the volumes kept: 13 s. `down` takes 4 to 6 s and every
  container exits 0, except Dex, which exits 2 on its stop signal.
- `check.py` passes all its steps on that stack. Each decoy answers as its
  captured product: `Server: Apache/2.4.72` over HTTP and HTTPS, the OpenSSH,
  vsftpd and Postfix greetings, Redis `redis_version:8.12.2`, MySQL 8.4.13 in the
  greeting, and `select version()` after a PostgreSQL login. An HTTP request and
  a refused SSH login appear in the API as sessions, credential attempts and alerts. A
  kill switch on the web decoy is acknowledged by the farm in 3 s, the decoy
  stops answering while jump-01 still answers, self-approval of the release gets
  403, and the decoy is back about 5 s after the release.
- The farm refuses an unsigned bundle and one signed with another key, at
  `--check` and at start. With the signature removed from the volume, the
  restarted farm serves nothing.
- Fail-closed: started alone, without `farm-guard`, the farm has no
  configuration and serves nothing. With a guard that cannot install its rules
  (no `NET_ADMIN`), `up` fails and the farm does not run.
- ClickHouse: the account `rsh` holds the grants of
  `config/clickhouse-users.xml` and no other; reading `system.users` and
  creating a user are denied. The API and the workers log no refusal.
- Retention stopped in mid-pass (`[retention] apply = true`, `interval_secs =
  60`, one event copied into 300 expired days): the first pass only counted.
  `docker stop` on the API while the second was deleting: stopped in under 2 s,
  exit 0; the pass record says `stopped: the server is shutting down`; the audit
  record says 3 events expired, which is what had gone from the table. After
  the restart the next pass carried on, and no `retention.unfinished` was
  written. The audit record itself does not say the pass was cut short.

On 2026-12-18, on the same machine (Compose v5.8.1, 14 CPUs), from a clean
state:

- `setup.sh` writes `.env` (mode 600, ignored by git) and refuses to overwrite
  it. `docker compose config` resolves the bcrypt hashes intact.
- `rsh.Dockerfile` builds both targets: compile in 5 min 33 s with 6 jobs. No
  binary links OpenSSL; only `libgcc_s` is bundled. `rshoney/rsh` is 361 MB and
  `rshoney/rsh-tools` 528 MB. hadolint passes, with one documented ignore.
  shellcheck passes on the three scripts.
- `up -d --wait` exits 0. `init`, `migrate` and `seed` exit 0; every
  long-running service is up and healthy where it has a health check. The
  farm pulls its signed desired state over TLS with the local CA (then from
  the gateway, now through `node-gateway`) and starts all 5 decoys.
- Probes from the host answer on every published decoy port: HTTP, SSH
  identification, FTP login, `LIST` over passive data, refused `STOR`, Redis
  `AUTH`/`INFO`, SMTP `EHLO` and a refused relay.
- FTP passive mode announces `RSH_DECOY_ADDRESS` (`227 … (127,0,0,1,…)`), and
  a client that connects to the announced address lists the directory.
  Changing the address in `.env` and running `up -d --wait` re-applied the
  fleet, published a new generation and restarted the farm. On start the farm
  first restores its last applied state and logs one `cannot serve endpoint`
  error for the address that was removed; the new generation follows within
  20 ms.
- nmap 7.98 from a container on the farm network: a full TCP sweep (`-p-`)
  finds exactly the seven decoy ports. `-sV -sC` on them opened 152 sessions;
  every decoy raised `crit.internal-decoy` for the scanner's address, and
  files-01 raised `low.credential-attempt` for nmap's anonymous FTP login.
- Through `http://127.0.0.1:8080` alone: the console, `/api/v1/auth/config`
  (issuer `http://127.0.0.1:8080/dex`) and Dex discovery. An unauthenticated
  API call gets 401. Port 8443 is not reachable from the host.
- Scripted sign-in for both accounts (authorization code + PKCE through Dex,
  as the console does). With those tokens the API returned 8 sessions over 5
  protocols, the credential attempts (`admin`, `anonymous`, `default`), and
  alerts from two rules: the whole path from farm to bus to workers to stores
  to API.
- Console sign-in in a real browser (headless Chrome 159 over the DevTools
  protocol): the button opens the popup, Dex's form is filled, the popup hands
  the code back and closes, and the console opens on its Overview page. This
  first failed with "The sign-in window was closed": Dex's pages lacked the
  console's isolation headers (COOP `same-origin`, COEP `require-corp`), so the
  browser cut the popup off from the console. The gateway now adds them to
  Dex's responses (`config/Caddyfile`).
- Kill-switch drill: engaging one on the web decoy stopped it within 0.3 s.
  Self-approval of the release was refused (403). After release by the two
  accounts, the decoy answered again within 2.1 s.
- `down`, then `up -d --wait` with the volumes kept: back in about 10 s. `seed`
  is idempotent (the fleet shows "No changes", the node credential is kept,
  the generation goes up), and the farm resumes from its last applied state.
  `run --rm cli --version` works.
- Memory at idle after the probes: about 570 MiB for the whole stack
  (ClickHouse 330 MiB). The configured limits add up to 6.4 GB.

Farm isolation, exposure and alert rules, on the same machine the same day,
on a separate compose project (own volumes, ports and bridge name) from empty
volumes:

- `init`, `storage`, `migrate` and `seed` exit 0, and the farm pulls its
  desired state through `node-gateway`. All seven decoy ports answer from the
  host with masquerading off and `farm-guard` on: HTTP, SSH, FTP (passive
  `LIST`, a `STOR`), SMTP, Redis, PostgreSQL, MySQL.
- From a container on the farm network: the gateway's names do not resolve;
  `node-gateway` answers 401 without a node token and 404 for
  `/api/v1/alerts`; the NATS monitoring port refuses; the internet
  (`1.1.1.1:443`, `example.com:80`), the console through
  `host.docker.internal`, and the bridge's host address (ports 22, 80, 2375)
  time out, and the guard's counter shows the drops; `example.com` does not
  resolve, `nats`, `s3` and `node-gateway` do. Before these changes the same
  probes reached the console (200) and the internet (301), and the farm held
  the object store's root key.
- NATS: the farm's user gets `Permissions Violation` publishing to
  `rsh.workers.control` or `foo`. Its own events still arrive.
- Object store: the farm wrote 18 recordings with its own key and logged no
  storage error. With that key, listing the bucket or the buckets, deleting
  under `sha256/`, writing elsewhere, creating a bucket and admin calls are
  refused; writing and reading under `sha256/`, writing and deleting under
  `staging/` work. A planted stale `rsh-farm-` user was removed by the next
  `storage` run; reruns keep the current user.
- Exposure, with `RSH_DECOY_EXPOSURE=external_unattributed` on five running
  internal decoys: `seed` paused them, kept them internal, listed them and
  exited 0; their ports closed. Requests by the first account (its own approval
  refused, 403), approved by the second, executed by the first, with `up -d`
  after each step: pending and approved requests keep the decoys held, the
  executed change activates them as `external_unattributed`. On a fresh
  install with that setting, the decoys are created as drafts and go active
  after the approvals. `RSH_DECOY_EXPOSURE=internal` with internet-facing
  decoys: `seed` stops with the list and changes nothing.
- Alerts: the workers log `alert rules loaded` (pack `compose`, version 1, 8
  rules). Internal decoys raised `crit.internal-decoy`,
  `low.credential-attempt` and `med.file-dropped`. Internet-facing: 7 FTP logins
  and an upload raised only `med.new-file`; 12 further sessions on 4 decoys
  changed no alert.
- Changing the farm network's options under a running stack: see
  *Upgrading this deployment* in [Operations](#operations); `down`, then
  `up -d`, restored it.

On a Linux x86_64 host (Engine 29.10.1, iptables over nftables, userland proxy
on, cgroup v1), without the RSHoney images (stand-in containers):

- `setup.sh` on a checkout with owner-only file modes: it makes every
  bind-mounted file readable by the containers' uid and keeps `.env` and
  `initial-passwords.txt` at mode 600, owned by the invoking user under `sudo`.
  That daemon gives a container at most 20000 open files, not the 262144
  `compose.yaml` asks for ClickHouse; `setup.sh` says so and writes
  `CLICKHOUSE_NOFILE=20000` into `.env`.
- `check.py egress failclosed`, on a stack made from this compose file's own
  `farm-guard` service (its image built from `rsh.Dockerfile`), farm networks,
  resolver and published port, with `busybox` servers in place of the farm,
  NATS and the gateway: both pass. The farm's connections outside its network
  time out and the guard counts them; a farm started before the guard serves
  nothing; a guard without `NET_ADMIN` keeps the farm down. That machine's
  containers have no internet, so the drop counters, not the timeouts, are the
  evidence for the internet case.
- A published port seen from a client outside the host (a network namespace
  behind a veth pair): the server sees the client's own address.
- `deploy/validate.sh farm-guard` (repeatable): `guard.sh` between a bridge, a
  DNAT-published port and clients, each in its own network namespace.

Not verified:

- A Linux host next to a distribution's own firewall (ufw, firewalld), and a
  host with cgroup v2.
- A client on another machine, and FTP passive mode through DNAT with
  `RSH_DECOY_ADDRESS` set to a public address.
- The whole stack on Linux or x86_64: the images were not built there.
- The console's pages beyond the Overview page they open on after sign-in.
- Long runs, load, upgrades from one build to the next. Backup and restore with
  the platform running: `backup/rsh-backup.sh` was tried on this file's four
  stores, key volumes and `farm-state`, with stand-ins for the RSHoney
  services (`deploy/tests/backup/run.sh compose`).

## Limits

- **One host, one Docker engine:** the farm processes hostile input on the same
  kernel as the stores. Its network is contained ([Networks and
  trust](#networks-and-trust)), but the zones of docs/07 §2.1 (separate hosts,
  default-deny between them, sensors at layer 3) are not modelled. A container
  escape from the farm reaches everything. Use the zoned deployment for
  production exposure.
- **No sensors:** `rsh-edge` and the WireGuard tunnel are not part of this
  stack. The farm terminates TCP itself on the Docker host, so the TCP/IP
  fingerprint and timing are the host kernel's, not the persona's.
- **The farm's egress block depends on the host.** Docker cannot publish
  ports from an internal network, so the farm network is a normal bridge and
  `farm-guard` blocks it with nftables in the host kernel. The farm does not
  start before the guard has installed the table, also after a reboot; if the
  guard stops later, its table stays. A table removed by hand, or by a tool that
  flushes the host's ruleset, is put back within 30 s, not at once. Check it on
  the host with `nft list table inet rshoney_guard_rsh_farm`.
- **The farm's object-store key can read recordings by hash.** The recorder
  checks whether an object exists before uploading it, which needs read
  access under `sha256/`. It cannot list them.
- **Retention is slow on a backlog.** ClickHouse runs with the development
  stack's `background_pool_size` of 2, and each delete rewrites every part of
  the table: with 300 day partitions, deleting one day took about 95 s.
  Turned on late, retention needs many passes to catch up.
- **Recordings never expire** here (events do, after 90 days). Watch the
  `s3-data` volume.
- **The farm's object-store secret is briefly on a command line:** the
  `storage` job passes it to `rc admin user add`, which the host's process list
  shows while it runs.
- **Console over plain HTTP on loopback.** Reaching it by name over TLS needs an
  HTTPS OIDC issuer the API can reach and trust. Not done here.
- **Sign-in needs Dex on the console's origin.** The console image is
  cross-origin isolated (`deploy/docker/console/sws.toml`), and its popup
  sign-in only works when the identity provider's pages send the same COOP and
  COEP headers. The gateway does that for its own Dex. An identity provider on
  another origin (a Dex connector is fine; a direct switch to the
  organisation's provider is not) will hit "The sign-in window was closed"
  until the console image changes.
- **Development switch for bootstrap:** the API runs with `[dev] development =
  true` only so that it can mint the 1-day admin key `seed` uses. That is the
  only behaviour the switch changes (crates/rsh-api, "Development API key").
- **No notifications, no scheduled backups, no MFA.** Back up with
  `deploy/backup/rsh-backup.sh`
  ([../runbooks/backup-restore.md](../runbooks/backup-restore.md)). The `monitoring` profile evaluates
  alerts and tells nobody ([Monitoring](#monitoring)); Grafana from `deploy/dev`
  is not included. The farm's and the workers' ops endpoints (metrics, health)
  answer on their compose networks, and are not published.
- **Partly illustrative content:** the services are captured ([The
  decoys](#the-decoys) lists what is not); the fleet, the decoys' world,
  detection rules and honeytoken kinds come from `deploy/dev/demo` or are
  written here. No profile has passed a release gate.
- **One reachable address.** A single host has one address that attackers
  see, and the platform gives each decoy its own. Only files-01 has the host's
  address. The others answer on the host's address too (by port) but hold
  placeholder addresses, which db-01's Redis shows in `CLIENT INFO`
  (`laddr=198.51.100.14`). Real decoys get an address each, through sensors.
