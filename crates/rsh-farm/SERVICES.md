# Services hosted by the farm node

A service turns a protocol engine (an `rsh-proto-*`, `rsh-http`, `rsh-http2` crate) into
something the node can run for one surface of one decoy. Engines never bind, listen, record
or publish; the node does that around them.

## Adding a service

1. One directory per service: `src/services/<name>/` with `mod.rs` holding `<Name>Service`
   (implements `Service`), `<Name>Instance` (implements `ServiceInstance`) and
   `pub fn service() -> Arc<dyn Service>`.
2. It is registered in the one registry file, `src/services/registry.rs` (`builtin()`),
   behind its group feature (see below), with the surface `protocol` names and transports it
   serves. A surface no service claims stays closed and `--check` reports it.
3. `Service::build(&DecoyContext)` runs once per decoy version, synchronously. Load the
   engine persona from the catalogue by name (never from constants: rule R1) and fail with a
   message when something is missing; the reconciler then keeps the previous version.
4. `ServiceInstance::serve(io, SessionCtx)` runs one stream session; `datagram(DatagramIn,
   SessionCtx)` answers one datagram (sans-IO: return the replies). Return
   `SessionEnd { close_reason, tls_upgraded }`; the pipeline emits the summary, finishes
   the recording and isolates panics. Honour `ctx.cancel`.
5. Timers and buffered state (datagram services): see "Timer and shutdown hooks".
6. Add an end-to-end test in the group's module under `tests/it/` (port 0, illustrative
   fixtures) and a line in
   the table below.

## Service groups and build features

Every engine crate is a plain dependency of `rsh-farm`, so all builds share one dependency
graph. A `svc-*` feature only selects which service modules are compiled:

| Feature | Modules under `src/services/` |
|---|---|
| (always) | `http` |
| `svc-shell` | `ssh`, `telnet` |
| `svc-ftp` | `ftp` |
| `svc-mail` | `smtp`, `imap`, `pop3` |
| `svc-windows` | `smb`, `rdp` |
| `svc-directory` | `ldap` (LDAP and CLDAP), `kerberos` |
| `svc-datagram` | `snmp`, `ike` |
| `svc-postgres`, `svc-mysql`, `svc-tds`, `svc-redis` | the module of the same name (`tds` is mssql) |
| `svc-db` | the four database features together |
| `all-services` | all of the above |

Each module exports `pub fn service() -> Arc<dyn Service>`; `registry.rs` and
`services/mod.rs` already list every module behind its feature. While a group is being
written, build and test it alone, so that another group's unfinished code cannot break the
build: `cargo test --features svc-mail --lib` and `cargo test --features svc-mail --test it
svc_mail::`. All integration tests are one binary, `tests/it/main.rs`: a group's tests are the
module `tests/it/svc_<group>.rs` (it starts with `#![cfg(feature = "svc-<group>")]`), its
helpers are `tests/it/svc_<group>_support/mod.rs` (declared in `main.rs` behind the same
feature, used with `use crate::svc_<group>_support;`), and its fixtures stay under
`tests/fixtures/svc-<group>/`. Never add a file directly under `tests/`: each one would be a
separate executable of about 100 MB.

**Database services (`svc-db`).** `postgres`, `tds`, `mysql` and `redis` each have their own
feature, so one can be built and tested without the others. They follow the same pattern as
the mail services: descriptor `descriptor("<service>", <profile name>)`, engine persona, TLS
through the farm's TLS personas (SSLRequest, pre-login TLS), credentials through `HoneyAuth`
(with a `ProofVerifier` for the engine's challenge–response scheme, see below), per-actor
state from `shared.state`.

## Descriptors and kept secrets

* `ctx.catalog.descriptor(kind, name) -> Result<String, FarmError>` returns the text of a
  document the service parses itself, with the engine crate's own loader: the engine
  persona, a dialect, a manifest, a directory, a mailbox seed, a MIB tree. It is read from
  `catalog.descriptors[kind][name]` or `<catalog.descriptors_dir>/<kind>/<name>.<ext>`.
  Convention: the service's own descriptor is `descriptor(<service name>,
  <ctx.binding.profile.name>)`, a small YAML document that names everything else the service
  loads (other descriptors, TLS persona, certificate, NTLM persona). Nothing an attacker can
  fingerprint is a constant in the service (rule R1).
* **Reload.** Every document read during `build` through the catalogue (`descriptor`,
  `tls_persona`, `h2_persona`, `ntlm_persona`, `identity`) is recorded with its SHA-256 in
  the decoy's fingerprint (`BuiltDecoy::documents`). When one changes on disk, the decoy is
  rebuilt at the next desired-state poll, on `SIGHUP` or `NodeHandle::reload()`; editing a
  document no running decoy read rebuilds nothing. So read every input through
  `ctx.catalog` during `build` (no `std::fs`, no reading later from a session).
* The runtime fact tree (`ctx.facts`, and every placeholder resolved from it) holds no
  secret: `accounts[].password` and `certificates[].reference` are removed, and fact
  sources that name a path under `accounts` or `certificates` are refused.
* `ctx.catalog.persistent(kind, name, generate) -> Result<Vec<u8>, FarmError>` returns bytes
  generated once and kept across restarts under the node's state directory, readable by the
  owner only: SSH host keys, per-decoy service keys. Use the decoy id in `name`.

## What a service gets

`DecoyContext` (build time): `decoy`, `persona` (loaded persona with accounts and
certificates), `facts` (runtime fact tree), `binding` (profile and vuln packs), `surface`,
`catalog` (descriptors, bundles, TLS/H2/NTLM personas, certificate identities), `auth`
(`HoneyAuth`, the `AuthPolicy` from the persona's honey accounts), `twin` (the decoy's twin
hand-over when its policy enables twins), and `shared` (`env`, per-actor `state` store, WASM
`handlers`, `http` settings, node `config`, `metrics`, `twins`, `honeytokens`).

`SessionCtx` (per session or datagram): `conn` (`ConnInfo`: session id, decoy id, peer,
local), `actor` (state key), `emitter` (typed events already stamped with decoy, session and
source), `recorder` (`store_body`, `note`, `wrap` for extra streams), `wire` (the recorded
client stream), `recording_upgrader(inner)` (TLS upgrades whose plaintext is recorded),
`reset_connection()`, `cancel`, `env`, `metrics`.

Shared building blocks: `shared::auth::HoneyAuth` (AuthPolicy), the NTLM
`TokenExchangeFactory` from the catalogue's NTLM persona (`shared::credentials::ntlm_factory`),
`shared::tls` (persona TLS upgrader with handshake capture and the TLS event),
`twin::TwinManager` (qualification and leases; relay only to lease endpoints),
`events::Basis` and `annotate_response` (response source),
`rsh_core::event::CredentialAttempt::from_captured` for credential events. The next section
lists every helper under `src/shared/`.

## Shared helpers (`src/shared/`)

Built whatever `svc-*` features are on, so no service module includes another's files
(`#[path]`) or reaches into another family's module. A service imports from here; a
family module (`sqlcommon`, `dbcommon`, `mail`, `windows`) re-exports the generic helpers
under the names its services already used and adds what only that family needs.

| Module | What it holds |
|---|---|
| `boxed` | events built on the heap: `boxed(\|\| …)`, `event`, `transaction_event`, `emit` (see below) |
| `auth` | `HoneyAuth`: decisions, proof verifiers, and redaction of honey passwords as substrings (`redact`, `redacted`, `redact_owned`, `redact_bytes`, `redact_json`, `contains_password`; the marker is `REDACTED`, `[redacted]`) |
| `credentials` | `credential_event`, `aborted_credential`, `any_account_for`, `ntlm_factory` (with channel bindings), `ntlm_factory_for`, `tls_bindings`, `SecretGuard` (per-service redaction of identity fields, statements and SQL literals before an event is built), `MAX_SECRET_CANDIDATES` |
| `descriptor` | `load_text`, `load_descriptor`, `parse_yaml`, `parse_yaml_as_json`, `text_and_digest` |
| `facts` | `FactSource` (`decoy_fact`, `derived`, `kept`, `value`), `Transform`, `BasisName`, `resolve_facts` (`MissingFact::Error` or `Warn`), `resolve_text_facts`, `substitute_braces` (`{{name}}`), `substitute_fact` (`${fact:name}`), `load_with_facts`, `persona_with_facts`; fact paths under `accounts` and `certificates` are refused |
| `text` | event caps (`EVENT_TEXT`, `EVENT_ITEMS`), `capped`, `lossy_capped`, `cap`, `cap_clean`, `lossy`, `hex_capped`, `as_u64`, `label`, `label_any`, `bounded_json` |
| `pump` | `BridgeLimits`, `count_request`, `Bridge` (bounded queue for the Windows services), `EventPump` (queue plus stored objects), `EventQueue<T>` (typed queue), `EventPush`, `StoredObject`, `store_bytes`, `BodyCapture` |
| `tls` | `TlsRef`, `ServiceTls` (persona, identity, session cache), `resolve_tls`, `handshake`, `implicit_handshake`, `StartTls` (a `TlsUpgrader` that captures the handshake), `HandshakeCapture::reporting` (renegotiation events), `TlsChannelBindings` (NTLM `tls-server-end-point`) |
| `overlay` | `StateOverlayStore` (rsh-vfs overlays in the node's state store, so files survive a rebuild and a restart), `end_session` (reports uploads and saves the actor's overlay), `snapshot_bound`, `externalised_warning` |
| `window` | per-source window aggregation of datagram telemetry for CLDAP and Kerberos over UDP (`Aggregator`, `summary_event`), `reply_bound`, `node_reply_bound` |
| `datagram` | the aggregation of SNMP and IKE (per-source credential caps, sampled overflow sources) |
| `env` | `SeededEnv` (a deterministic `Env` for engines that need one per decoy) |
| `honeytokens` | planted values, keyed hashes, `TokenPlace` |
| `state`, `handlers` | per-actor state store; WASM handler host |
| `sqlcommon` | PostgreSQL and MySQL: database, command, file and anomaly events, `BridgeLimits` with `cancel_grace_ms`, 4096-byte statement text |
| `dbcommon` | Redis and TDS: descriptor loading with facts, anomaly, outbound and file events, 2048-byte text |
| `mail` | SMTP, IMAP, POP3: descriptor with surface overrides, TLS per surface, line events, message capture and head parsing, `check_hostname`; `PasswordScan` (a persona password in a stream) and `MarkedBody` (an attacker's bytes stored with the `access=credential` mark), also used by FTP and SSH |
| `windows` | SMB and RDP: descriptor parsing, `Budget`, anomaly events, stored objects, 1024-byte text |

**Events are large** (`Event` is about 14 KiB) **and a worker's stack is 2 MiB.** A debug build
keeps a stack slot for every temporary of every branch, so a `match` with many arms that each
build an event by value needs megabytes: the SMB telemetry overflowed this way. Where a
function has many branches, hold `Box<Event>` and build it with `shared::boxed`, whose
functions are never inlined. `svc_windows::sessions_fit_in_a_small_part_of_a_worker_stack`
runs SMB and RDP sessions on 768 KiB stacks. Trees of the virtual file system are also freed
recursively: an SMB persona that lets a share grow deeper than 512 levels (`rules.max_depth`,
at most 2049, what the captured server takes) is served and freed on threads of its own with
8 MiB stacks (`services::smb::deep`).

Helpers that look alike but stay apart, and why:

* `window` and `datagram` aggregate datagram telemetry into different published summary
  shapes; SNMP and IKE also cap credential attempts per source and sample overflow sources,
  because their engines are sans-IO drivers whose replies the node folds.
* `Bridge`, `EventPump` and `EventQueue` are three queue shapes: the Windows engines push
  ready events; the directory, mail, Redis and TDS services also store objects through the
  pump; the SQL services queue typed engine events and turn them into farm events in one task.
* The SQL `BridgeLimits` carries `cancel_grace_ms` (a cancel request's grace), which no other
  family has.
* The per-family text caps differ (1024 Windows, 2048 Redis/TDS/mail, 4096 SQL statements):
  each is the published bound those events were specified with.
* SNMP resolves facts with `MissingFact::Warn` (a missing fact leaves its OID out, with a
  warning); every other service fails the build. SNMP and Redis parse YAML through JSON
  (`parse_yaml_as_json`) because their engines' loaders take `serde_json::Value`.
* FTP keeps its own TLS handshake event: its data channel is marked `channel: data` and has no
  session stamp. TDS keeps `tds/tls.rs` (TLS inside pre-login packets); RDP and HTTP keep
  theirs (CredSSP public-key capture; the HTTP stack's own TLS acceptor).
* The SSH shell world keeps `ssh::actorfs` (a whole-tree copy the shell edits, saved at the
  end), but its store is `shared::overlay::StateOverlayStore` like FTP's and SMB's.

## Content from a generated world

A persona names a world (`world.id`, or a `world:<id>/…` content root). The control plane
delivers that one frozen world, `crate::catalog::world::DecoyWorld` reads it, and each
service takes from it what a `world` section of its descriptor asks for, so that one host
does not contradict itself across protocols. Without a `world` section a service serves only
what its own documents say.

| Where | Section | Collections `roots` may name | What it becomes |
|---|---|---|---|
| `ssh`, `telnet` | `filesystem.world` | `file_trees`, `shells`, `log_streams` | home and share trees, account lines in `/etc/passwd`, shell histories, log files |
| `ftp` | `filesystem.world` | `file_trees`, `shells`, `log_streams` | the same, in the tree FTP serves |
| `smb` | `shares.<name>.world`, `homes.world` | `file_trees`, `log_streams` | files of the share; `homes` holds the connecting account's own trees |
| `smb` | `world_shares` | `file_trees` | one disk share per share tree, holding that tree, with the persona settings of the share `like` |
| mailbox seed (`imap`, `pop3`) | `world` | `mailboxes` | mailboxes, folders and messages of the persona's mail accounts |
| `smtp` | `world` | `mailboxes` | which recipients are local |
| `ldap` | `world` | `directory` | the directory entries, under the descriptor's attribute and class names |
| `kerberos` | `world` | `principals` | user, service and computer principals |

* `roots` names content roots of the persona (`finance`, `mailboxes`, `shell`) or a whole
  collection. A root the persona does not have, a collection the service does not serve, a
  world the node does not hold, or a text that still holds a `{{token:…}}` slot fails the
  build, so `--check` says which. Worlds come only from the control plane: `--check` reads
  what the node stored of the delivery.
* What the descriptor writes itself wins: a manifest entry, a share, a mail folder, a
  directory entry or a principal of the same name is never replaced.
* The persona also gets the accounts the world gives its host (its own win), so the honey
  passwords of the world work on every service that lists them.
* In a shell or FTP tree every entry of a person's files carries that account's name and
  group, so an FTP listing and `ls -l` name the same owner. Every account that has a line in
  `/etc/passwd` has its home directory, empty when the world gives it no files (its mode is
  `accounts.home_mode`, its date the hiring or creation date of the account).
* An account number the manifest's own `/etc/passwd` or `/etc/group` already gives someone
  else fails the build: set `accounts.uid_base` above them.
* What a session creates belongs to the account that logged in (SSH, and FTP with
  `filesystem.world`; over FTP an anonymous login gets the descriptor's `new_entries`
  owner). On SSH a moved file or directory is saved as a rename.
* The same file is the same bytes over SSH (SFTP, SCP and the shell), FTP and SMB only while
  each section leaves `max_file_bytes` and `filler` alone (files without text are generated
  from the world's seed, the file's tree and path, and its size). A shell command's own output
  stops at the engine's `limits.max_output_bytes` (1 MiB): `ssh host cat FILE` of a larger
  file gives its start, while `wc`, `sha256sum` and a file transfer see all of it.
* Layout choices are the descriptor's (mount points, account and log line formats, folder
  and attribute names). The content is the generator's: none of it was observed on a real
  system.
* A changed world changes the persona's digest, so the next reconcile rebuilds the decoys that
  live in it. A session keeps the instance, and so the version, it started on.
* Planted values served from a world are reported as `rshoney.honeytoken` like a
  descriptor's: files (SSH, Telnet, FTP, SMB), messages (IMAP, POP3), directory entries
  (LDAP).
* Bounds: `world.max_file_bytes` (16 MiB), `max_total_bytes` (1 GiB of files, 128 MiB of
  mail), `max_entries` (50 000), 64 roots, 100 000 directory entries or principals.
* Memory: the world's files are not held. A file without text is made when it is read, and the
  bytes made last are kept for the node (64 MiB, `catalog::world::content`). A shell, SFTP or
  SCP session copies names and metadata (the whole finished tree has to fit
  `filesystem.load.max_nodes`, or the build fails) and only the bytes of what it changes
  (`load.max_bytes`): the bytes of an unchanged file are shared by every session.

## Credentials: `HoneyAuth`

`HoneyAuth::decide(service, &CapturedCredential)` (and `AuthPolicy::check`) accepts a
credential when an enabled account lists the service (or `*`), the user name matches
(case-insensitive; the domain too when both give one) and the secret proves the account's
password:

* `Plaintext` / `PlaintextBytes`: equal to the password (constant-time);
* `ChallengeResponse { scheme, challenge, response }`: verified natively for `cram-md5`
  (hex HMAC-MD5), `apop` (hex MD5 of timestamp and password), `ntlmv2`, `ntlmv1`,
  `ntlmv1-ess` and `lm`; any other scheme is rejected unless the service registers a
  verifier at build time:

  ```rust
  let auth = ctx.auth.clone().with_verifier("mysql_native_password",
      Arc::new(|password: &str, cred: &CapturedCredential, challenge: &[u8], response: &[u8]| {
          /* recompute and compare; never panic */ false
      }));
  ```

  The verifier receives the password inside `HoneyAuth` and returns only yes or no.

**Redaction.** `HoneyAuth` also redacts: every honey password (of every account, enabled or
not) is replaced by `[redacted]` wherever it occurs as a substring (KMP search, bounded by the
number of accounts). Services redact at the source with `shared::credentials::SecretGuard`
(statements, identity fields, SQL literals); the node's `Emitter` then redacts every event
again before it is published (`redact_json`), so a password a service forgot never reaches
the bus. Log lines never carry a password either: services log decisions, not inputs.

Never read a password in service code: use `decide`, `has_password(service, user, domain)`
(configuration warnings) and `accept_engine_verified(service, cred)` (an engine that checked
a proof against the key it obtained itself, as IKE does). `AuthPolicy::known_password` still
returns the password, because rsh-base defines it and engines (NTLM session keys, SNMPv3 USM,
IKE PSK, Kerberos, database handshakes, mail engines' re-check) call it; service code must
not. `Debug` of `HoneyAuth` never shows a password.

## Timer and shutdown hooks (datagram services)

A sans-IO engine with timers (retransmissions, delayed answers, state expiry, aggregation
windows) implements three optional `ServiceInstance` methods:

```rust
fn wants_tick(&self) -> bool { true }
fn tick(self: Arc<Self>, now: Duration, ctx: TickCtx) -> BoxFuture<'static, Vec<DatagramOut>>;
fn shutdown(self: Arc<Self>, ctx: TickCtx) -> BoxFuture<'static, ()>;
```

* `tick` runs every `limits.datagram.tick_interval_ms` (default 100 ms) with the node's
  monotonic `now`; it is never called twice at once for one instance, and a tick running
  longer than `limits.datagram.tick_timeout_ms` (1 s) is abandoned and counted
  (`tick_timeouts`); a panic is isolated and counted (`tick_panics`). Return what the engine
  wants to send as `DatagramOut { peer, local, bytes }`, `local` one of `ctx.locals`.
* **What the node lets through.** A timer send leaves only if `peer` sent a datagram to that
  `local` of this decoy within `limits.datagram.peer_window_ms` (default 120 s), and only
  while everything sent to that source address — replies and timer sends together — stays
  within `amplification_allowance_bytes + amplification_ratio × bytes received` (4096 + 12×).
  At most `max_sends_per_tick` (256) per instance and tick. Refused sends are dropped and
  counted (`unsolicited_refused`, `datagram_amplification_refused`,
  `unsolicited_over_tick_cap`); sent ones are recorded in the source's session and counted
  (`unsolicited_sent`). Nothing the attacker sends can choose a destination: the peer must
  have sent first, and the source address is the decoy's.
* `shutdown` is called once when the instance stops serving: at node shutdown (after the
  drain), or when its decoy is removed or replaced by a new version. Publish what you hold
  there (open aggregation windows, pending summaries); it is bounded by the tick timeout.
* `TickCtx { decoy_id, locals, emitter, cancel, env, metrics }`: the emitter's connection has
  an unspecified peer and a session id of its own; re-stamp events that belong to a source
  (as `shared::datagram::restamp` does).
* `shared::datagram::{Driver, tick, shutdown}` packages this for an engine with an outbox: see
  the snmp and ike services.

The node's own per-datagram events (connection open/close) are aggregated: per source,
surface and window (`limits.datagram.events`), the first `full_per_source` datagrams get a
session of their own; later ones share one aggregate session per source and surface closed by
a summary (`event.action: datagram-summary`, `rshoney.connection.aggregate`); past the global
event budget, one overflow session per surface. Datagrams have their own queue
(`frontend.datagram_queue`) and budgets (node-wide `max_datagrams_in_flight`, per surface
`limits.datagram.max_in_flight_per_surface`, per source `max_in_flight_per_source`), so a
flood on one surface cannot starve another surface or the stream path.

## Events a service drops

A service that queues events itself (to keep a sync engine callback non-blocking) and drops
one when its queue is full calls, without blocking:

```rust
ctx.emitter.event_dropped("my-queue");   // SessionCtx or TickCtx emitter
```

The node counts every drop (`service_events_dropped`) and reports them as an
`rshoney.anomaly` event with code `events_dropped` (`dropped`, `dropped_total`, `queue`):
with the emitter's next event, at most once per 10 s per emitter, and a final one when the
session ends (`Emitter::flush_dropped`, called by the node for sessions, aggregates, ticks
and shutdown hooks). The mail bridge (`smtp::common::EventPump`) uses it. Never emit an
event per drop.

## Budgets

Every refused session or datagram is counted (`refused_per_source`, `refused_per_decoy`,
`refused_per_surface`, `refused_datagram_budget`, `refused_datagram_surface`,
`refused_datagram_source`). The node also emits `rshoney.anomaly` `budget_refused` events
(`budget`, `refused`, `summary`, `window_ms`), rate-limited by `limits.refusal_events`: the
first refusal of a source in a window, one summary of the window when it ends, and a node-wide
token bucket. Services do nothing for this.

## Attached

| Service | Feature | Protocols | Engine | Notes |
|---|---|---|---|---|
| `http` | (always) | `http`, `https` (TCP) | rsh-http (HTTP/1), rsh-http2 (h2 via ALPN), rsh-profile runtime, rsh-script handlers | Basic, form and NTLM/Negotiate credentials; misses degrade or go to a twin |
| `ssh`, `telnet` | `svc-shell` | `ssh`, `telnet` (TCP) | rsh-proto-ssh, rsh-proto-telnet, rsh-vfs, rsh-clishell | see `src/services/ssh/README.md` |
| `smtp`, `imap`, `pop3` | `svc-mail` | TCP, implicit and STARTTLS | rsh-proto-smtp, rsh-proto-mailbox | CRAM-MD5, APOP, NTLM verified by `HoneyAuth`; see `src/services/smtp/README.md` |
| `snmp` | `svc-datagram` | `snmp` (UDP; TCP per RFC 3430) | rsh-proto-snmp | timer hook (expiry, aggregation windows, scheduled notifications), shutdown flush; TCP shares the UDP surface's agent; see `src/services/snmp/README.md` |
| `ike` | `svc-datagram` | `ike` (UDP 500/4500) | rsh-proto-ike | retransmissions sent through the timer hook; see `src/services/snmp/README.md` |
| `ftp` | `svc-ftp` | `ftp`, `ftps` (TCP; AUTH TLS and implicit) | rsh-proto-ftp, rsh-vfs | passive through the data-listener hook; active mode never dialled; uploads kept in the state store across rebuilds; see `src/services/ftp/README.md` |
| `smb` | `svc-windows` | `smb`, `netbios-ssn` (TCP) | rsh-proto-smb, rsh-vfs | descriptor `smb/<profile>`: SMB persona, NTLM persona, one manifest per share; `HoneyAuth`; private overlay per actor, kept in the state store across rebuilds; written files stored; honeytokens; see `src/services/smb/README.md` |
| `rdp` | `svc-windows` | `rdp` (TCP) | rsh-proto-rdp | descriptor `rdp/<profile>`: RDP persona, TLS persona and certificate (capture), NTLM persona (CredSSP); after authentication refuse or relay to a twin; see `src/services/rdp/README.md` |
| `ldap` | `svc-directory` | `ldap`, `ldaps`, `cldap` | rsh-proto-ldap | descriptor kind `ldap` names the persona, directory and shapes; StartTLS and LDAPS from the descriptor's TLS; NTLM SASL; CLDAP within the node ratio, aggregated; see `src/services/ldap/README.md` |
| `kerberos` | `svc-directory` | `kerberos`, `kpasswd` | rsh-proto-kerberos | descriptor kind `kerberos` names the persona and directory; bait keys from honey passwords only; ticket-granting keys from a kept per-decoy seed; see `src/services/kerberos/README.md` |
| `redis` | `svc-redis` | `redis` (TCP) | rsh-proto-redis | `HoneyAuth` for AUTH and HELLO; one keyspace per actor in `shared.state`; dump files stored, replication and migration targets denied; see `src/services/redis/README.md` |
| `tds` | `svc-tds` | `tds`, `mssql` (TCP) | rsh-proto-tds | pre-login and strict TLS through the farm's TLS personas; LOGIN7 and NTLM through `HoneyAuth`; recorded and captured answers; host statements stored, linked servers denied; see `src/services/tds/README.md` |
| `postgres` | `svc-postgres` | `postgres`, `postgresql` (TCP; SSLRequest and TLS, GSSENC per descriptor) | rsh-proto-postgres | MD5 and SCRAM verified by `HoneyAuth`; host statements captured, never run; tables per actor; see `src/services/postgres/README.md` |
| `mysql` | `svc-mysql` | `mysql` (TCP; SSL request and TLS) | rsh-proto-mysql | native and caching_sha2 verified by `HoneyAuth`; LOCAL INFILE never requested; OUTFILE, UDF and plugin statements captured; see `src/services/mysql/README.md` |

### The `http` service: HTTP/2, request views and bounds

- **HTTP/2** (ALPN `h2`, the profile's `h2_by_profile` persona). Requests are answered by the
  same routes as HTTP/1.1: an HTTP/2 request takes the forms and `version` conditions of an
  HTTP/1.1 request on a kept connection, class rules and the miss answer included
  (rsh-profile `FORMAT.md` §4.4). The answer is the route's status, header fields (lower
  case, without `Connection`, `Keep-Alive`, `Proxy-Connection`, `Transfer-Encoding`,
  `Upgrade` and `TE`) and body; no body for a `HEAD`. Assumed: no bundle was captured over
  HTTP/2, so that a product answers it as HTTP/1.1 is not established.
- **Anomaly names** reach profile conditions in one spelling (`rsh_profile::anomaly_name`,
  kebab case). Bytes the HTTP/1 engine cannot delimit are shown as bundles are compiled
  against (`unparseable`, the cause, the engine's anomalies), so their routes (413/414, the
  reference's own 408) answer. The `anomalies` of an `rshoney.http` event have the same
  spelling (`bare-lf`); events stored by an earlier version have the old one (`bare_lf`).
- **Held bytes.** A connection holds at most `limits.max_session_held_bytes` of the profile
  bundle (default 8 MiB) of HTTP/2 request views, upload bodies and requests kept until the
  session ends. Past it a body is cut in what is held (it is still stored as it streams) or a
  request is not held. Cut bytes are reported as `rshoney.anomaly` `held_bytes_dropped`,
  requests that were not recorded as `unanswered_requests_dropped`. Replay history and the
  publication queue have their own byte bounds.
  Requests kept until the session ends (reset, abandoned, never answered) are not given back
  before then and take at most half of the budget. Streams still open can fill all of it:
  the body of a further request is then cut or empty in its view, so that profile rules and
  credential extractors do not see it and its credential event has no password.

`tests/it/svc_http.rs` has a test for each of these (two published bundles compared over
HTTP/1.1 keep-alive and HTTP/2, two anomaly routes of the published phpMyAdmin bundle, the
byte bound under reset and unfinished requests, and a login that follows reset uploads).

Known gaps:

- No node configuration for the held-bytes bound: only the bundle sets it.
- Requests without a body are not charged: the h2 engine bounds what it holds of them by
  concurrent streams and header list size.
- Trailers of a profile's chunked answer are not sent over HTTP/2.
- No HTTP/2 persona for the WordPress, phpMyAdmin and Tomcat profiles.
- Interim responses of the profile are not sent to an HTTP/2 request without a body.
- The captured Apache TLS persona offers only `http/1.1` in ALPN: a decoy with it does not
  speak HTTP/2. The comparison test uses an illustrative TLS persona.
- The published Apache bundle has no `miss.tls_fallback`: over TLS, a request form that was
  not captured (a plain HTTP/1.1 GET of an unknown path without `Connection`) gets the error
  page that names port 80.

## Engine hooks wired by the farm

What each service hands its engine beyond the basic handler, and where it is configured.
Every new descriptor field is optional and defaults to the earlier behaviour.

| Service | Hook | Farm side |
|---|---|---|
| `ssh` | `file_system`, `file_sink`, `file_event` | `ssh::files::ActorFiles`: SFTP and SCP over the actor's shell world (`ssh::actorfs`), POSIX permissions from the world's `/etc/passwd` and `/etc/group`, uploads stored in the recording and kept in the world (bounded by the world's `max_bytes`); only when the persona has `sftp`/`scp`. Operations and downloads are `rshoney.command` (interface `sftp`/`scp`, at most `capture.max_file_operations`), uploads `rshoney.file`, honeytoken paths `rshoney.honeytoken` |
| `ssh` | `admit`, `start`, `file_system`, `file_sink` | descriptor `twin_shell` (`ssh::descriptor::TwinShellSpec`): after an accepted honey login, the first session channel takes a twin and the connection's shell, exec, SFTP and SCP run on it over SSH (`ssh::twin`); else the descriptor's `fallback`. Events as without a twin, marked `command.twin` with source `real`, plus `rshoney.twin` with `ssh_session` (`ssh/README.md`) |
| `ssh` | `forward_policy` | descriptor `forwarding` (`ssh::descriptor::ForwardingSpec`): `direct_tcpip` rules (hosts, ports) to `persona` (default), `refuse`, `discard`, `close` or `twin { service, fallback }`; `tcpip_forward` `persona` or `refuse`. A twin channel goes to `lease.endpoint(service)` only (`rshoney.twin` `attached` with `ssh_direct_tcpip`), never to the requested host. Certificates and `sk-*` keys reach the credential event (`certificate`, `security_key`) |
| `telnet` | `tls_upgrader` | descriptor `tls` (a `shared::tls::TlsRef`), used when the persona has `negotiation.start_tls` |
| every TLS service | session cache, renegotiation | one `rsh_tls::SessionCache` per listener (`TlsRef.session_cache`, default 1024; FTP control and data connections share it); `TlsObserver::renegotiation` events are `rshoney.tls` with `extra.renegotiation` (at most 16 per handshake) |
| `ftp` | `FtpFileSystem::set_mode` | `SITE CHMOD` kept in the actor's rsh-vfs overlay (owner check by rsh-vfs) |
| `smb` | `SmbFilesystem::set_basic` | times and attributes kept in the actor's overlay |
| `postgres` | cancel hooks, `token_exchange` | one `CancelRegistry` per surface (`cancel_keys`, default 4096); a cancel acts only when the persona defines `query_canceled`; the cancel connection's `rshoney.db` `CancelRequest` carries `routed`. `ntlm_persona` runs the tokens of `gss`/`sspi` rules |
| `tds` | `on_bulk_load`, `relay` | bulk-load data stored as JSON and reported as `rshoney.file` (`bulk_load: true`); no twin path, so `relay()` stays none |
| SMB, RDP, LDAP, SMTP, IMAP, POP3, TDS, PostgreSQL | NTLM channel bindings | `shared::tls::TlsChannelBindings`: `tls-server-end-point` (RFC 5929) of the certificate the connection was served, passed with `NtlmFactory::with_channel_bindings`; plain TCP (SMB) has none (not checked). RDP assumes its TLS for CredSSP |
| `rdp` | `on_extension_event` | standard security, RDSTLS and activation events as `rshoney.rdp` (`phase`, `stage`); a MAC mismatch is `rshoney.anomaly` `mac_mismatch` |
| `kerberos` | `DecoyState::with_store` | `kerberos::tickets::NodeTicketStore`: issued tickets written through to the node's state store (ticket keys expire with the ticket; an index of the 1024 most recent), reloaded at a surface's first session; `node.max_ticket_records` in memory. Ticket-granting keys still derive from the kept seed. Password-change and PKINIT certificate credentials are reported with `purpose` and no verdict |
| `redis` | `shared_state`, `state_scope` | the actor's server-wide state (`CONFIG SET`, `REPLICAOF`, ACL users and log) in scope `actor:<actor>`, saved with its keyspace in `shared.state`, so it survives reconnections and is never another actor's |
| `imap`, `pop3` | `MailStore` quota, QRESYNC, maildrop lock | the engine's `MemoryStore` (one per decoy version) implements them; IMAP `COMPRESS=DEFLATE` is withdrawn from the persona unless the descriptor sets `allow_compress: true` |
| `snmp` | stream surface, notifications | a TCP `snmp` surface is served by `rsh_proto_snmp::stream::serve_connection` with the same agent as the UDP surface of the same port when both are built from the same inputs; scheduled traps and informs leave through the UDP timer hook, from the decoy's address and the surface port |

## Still to attach

Every engine of the workspace is attached. A new engine follows "Adding a service" above.

## Data listeners (second connections back to the decoy)

A session that must tell its client to open a second connection to the server (FTP passive
mode) asks the node for a data listener; a service never binds. `SessionCtx::data_listeners`
is `Some` for stream sessions when `frontend.data_listeners.enabled` is on and the frontend
can open listeners (`Frontend::data_binder`), `None` otherwise (datagram sessions, the
channel frontend): answer then as the persona does when no port is free.

```rust
// crate::frontend::data
pub trait DataListeners: Send + Sync + 'static {
    fn listen(&self, request: DataListenRequest)
        -> BoxFuture<'_, Result<DataListener, DataListenError>>;
}
pub struct DataListenRequest {
    pub ports: Option<(u16, u16)>,   // the product's range, intersected with the node's
    pub wait: Option<Duration>,      // capped by max_wait_ms
    pub any_peer: bool,              // default: only the control peer's address
    pub label: Option<String>,       // label of the recorded stream
}
impl DataListener {
    pub fn local_addr(&self) -> SocketAddr;   // decoy address and port: what to announce
    pub fn bound_addr(&self) -> SocketAddr;   // where the frontend listens
    pub async fn accept(&mut self) -> Result<DataConnection, DataListenError>; // cancel-safe
}
pub struct DataConnection { pub io: BoxedIo, pub peer: SocketAddr, pub local: SocketAddr,
                            pub foreign: bool, pub stream: Option<StreamId> }
pub enum DataListenError { Unavailable, SessionLimit, NodeLimit, NoPort(String), TimedOut,
                           TooManyForeign, Cancelled, Closed }
```

What the node enforces (`DataListenerHub`, one per node):

- the listener opens on the decoy address the session reached, with a random port of
  `frontend.data_listeners.port_min..=port_max` narrowed by `request.ports` (the node's range
  when they do not overlap; `frontend.ephemeral_ports` lets the kernel choose);
- one connection, then the listener closes; it also closes at its time limit
  (`request.wait`, at most `max_wait_ms`), awaited or not, and when the session is cancelled;
- only a connection from the control connection's peer address is handed over unless
  `request.any_peer` (then flagged `foreign`); others are closed at once, noted in the
  recording (`data_listener_refused`) and counted; past `max_foreign_per_listener` the
  listener closes with `TooManyForeign`;
- bounds: `max_open_per_session` and `max_open_per_node` (listeners and their connections
  open at once), `max_per_session` (over a session's life); refusals are counted;
- the accepted stream is recorded in the session as a wire stream of its own (labelled, same
  decoy and session), and fails reads and writes once `ctx.cancel` fires.

Configuration (`frontend.data_listeners`, every field optional): `enabled` (true),
`port_min` (49152), `port_max` (65535), `max_wait_ms` (120000), `max_open_per_session` (4),
`max_per_session` (256), `max_open_per_node` (1024), `bind_attempts` (32),
`max_foreign_per_listener` (64). Metrics: `data_listeners_opened`, `data_listeners_refused`,
`data_listener_timeouts`, `data_connections_accepted`, `data_connections_foreign_refused`.

A frontend offers the hook by implementing `DataBinder` (bind a logical decoy address,
return a `DataSocket` whose `accept` is cancel-safe) and returning it from
`Frontend::data_binder`; `SocketDataBinder` does it for kernel sockets (honouring
`bind_map` and `ephemeral_ports`). Another frontend, or a test, may implement
`DataListeners` itself and build listeners with `DataListener::from_parts`. Tests:
`tests/it/core_data_listener.rs`.

## Sessions that arrive through the tunnel (`frontend.kind: tunnel`)

With the tunnel frontend a session's bytes come from rsh-netstack (a userspace TCP/IP stack
per decoy address, fed by sensors over WireGuard) instead of a kernel socket. A service sees
no difference in the API:

- `ctx.conn.peer` is the attacker's true address and port as the sensor captured it, and
  `ctx.conn.local` the decoy address and port the attacker reached (not the node's address);
  datagram replies go back to that peer through the same sensor.
- The stack's wire behaviour (ISN, options, window, TTL, closed and filtered ports) comes from
  the address's `netstack` persona, not from the service. The open ports are the decoy's
  surfaces; the rest of the address's surface comes from `frontend.tunnel.surface`.
- Data listeners (above) work on tunnel addresses: `DataListener::local_addr()` is the decoy
  address with the chosen port, opened on a companion stack for that port, and the peer rule,
  time limits and bounds are the same (`core_tunnel::data_listeners_open_on_tunnel_addresses`).
- `Accepted.client_syn` carries the client's SYN as the stack saw it (headers verbatim,
  options in order, decoded fields); the node attaches it to the connection-open event as
  `rshoney.connection.client_syn` (no rsh-core field yet). At most
  `frontend.tunnel.limits.client_syns_kept` SYNs wait for their connection.
- `ctx.reset_connection()` does nothing yet through the stack (no abort hook): the connection
  ends with an orderly close when the service returns. A persona that must answer with a
  reset cannot do so through the tunnel.
- Replies and timer sends are bounded twice: by the node's datagram guard (`PeerGuard`) and
  by the tunnel's egress guard (only to a remote that sent to that decoy address through a
  sensor, within the amplification budget). A dropped reply is counted, never an error to the
  service.
- Back-pressure is per stack: the stack's `bridge` buffers and `stack` limits apply before
  the node's session budgets.

## Stream hand-over to a twin (`twins.stream`)

Any clear-text TCP protocol can be relayed to the decoy's twin instead of (or before) its
engine, without the engine's help:

```yaml
twins:
  stream:
    protocols:
      postgres: { service: postgres }                  # twin first, engine on refusal
      vnc:      { service: vnc, on_refusal: close }    # relay only: no engine needed
    relay: { max_duration_ms: 600000, idle_timeout_ms: 120000 }
```

For a surface whose `protocol` is listed, on a decoy whose policy grants a twin, the decoy
build wraps the surface's engine (`handover::wrap`); a listed protocol with no engine in the
build gets the route `twin-relay`. Each session then:

1. is checked against the decoy's egress policy (`TwinManager::egress_check`, computed when
   the decoy is built and enforced by `TwinManager::acquire` for every service: a twin kind
   with a default route is refused for `egress.mode: deny_all`, and for `fake_internet` when
   the node runs no fake internet) and the recorder (a recorder that must stop closes the
   gate);
2. qualifies through `TwinManager::acquire` (node rules, then the decoy's grant) on what is
   known at the first byte (`TwinManager::first_byte_facts`): the watch list, the exposure
   class, and what earlier sessions of the same actor key showed on this decoy through any
   service: an accepted (honey) credential or a command (`twin::ActorFactsSink` sees every
   event on its way to the bus), the furthest HTTP exploit stage, a MySQL statement without
   an answer after a honey login. Under the decoy's `max_concurrent`, the desired state's
   pool size (`twin_pools[].max_size`) and the pool's limits;
3. is relayed byte for byte from its first byte to `lease.endpoint(service)` (never to an
   address from the session), with the twin side recorded as a stream labelled `twin`;
4. ends with the session (kill switch, removal, shutdown), the lease (gate trip), the gate
   closing, or a relay limit (`relay`, `max_duration_ms` capped by the decoy's `max_session`
   and the desired pool's `max_session_seconds`, `idle_timeout_ms` by its
   `idle_timeout_seconds`).

**Egress modes on twin networks.** `fetch_proxy` is served by the node's fake internet:
its fetch policy (`fakenet.config.fetch`, the upper bound) is narrowed at every apply to the
decoys whose `egress.fetch_proxy` is set and to their sessions on a twin, with the smallest
`max_bytes` and `max_fetches_per_session` and the common schemes; the fake internet tells a
twin's session from the sources the driver's network identity names for that twin (the kind's
`network.twin_address` besides them with Docker, and alone when a driver names none: every
twin of a Firecracker kind has that same address inside), or from the twin identifier a twin
gateway names in its PROXY header (`TwinDirectory`); a fetch it cannot tie to a session
is refused. `controlled_callback` is not provided: the farm opens no path out of a twin network
(build warning `twin egress: …`, like every part of an egress policy a twin cannot have).

**What a twin does on the network** is recorded for every service alike (`outbound`; see
`README.md`, "What a twin does on the network"). A service has nothing to do: the pipeline
registers each session, and the twin manager attaches it to its twin. Code that gives a
second session a twin that already serves one must call `Outbound::attach` for it too and
keep the `Attachment` as long as the session holds the twin.

A refused session goes to the engine untouched (`on_refusal: engine`, the default; it has
read nothing) or is closed (`close`, and always when there is no engine). Events: `rshoney.twin`
`attached` (marked `rshoney.response.basis: twin`), `detached` (duration and byte counts),
`unavailable` (reason); counters `rsh_farm_decoy_twin_sessions`, `rsh_farm_twin_refused`,
`rsh_farm_twin_failures`. A service does nothing to be handed over. A service that wants to
serve first and hand over later must give back the bytes it consumed, as the HTTP service
(request replay) does; the RDP service hands over an actor that authenticated on its *next*
connection, from the first byte. `twins.stream` listing `rdp` hands over the first connection
itself when the node's rules qualify it at the first byte. Tests: `tests/it/core_handover.rs`,
`svc_windows::rdp_hands_an_authenticated_actor_to_the_twin_on_its_next_connection`,
`svc_windows::twins_stream_hands_the_first_rdp_connection_to_the_twin`.
