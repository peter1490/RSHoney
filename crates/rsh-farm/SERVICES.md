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

**Database services (`svc-db`).** `postgres`, `tds`, `mysql` and `redis` are wired: the
feature, the engine dependencies (`rsh-proto-postgres`, `rsh-proto-tds`, `rsh-proto-mysql`,
`rsh-proto-redis`) and the registry lines exist, and each module is a placeholder that claims
no protocol, so their surfaces stay closed until a service author writes `mod.rs` the same
way as the mail services: descriptor `descriptor("<service>", <profile name>)`, engine
persona, TLS through `shared::tls` (SSLRequest, pre-login TLS), credentials through
`HoneyAuth` (register a `ProofVerifier` for the engine's challenge–response scheme, see
below), per-actor state from `shared.state`.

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
`TokenExchangeFactory` from the catalogue's NTLM persona (`smtp::common::ntlm_factory`),
`shared::tls` (persona TLS upgrader with handshake capture and the TLS event),
`twin::TwinManager` (qualification and leases; relay only to lease endpoints),
`events::Basis` and `annotate_response` (response source),
`rsh_core::event::CredentialAttempt::from_captured` for credential events.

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
  (as `snmp::datagram::restamp` does).
* `snmp::datagram::{Driver, tick, shutdown}` packages this for an engine with an outbox: see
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
| `snmp` | `svc-datagram` | `snmp` (UDP) | rsh-proto-snmp | timer hook (expiry, aggregation windows), shutdown flush; see `src/services/snmp/README.md` |
| `ike` | `svc-datagram` | `ike` (UDP 500/4500) | rsh-proto-ike | retransmissions sent through the timer hook; see `src/services/snmp/README.md` |

## Still to attach

Placeholders (claim no protocol, surfaces stay closed): `ftp`, `smb`, `rdp`, `ldap`
(and CLDAP), `kerberos`, `postgres`, `tds`, `mysql`, `redis`.

| Service | Engine | Transport | Needs from the node |
|---|---|---|---|
| ftp | rsh-proto-ftp | TCP | FTP persona; `recording_upgrader` for AUTH TLS; `HoneyAuth`; VFS; `store_body` for uploads; data connections need frontend support for passive ports |
| smb | rsh-proto-smb | TCP | SMB persona; NTLM/SPNEGO `TokenExchangeFactory`; VFS shares; `store_body` for written files |
| rdp | rsh-proto-rdp | TCP | RDP persona; TLS upgrader (persona certificate); NTLM token exchange (CredSSP) |
| ldap, cldap | rsh-proto-ldap | TCP and UDP | directory built from the persona/world; StartTLS; NTLM/SPNEGO binds; CLDAP through the datagram path |
| kerberos | rsh-proto-kerberos | TCP and UDP | KDC persona; principals and keys from the persona accounts |
| postgres | rsh-proto-postgres | TCP | persona; SSLRequest upgrader; `HoneyAuth` (+ verifier for `md5`/SCRAM); per-actor state |
| mssql (tds) | rsh-proto-tds | TCP | persona; pre-login TLS upgrader; NTLM token exchange; `HoneyAuth` |
| mysql | rsh-proto-mysql | TCP | persona; TLS upgrader; `HoneyAuth` (+ verifier for its scheme) |
| redis | rsh-proto-redis | TCP | persona; `HoneyAuth`; per-actor state |
