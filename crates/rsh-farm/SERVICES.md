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
3. `Service::build(&DecoyContext)` runs once per decoy version. Load the engine persona from
   the catalogue by name (never from constants: rule R1) and fail with a message when
   something is missing; the reconciler then keeps the previous version.
4. `ServiceInstance::serve(io, SessionCtx)` runs one stream session; `datagram(DatagramIn,
   SessionCtx)` answers one datagram (sans-IO: return the replies). Return
   `SessionEnd { close_reason, tls_upgraded }`; the pipeline emits the summary, finishes
   the recording and isolates panics. Honour `ctx.cancel`.
5. Add an end-to-end test under `tests/` (port 0, illustrative fixtures) and a line in
   the table below.

## Service groups and build features

Every engine crate is a plain dependency of `rsh-farm`, so all builds share one dependency
graph. A `svc-*` feature only selects which service modules are compiled:

| Feature | Modules under `src/services/` |
|---|---|
| `svc-shell` | `ssh`, `telnet` |
| `svc-ftp` | `ftp` |
| `svc-mail` | `smtp`, `imap`, `pop3` |
| `svc-windows` | `smb`, `rdp` |
| `svc-directory` | `ldap` (LDAP and CLDAP), `kerberos` |
| `svc-datagram` | `snmp`, `ike` |
| `all-services` | all of the above |

Each module exports `pub fn service() -> Arc<dyn Service>`; `registry.rs` and
`services/mod.rs` already list every module behind its feature. While a group is being
written, build and test it alone, so that another group's unfinished code cannot break the
build: `cargo test --features svc-mail --lib` and `cargo test --features svc-mail --test
svc_mail`. A group's tests live in `tests/svc_<group>*.rs`, start with
`#![cfg(feature = "svc-<group>")]`, and keep fixtures under `tests/fixtures/svc-<group>/`.

## Descriptors and kept secrets

* `ctx.catalog.descriptor(kind, name) -> Result<String, FarmError>` returns the text of a
  document the service parses itself, with the engine crate's own loader: the engine
  persona, a directory, a mailbox seed, a MIB tree. It is read from
  `catalog.descriptors[kind][name]` or `<catalog.descriptors_dir>/<kind>/<name>.<ext>`.
  Convention: the service's own descriptor is `descriptor(<service name>,
  <ctx.binding.profile.name>)`, a small YAML document that names everything else the service
  loads (other descriptors, TLS persona, certificate, NTLM persona). Nothing an attacker can
  fingerprint is a constant in the service (rule R1).
* `ctx.catalog.persistent(kind, name, generate) -> Result<Vec<u8>, FarmError>` returns bytes
  generated once and kept across restarts under the node's state directory, readable by the
  owner only: SSH host keys, per-decoy service keys. Use the decoy id in `name`.

## What a service gets

`DecoyContext` (build time): `decoy`, `persona` (loaded persona with accounts and
certificates), `facts` (runtime fact tree), `binding` (profile and vuln packs), `surface`,
`catalog` (bundles, TLS/H2/NTLM personas, certificate identities), `auth` (`HoneyAuth`, the
`AuthPolicy` from the persona's honey accounts), `twin` (the decoy's twin hand-over when its
policy enables twins), and `shared` (`env`, per-actor `state` store, WASM `handlers`, `http`
settings, node `config`, `metrics`, `twins`, `honeytokens`).

`SessionCtx` (per session): `conn` (`ConnInfo`: session id, decoy id, peer, local), `actor`
(state key), `emitter` (typed events already stamped with decoy, session and source),
`recorder` (`store_body`, `note`, `wrap` for extra streams), `wire` (the recorded client
stream), `recording_upgrader(inner)` (TLS upgrades whose plaintext is recorded),
`reset_connection()`, `cancel`, `env`, `metrics`.

Shared building blocks: `shared::auth::HoneyAuth` (AuthPolicy), the NTLM
`TokenExchangeFactory` from the catalogue's NTLM persona, `shared::tls` (persona TLS
upgrader with handshake capture and the TLS event), `twin::TwinManager` (qualification and
leases; relay only to lease endpoints), `events::Basis` and `annotate_response` (response
source), `rsh_core::event::CredentialAttempt::from_captured` for credential events.

## Attached

| Service | Protocols | Engine | Notes |
|---|---|---|---|
| `http` | `http`, `https` (TCP) | rsh-http (HTTP/1), rsh-http2 (h2 via ALPN), rsh-profile runtime, rsh-script handlers | Basic, form and NTLM/Negotiate credentials; misses degrade or go to a twin |

## Still to attach

The engines below expose `serve_connection(io, ConnInfo, Arc<Persona>, Arc<dyn Handler>,
Arc<dyn Env>)` (stream) or `handle_datagram(now, peer, bytes)` (datagram), except mysql and
redis, which had no `serve_connection` entry point when this was written (their adapter
shape is to be confirmed). The farm side needs
a catalogue entry for the engine persona, a handler adapter, and the context listed.

| Service | Engine | Transport | Needs from the node |
|---|---|---|---|
| ssh | rsh-proto-ssh | TCP | SSH persona; host keys (catalogue, generated once like certificates); `HoneyAuth`; a per-actor VFS (rsh-vfs) and shell (rsh-clishell); `store_body` for uploads; command events; twin hand-over |
| telnet | rsh-proto-telnet | TCP | Telnet persona; `HoneyAuth`; VFS and shell as for ssh |
| ftp | rsh-proto-ftp | TCP | FTP persona; `recording_upgrader` for AUTH TLS; `HoneyAuth`; VFS; `store_body` for uploads; data connections need frontend support for passive ports |
| smtp | rsh-proto-smtp | TCP | SMTP persona; STARTTLS upgrader; `HoneyAuth`; `store_body` for messages |
| imap, pop3 | rsh-proto-mailbox | TCP | mailbox persona; STARTTLS upgrader; `HoneyAuth`; mailbox content from the persona |
| smb | rsh-proto-smb | TCP | SMB persona; NTLM/SPNEGO `TokenExchangeFactory`; VFS shares; `store_body` for written files |
| rdp | rsh-proto-rdp | TCP | RDP persona; TLS upgrader (persona certificate); NTLM token exchange (CredSSP) |
| ldap, cldap | rsh-proto-ldap | TCP and UDP | directory built from the persona/world; StartTLS; NTLM/SPNEGO binds; CLDAP through the datagram path |
| kerberos | rsh-proto-kerberos | TCP and UDP | KDC persona; principals and keys from the persona accounts |
| postgres | rsh-proto-postgres | TCP | persona; SSLRequest upgrader; `HoneyAuth`; per-actor state for query results |
| mssql (tds) | rsh-proto-tds | TCP | persona; pre-login TLS upgrader; NTLM token exchange; `HoneyAuth` |
| mysql | rsh-proto-mysql | TCP | persona; TLS upgrader; `HoneyAuth` |
| redis | rsh-proto-redis | TCP | persona; `HoneyAuth`; per-actor state |
| snmp | rsh-proto-snmp | UDP | agent persona (communities, USM users, MIB views); datagram path |
| ike | rsh-proto-ike | UDP 500/4500 | responder persona (proposals); datagram path |
