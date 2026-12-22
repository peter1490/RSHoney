# `rdp` service

Remote Desktop decoy for the farm node, backed by `rsh-proto-rdp`. Feature `svc-windows`,
protocol `rdp` over TCP. The engine answers the X.224 Connection Request, negotiates the
security protocol, upgrades to TLS, runs CredSSP/NLA and the MCS/GCC exchange as its persona
says. This service supplies the persona from the catalogue, TLS with the decoy's certificate
and handshake capture, NTLM through the decoy's honey accounts, telemetry, and what happens
after authentication. It never draws a desktop.

## Public API

```rust
pub fn service() -> Arc<dyn Service>;                 // registry entry
pub struct RdpService;                                // name "rdp"
pub struct RdpInstance;                               // one surface of one decoy version
impl RdpInstance { pub fn build(ctx: &DecoyContext<'_>) -> Result<Self, String>; }
pub mod descriptor { RdpDescriptor, TlsRef, AfterAuth, ServiceLimits, PERSONA_KIND = "rdp-persona" }
pub const DESCRIPTOR_KIND: &str = "rdp";
```

## Descriptor reference

`descriptor("rdp", <profile name>)`, YAML or JSON, unknown fields refused. Annotated example
(`tests/fixtures/svc-windows/illustrative-rdp-service.yaml`):

```yaml
persona: illustrative-windows-server-nla   # descriptor kind rdp-persona (rsh_proto_rdp::RdpPersona)
tls:                                       # for PROTOCOL_SSL and CredSSP, unless the surface
  tls_persona: illustrative-modern         # has its own tls block; required when the persona
  certificate: rdp                         # may select either
ntlm_persona: illustrative-ntlm-fs-store   # CredSSP token exchanges; required when the persona
                                           # may select CredSSP
after_auth:
  action: twin                             # or `refuse`
  service: rdp                             # twin endpoint name
  remember_actors: 4096                    # actors remembered as authenticated
  relay:                                   # rsh_twin::RelayLimits
    max_duration_ms: 3600000
    idle_timeout_ms: 900000
    max_bytes_to_twin: 67108864
    max_bytes_from_twin: 1073741824
    chunk_size: 16384
    connect_timeout_ms: 5000
    shutdown_timeout_ms: 2000
limits:
  event_queue: 1024                        # engine events queued; past it dropped and counted
  max_events: 500                          # events per session; past it dropped and counted
  kept_events: 25                          # optional: of those, kept for each kind of what
                                           # the client did (default: max_events / 20; at most / 5)
```

`after_auth`:

* `refuse`: the engine plays the persona's `endings` after credentials (an accepted honey
  account and a rejected one are both disconnected as the persona's server does, for example
  "insufficient privileges" for an account that may not log on interactively).
* `twin`: as `refuse` for the connection that authenticated; the actor is remembered, and its
  next connection is relayed byte for byte to the decoy's twin (`ctx.twin` and the node's twin
  manager), when the pool qualifies the session (`honey_credential_used`, or the actor or
  address is on the watch list). The relay starts at the first byte: a twin cannot take over a
  TLS/CredSSP session already established with the engine. Refused or unavailable hand-overs
  (gate closed, cap, pool) fall back to the engine and emit a `rshoney.twin` event
  (`unavailable`). A decoy with no twin policy only refuses (a `--check` warning says so).

Build rules: the descriptor, the engine persona, the TLS persona, the certificate and the NTLM
persona (when needed) must exist and parse; the persona must validate; relay limits must be
valid. Timeouts and message limits come from the engine persona (`timeouts`, `limits`).

## Events

| Dataset | Phase (`rshoney.rdp.phase`) | Content |
|---|---|---|
| `rshoney.rdp` | `connection_request` | `mstshash` cookie, requested protocols (names), negotiation flags, routing token, correlation info, oddities, request hex, `request_object` (stored bytes) |
| `rshoney.rdp` | `negotiation` | selected protocol or failure code |
| `rshoney.tls` | | handshake with JA3/JA4, ClientHello stored |
| `rshoney.rdp` | `credssp` | stage `start` (client version, mechanism, first token hex), `public_key_binding` (scheme, verified), `early_user_authorization` |
| `rshoney.credential` | | every attempt: cookie hint (no secret), NLA NTLM exchange (challenge–response), decrypted TSCredentials, Client Info; `source` says which |
| `rshoney.rdp` | `client_data` | client name, build, version, keyboard layout and type, digital product id, desktop size, colour depth, H.221 key, block order |
| `rshoney.rdp` | `client_info` | user, domain, alternate shell, working directory (the password is only in the credential event) |
| `rshoney.anomaly` | | engine anomalies with stage and excerpt |
| `rshoney.rdp` | `disconnect`, `session_summary` | stage, reason; summary also as recording note `rdp_summary` |
| `rshoney.twin` | | `attached`, `detached`, `unavailable` for hand-overs |

## Verified and not verified

Verified by tests: the X.224 Connection Request with a cookie and requested protocols gives
the persona's negotiation answer and the fingerprint event; protocols outside the persona's
rules get its failure code; missing documents fail the build with a clear message; arbitrary
bytes (proptest) end every session; cancellation ends a session promptly; the source scan
finds no socket, file or process API in this directory or the shared helpers it uses; no honey
password reaches an event or a TRACE log line. Twin hand-over with a twin pool on the
in-memory driver (`svc_windows::rdp_hands_an_authenticated_actor_to_the_twin_on_its_next_connection`):
the first connection is the engine's even where the node's rules would grant a twin; after a
honey NLA logon, the actor's next connection reaches the twin's `rdp` service from the first
byte, with `attached` and `detached` events naming the pool. With `twins.stream` listing `rdp`
(`svc_windows::twins_stream_hands_the_first_rdp_connection_to_the_twin`), the first connection
itself is relayed from the first byte when the node's rules qualify it at that point (watch
list, exposure class); the engine never sees it.

Not verified: no real RDP client (`xfreerdp`, `mstsc`) is installed on the test machine and
no container image with one exists, so TLS + CredSSP end to end runs only in the engine's own
tests. The fixtures are illustrative. The twin is a stand-in TCP server behind the in-memory
twin driver, not a real RDP host.

## Gaps

* Twin hand-over happens on the actor's next connection, not the one that authenticated
  (the logon is known only after the engine's TLS and CredSSP, which a twin cannot take
  over). For the first connection, use `twins.stream` (qualification at the first byte).
* The relay uses `NullTap`: the attacker side is recorded by the node, the twin side is not
  recorded separately.
* Standard RDP security (non-TLS) and RDSTLS/RDSAAD are what the engine supports.
