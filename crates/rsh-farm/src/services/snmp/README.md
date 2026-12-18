# Datagram services: `snmp` and `ike`

These two services attach rsh-proto-snmp's agent and rsh-proto-ike's responder to the farm
node, so a firewall or VPN-gateway decoy answers SNMP and IKE over UDP end to end. Feature
`svc-datagram`. Code: `src/services/snmp/` (the SNMP service and the datagram plumbing both
services share, now `src/shared/datagram.rs`, re-exported as `services::snmp::datagram`) and
`src/services/ike/`.

## Public API

```rust
// rsh_farm::services::snmp
pub fn service() -> Arc<dyn Service>;                 // protocol "snmp", UDP
pub struct SnmpService;                               // ::new(), ::instances() -> Vec<Arc<SnmpInstance>>
impl SnmpInstance { pub fn state(&self) -> SnmpState; pub fn engine_counters(&self) -> serde_json::Value; }
pub struct SnmpAuth;                                  // AuthPolicy over HoneyAuth + community accounts
pub mod descriptor;   // SnmpServiceDescriptor, FactSource, BasisName, load, parse_yaml, resolve_facts
pub use crate::shared::datagram; // DatagramSettings, AggregationSettings, Engine, Driver, Aggregator, serve()
pub mod telemetry;    // SNMP event -> rsh_core event mapping

// rsh_farm::services::ike
pub fn service() -> Arc<dyn Service>;                 // protocol "ike", UDP
pub struct IkeService;                                // ::new(), ::instances() -> Vec<Arc<IkeInstance>>
impl IkeInstance { pub fn state(&self) -> IkeState; pub fn engine_counters(&self) -> serde_json::Value; }
pub struct IkeServiceDescriptor;
pub struct IkeAuth;                                   // decide(&cred, matches_persona_key) -> AuthDecision
```

Both implement `ServiceInstance::datagram` (one datagram in, replies to the sender out),
`serve` and `warnings()` (shown by `--check`). IKE is UDP only (`serve` answers
`unsupported_transport`). A TCP `snmp` surface serves SNMP over TCP (RFC 3430) with
`rsh_proto_snmp::stream::serve_connection`, bounded by the persona's `safety.stream`; it shares
the agent of the UDP surface of the same decoy port when both are built from the same
documents, facts, persona accounts and addresses (`SnmpService` keeps the shared cores), and
publishes the stream's telemetry at the end of the connection and at each tick. Notifications
the persona schedules (`notifications.send`) leave through the UDP surface's timer hook, from
the decoy's first address of the receiver's family and the surface port.

## Descriptors (rule R1)

Nothing an attacker can observe is a constant in this code. `build()` loads
`descriptor(<service>, <profile name>)` and the engine documents it names, and fails with a
message naming the missing or invalid document.

### `snmp/<profile>`

```yaml
persona: vpn-gw-snmp            # descriptor("snmp-persona", …): rsh-proto-snmp persona
tree: vpn-gw-tree               # descriptor("snmp-tree", …): rsh-snmp-tree/1 object tree
# walk: vpn-gw-walk             # or descriptor("snmp-walk", …): `snmpwalk -On` text, imported
facts:                          # persona facts set per decoy (optional)
  sysName: { decoy_fact: host.name }    # from the decoy's runtime facts (dotted path)
  serial:  { kept: { octets: 8 } }      # random, generated once per decoy, kept (catalog.persistent)
  domain:  { value: corp.example }      # literal
community_accounts: [snmp-ro]   # persona accounts whose password is also a community
basis: exact                    # rshoney.response basis of answers (default synthetic)
node:                           # optional, defaults shown
  max_fold_delay_ms: 2000       # longest engine delay waited for before replying
  max_outbox_per_peer: 8
  max_reply_bytes: 65507
  max_engine_events: 4096       # engine events buffered per call
  events: { window_ms: 60000, max_sources: 1024, max_kinds_per_source: 32,
            max_credentials_per_source: 32, max_samples: 8, burst: 200, per_sec: 50 }
```

One agent per SNMP surface. Exactly one of `tree` and `walk`; import problems (skipped
records, values the text cannot preserve, duplicates) become warnings.

### `ike/<profile>`

```yaml
persona: vpn-gw-ike             # descriptor("ike-persona", …): rsh-proto-ike persona (YAML tags)
vendor_ids: ike-vendor-ids      # descriptor("ike-vendor-ids", …): label table (optional)
nat_t_ports: [4500]             # decoy ports whose datagrams carry the non-ESP marker (required)
limits: null                    # rsh-proto-ike Limits, every field (engine defaults when null)
basis: synthetic
node: { … }                     # as for snmp
```

The IKE surfaces of one decoy version built from the same documents share **one**
responder (keyed by a digest of decoy, profile, persona and documents), so an initiator
that floats from 500 to 4500 continues its exchange. This deviates from "one engine per
surface" on purpose.

## Credentials

* **Communities** have no user name. The engine accepts communities of its persona's table
  itself; any other community goes to `SnmpAuth` only when the engine persona has
  `policy_access`: it is accepted when it equals the `snmp` password of one of the
  descriptor's `community_accounts` (principal: that account, `honey_account: true`).
  Community strings never appear outside the credential event's secret (walk summaries carry
  a count; table-accepted communities carry no principal).
* **USM users**: the engine verifies digests; users whose key is `from_policy` take their pass
  phrase from `known_password("snmp", user)`. Every attempt carries the crackable
  `$SNMPv3$…` line.
* **IKE**: the responder looks the pre-shared key up with `known_password("ike", identity)`
  first, so a honey account's password is the key the peer's proof is checked against.
  `Authorize` actions are answered at once and fed back with `auth_decided` before the
  datagram's answer is returned: a clear-text secret is decided by `HoneyAuth`; a proof is
  accepted only when the engine found it matches its key (`matches_persona_key`) **and** that
  key is the password of a persona account for the identity (persona-table keys alone never
  accept). Crackable lines (`$ikev2-psk$…`, aggressive-mode lines) are in the secret.

## Datagrams, timers and delays

Each datagram: fire the engine's due timers, hand it the datagram, collect what it sends to
this peer. When the persona delays an answer (SNMP `timing`, IKE `delays`) the task waits
for it up to `max_fold_delay_ms` (and the node's `max_session_ms`), firing timers, and
returns the delayed answer as this datagram's reply. The engine's lock is never held across
an await. Answers above `max_reply_bytes` are dropped.

**Timers and unsolicited sends** (the node's timer hook, see `SERVICES.md`): both
instances implement `wants_tick`, `tick` and `shutdown` through `datagram::tick` and
`datagram::shutdown`. Every `limits.datagram.tick_interval_ms` the node fires the engine's due
timers; what the engine sends to anyone but the peer of the datagram being handled — IKE
retransmissions on the persona's schedule, answers delayed beyond the fold bound, an answer
released after the waiting task gave up — is queued (`max_unsolicited`, default 256; beyond,
counted in `driver.unsolicited_dropped`) and handed to the node at the next tick
(`driver.unsolicited_handed`). The node sends it only to a peer that recently sent to that
decoy address and within the amplification ratio (replies and timer sends together); the
rest is refused and counted. Half-open exchanges, idle sources and telemetry windows expire on
time, without traffic. `shutdown` flushes the open aggregation windows and SNMP walk
summaries when the instance stops (node shutdown, decoy removal or replacement).

## Telemetry

Typed `rsh_core` payloads through `ctx.emitter`: `Payload::Snmp` (`snmp-request`,
`snmp-set`, `snmp-notification`, `snmp-walk-summary`), `Payload::Ike` (`ike-exchange`,
`ike-client-offer` with the client fingerprint, proposals, vendor IDs and labels,
`ike-identity`, `ike-config-request`, `ike-scanner`), `Payload::Credential`
(`snmp-credential`, `ike-credential`; `result` is absent for IKE material captured without a
verdict, e.g. aggressive-mode HASH_R), `Payload::Anomaly` (codec and protocol anomalies,
amplification caps). Answers carry `rshoney.response` with the descriptor's `basis`.

**Aggregation** (`datagram::Aggregator`): per source address and window (`window_ms` from
the source's first datagram), the first event of each kind is published and the rest are
counted; when the window closes a `datagram-summary` event (`rshoney.<snmp|ike>.aggregate`:
datagrams, bytes, replies, ports, counts per category, repeats, suppressed) is published if
there was more than one datagram. Bounded: `max_sources` open windows (the oldest closes
early), `max_kinds_per_source` kinds, `max_credentials_per_source` distinct credential
attempts (so protocol chatter cannot crowd credentials out, and one source cannot spend the
budget on a brute force), and one token bucket (`burst`, `per_sec`) over everything the
instance publishes; what exceeds it is merged into one overflow summary per window.

## State and limits (tests read them)

`SnmpState`: tracked sources, overlay sources, pending responses, driver and aggregator
counters. `IkeState`: half-open exchanges, tracked sources, timers, pending sends,
retransmissions counted, driver and aggregator counters. Engine-side bounds (rate budgets,
amplification caps, cookie thresholds, maximum sources) come from the engine personas and
`limits`.

## Tests

`tests/it/svc_datagram.rs` (feature `svc-datagram`), fixtures in
`tests/fixtures/svc-datagram/` (all `illustrative-*`, UNVERIFIED), helpers in
`tests/svc_datagram_support/`, which includes the engines' own test clients in place
(`rsh-proto-snmp/tests/common`, `rsh-proto-ike/tests/support`) and their fixtures (object
tree, walk text, vendor-ID table).

* SNMP: table, honey (policy) and unknown communities; view-limited answers; get-next walk
  equals the tree's system group; USM user with `from_policy` key (digest verified), wrong
  pass phrase and unknown user reports; per-decoy engine ID; credential events with crackable
  lines; request aggregation and window summary; no secret outside credential events;
  delayed answers folded. net-snmp `snmpget`/`snmpwalk` v2c and v3 (skipped when absent).
  Tree imported from walk text.
* IKE: IKEv1 main mode MM2 byte-exact against the persona; aggressive mode whose crackable
  line verifies against the honey password; IKEv2 IKE_SA_INIT, IKE_AUTH with the honey key
  (accepted) and a guess (rejected); NAT-T float from 500 to 4500 with the marker; keepalive
  silence; offer fingerprints.
* Timers: an IKE retransmission leaves through the timer tick (same bytes as the first
  answer, `unsolicited_handed` and the node's `unsolicited_sent` counted); half-open
  exchanges and idle SNMP sources expire without traffic.
* Safety: 600 spoofed get-bulk requests and 600 spoofed IKE_SA_INIT through the in-memory
  frontend: every SNMP reply within `max(allowance, factor × request)`, SNMP replies within
  the persona's global rate, IKE replies (retransmissions included) within the node's
  amplification ratio, cookie demands past the
  persona's threshold, tracked state within the limits, published events within the
  aggregators' budgets.
* Property: 160 arbitrary or mutated datagrams (SNMP v2c/v3, IKEv1/v2, NAT-T framing) to the
  three surfaces: every session ends with a valid summary and nothing panics.

## Verified against a real system, or not

* Verified: net-snmp 5.6.2.1 `snmpget`/`snmpwalk` (v2c and v3 authNoPriv/SHA) read the decoy
  over real UDP sockets.
* Not verified: no IKE client (ike-scan, strongSwan) was available; IKE is exercised with
  rsh-proto-ike's in-test initiators only. Every persona, tree and descriptor used is
  illustrative and invented; nothing here was captured from a reference device.

## Known gaps

* The node's per-datagram connection events are aggregated by the node
  (`limits.datagram.events`) independently of this service's own aggregation; under a flood
  both summaries appear.
* Aggregate summaries are carried in `extra.aggregate` of `SnmpDetail`/`IkeDetail` (no
  dedicated rsh-core field); the community list of walk summaries is reduced to a count.
* Main-mode PSK: the responder selects the key by peer address, so honey accounts keyed by
  an IP identity are only as good as the persona's address identities.
* Per-decoy stable IKE material: none needed today (responder SPIs are keyed hashes with a
  random input, cookie secrets rotate); the engine has no injection point if that changes.
