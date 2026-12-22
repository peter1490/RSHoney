# rsh-proto-snmp

SNMP agent emulator for decoy network devices. It answers v1, v2c and v3 (USM) requests from
a captured object tree, exactly as a persona says the device answered: same objects, same
order, same value encodings, same errors at the edges. It records every community string
and SNMPv3 user tried. It is built so that it cannot become a reflection amplifier.

The crate is a **sans-IO datagram state machine**. It never opens a socket, reads the
clock or draws randomness on its own: time and randomness come from `rsh_base::Env`, bytes
come from the caller. It depends only on `rsh-base` and external crates.

## Public API sketch

```rust
// Build
let persona = SnmpPersona::from_yaml(&text)?;              // strict serde + validate()
let tree = TreeDescriptor::from_yaml(&tree_text)?;          // "rsh-snmp-tree/1"
let (store, warnings) = ObjectStore::from_descriptor(&tree, &persona.encoding.values)?;
let mut agent = SnmpAgent::new(AgentConfig {
    persona: Arc<SnmpPersona>, store: Arc<ObjectStore>, env: Arc<dyn Env>,
    observer: Arc<dyn SnmpObserver>, auth_policy: Option<Arc<dyn AuthPolicy>>,
    decoy_id: String,
})?;

// Drive (now = env.monotonic())
fn handle_datagram(&mut self, now: Duration, peer: SocketAddr, local: SocketAddr, bytes: &[u8]) -> Vec<Transmit>;
fn poll_timeout(&mut self) -> Option<Duration>;   // next delayed response, idle source or overlay expiry
fn handle_timeout(&mut self, now: Duration) -> Vec<Transmit>;   // also scheduled traps/informs
fn flush_summaries(&mut self);                     // emit walk summaries at shutdown
fn set_notification_source(&mut self, local: SocketAddr); // else learned from the first datagram
fn notification_counters(&self) -> &NotificationCounters;  // traps/informs sent, resent, acked, given up
fn persona(&self) -> &SnmpPersona;
fn handle_stream_message(&mut self, now, peer, local, bytes: &[u8]) -> (Vec<Transmit>, Duration);
pub struct Transmit { pub to: SocketAddr, pub from: SocketAddr, pub payload: Bytes }

// Observe and review
pub trait SnmpObserver: Send + Sync + 'static { fn on_event(&self, event: SnmpEvent); }
fn stats(&self) -> &Stats;            fn drops(&self) -> &DropCounters;
fn engine_id(&self) -> Option<&[u8]>; fn tracked_sources(&self) -> usize;
fn overlay_sources(&self) -> usize;   fn pending_responses(&self) -> usize;
fn amplification_report(&mut self, max: usize) -> Vec<AmplificationWarning>;

// SNMP over TCP (RFC 3430): one connection, framed by BER length, bounded by safety.stream
pub async fn stream::serve_connection(io: impl rsh_base::Io, conn: ConnInfo,
    agent: Arc<Mutex<SnmpAgent>>, env: Arc<dyn Env>) -> Result<StreamSummary, StreamError>;
// StreamSummary { peer, messages, responses, bytes_in, bytes_out, end: StreamEnd, unframed }

// Walk importer
pub fn import::import_walk(text: &str, source: &str) -> (TreeDescriptor, ImportReport);
pub fn import::import_walk_with_names(text: &str, source: &str, names: &NameMap) -> (TreeDescriptor, ImportReport);
pub fn import::render_walk(desc: &TreeDescriptor) -> String;
let (names, bad_lines) = NameMap::parse(&snmptranslate_tz_output);   // "name" "oid" per line
// Names from MIB files (SMIv1/SMIv2), without net-snmp:
let (names, report) = mib::parse_mibs([("IF-MIB.txt", bytes)], &mib::MibLimits::default());
// MibReport { modules, resolved, problems: Vec<MibProblem { source, line, message }>, problems_dropped }
```

Lower layers are public for tools and tests: `ber` (codec), `message` (v1/v2c/v3 framing),
`usm` (keys, HMAC, ciphers), `value`, `oid`, `view`, `stats`, `limits`.

`examples/udp_agent.rs` drives the agent from a tokio UDP socket and prints events as JSON:
`cargo run --example udp_agent -- <persona.yaml> <tree.yaml> [127.0.0.1:1161]`.

## Modules

| Module | Content |
|---|---|
| `ber` | Own BER codec: absolute-offset TLV cursor, integers of any length (i128 internally), unsigned with sign-octet quirks, OIDs (first-two-arcs rule, sub-identifiers up to 64 bits decoded, >32 bits flagged), NULL/exceptions, length forms. Every deviation is an `Anomaly`, accepted or rejected per `DecodeOptions`. Indefinite lengths and high tag numbers are always rejected. At most 32 anomalies kept per datagram. |
| `message` | v1/v2c community messages, v3 header, USM parameters, scoped PDU (plain or encrypted), all PDU types incl. v1 trap. Raw bytes of request ids, msg ids, names and values are kept for verbatim echo. Encoding helpers take per-element `LengthForm`/`IntegerForm`. |
| `usm` | RFC 3414 password-to-key and localisation; HMAC-MD5-96, HMAC-SHA-96, HMAC-SHA-2 (RFC 7860); DES-CBC, 3DES-EDE, AES-128/192/256-CFB (RFC 3826, Blumenthal key extension), AES-192/256 Reeder extension. Constant-time digest check. |
| `store` | Compact sorted object store (arena of arcs + pre-encoded values, 20-byte entries): lookups, lexicographic get-next, subtree skipping. Dynamic rules evaluated by the agent. |
| `view` | VACM-style views (subtree, mask, include/exclude; longest match wins) with skip-ahead over excluded subtrees. |
| `dynamic` | Clocks, counter series (rate, jitter, monotonic, 32/64-bit wrap), templates over persona facts, DateAndTime. |
| `agent` | The state machine: rate budgets, decoding, communities, USM, reads, bulk, sets (with RowStatus row creation), response fitting, amplification cap, delays, scheduled notifications, telemetry. |
| `stream` | SNMP over TCP: BER framing, per-connection bounds, the agent behind a mutex. |
| `import` | Importer for walk-tool output (numeric, or textual with a `NameMap`); renderer back to numeric text. |
| `mib` | Reader of MIB files for the names they give identifiers: `OBJECT IDENTIFIER`, the SMIv2 macros, `TRAP-TYPE` (as `enterprise.0.n`), `IMPORTS`; names as `Module::name`, and bare when unambiguous. Types and syntax are skipped, not checked. Bounded by `MibLimits`; linear in the input. |
| `event` | Typed, serde-serialisable events and the observer trait. |
| `stats` | Standard SNMP/USM statistics counters (served and used in reports) and drop counters. |
| `limits` | Token bucket, bounded LRU map. |

## Persona reference (`SnmpPersona`, YAML, unknown fields rejected)

Externally tagged enums use maps: `{ respond: { error_status: 5, error_index: 0 } }`,
`{ at_least: 2 }`. `from_yaml` runs `validate()`, which checks every cross-reference and
range and returns warnings.

| Section | Meaning |
|---|---|
| `name`, `facts` | Label; string facts used by templates and engine-id derivation. |
| `clocks` | Named clocks: `{ booted_at_unix: n }` (stable across restarts) or `{ up_for_secs: n }`. |
| `series` | Counter accumulators: `initial`, `clock` (null = agent start), `rate_per_sec`, `jitter` (fraction, per increment). |
| `versions` | `v1`, `v2c`, `v3` switches; `unsupported: silence`. |
| `communities` | `community` (text or `{hex}`), `access` (`read_only`/`read_write`), `read_view`, `write_view`, `versions`, `sources` (CIDRs; empty = any). |
| `policy_access` | Grant used when `AuthPolicy` accepts a community not in the table (null = table only). |
| `unknown_community` | `silence` or `respond {error_status, error_index}`. |
| `views` | Named views: list of `{subtree, mask (hex or null), included}`. |
| `encoding` | `lengths` per element (message, pdu, varbind_list, varbind, field, v3 parts): `minimal`, `{at_least: n}` (long form for ≥128), `{always: n}`. `integers` per field: `minimal` or `{min_octets: n}`. `values`: length, integer, unsigned (`leading_zero`, `min_octets`), oid (`empty: zero_length/zero_dot_zero`, `single_arc`). `echo`: `raw` or `reencode` for request id, names, values, msg id. |
| `decoding` | Tolerance per deviation (`accept`/`reject`): non-minimal length/integer/sub-identifier, zero-length integer/OID, integer overflow, negative unsigned, sub-identifier overflow, NULL with content, trailing and inner trailing bytes; `max_length_octets`, `max_oid_arcs`. |
| `limits` | `max_message_size` (answers), `max_request_size` (larger requests dropped unread), `max_varbinds`. |
| `errors` | `too_big` (which varbinds a tooBig carries, v1/v2), `v1_counter64` (`skip`/`send`), `malformed` (`silence`/`gen_err`), `bulk_in_v1`, `bulk` (`max_repetitions_cap`, `max_varbinds`, `stop_when_all_end`, `truncation: varbind/repetition`, `negative: clamp/gen_err/silence`), `missing.infer_from_instances` (noSuchObject vs noSuchInstance), `zero_request_id`. |
| `writes` | `mode: refuse/overlay`, `writable` subtrees, error codes `{v1, v2}` for `denied`, `refused`, `no_such`, `wrong_type`, `wrong_length`, `overlay_full`. Overlays are per source IP and never touch the shared tree. `rows` (default empty): creatable tables `{entry, status_column, columns: [{column, value_type, required}], max_index_arcs, inconsistent_value, wrong_value, no_creation}`. RowStatus createAndGo, createAndWait, active, notInService and destroy act on the source's overlay; created rows show in gets and walks of that source only. |
| `timing` | `response`, `report`, `set` delay distributions (`fixed {us}`, `uniform {min_us,max_us}`, `empirical {samples_us}`), `per_varbind_us`. |
| `notifications` | `inform: acknowledge/silence`. Traps are recorded, never answered. `send` (default empty): scheduled notifications `{to, version: v1/v2c/v3, community (v1/v2c), v3: {user, level, context, receiver_engine_id} (v3), kind: trap / {inform: {timeout_ms, retries}}, after_secs, every_secs, count, trap_oid, v1: {enterprise, agent_addr, generic, specific}, varbinds: [{oid, raw}], uptime_instance, trap_oid_instance}`. Varbinds without `raw` take their value from the tree, and are left out when the tree has none. `max_outstanding_informs` defaults to 16. A v3 message takes the protocols and keys of the named `v3.users` entry. A trap is secured for this engine. An inform is secured for the receiver: unless `receiver_engine_id` is set, its engine id is discovered and its clock taken from its reports (RFC 3414 §4), at most 3 extra sendings per inform; each resending has a new msgID. Informs need a pass phrase or a master key (a localized key is bound to one engine). |
| `v3` | `engine_id` (`{literal: {hex}}` or `{derived: {prefix_hex, octets, seed_fact}}` = prefix ‖ SHA-256("rsh-proto-snmp/engine-id" ‖ fact)[..octets]), `engine_boots`, `engine_time_clock`, `max_message_size`, `time_window_secs`, offered `auth_protocols`/`priv_protocols`, `users` (name, auth/privacy `{protocol, key}` with key `{password}`, `{master: {hex}}`, `{localized: {hex}}` or `from_policy`; `min_level`; views), `contexts`, `accept_empty_context_engine_id`, `reports` (report/silence per case; level of notInTimeWindow reports; request id when unreadable), `access_denied`. |
| `stats_initial` | Starting values of statistics counters (snake_case names). |
| `safety` | `amplification {max_factor, allowance_bytes, allow_exceed}`, `rate {per_source, global, over_budget: silence/{delay: {max_delay_ms}}}`, `max_sources`, `source_idle_secs`, `max_pending`, `overlay {max_sources, max_entries_per_source, max_value_len, ttl_secs}`, `max_walk_samples`, `max_scan_per_request`, `max_event_oids`, `stream {idle_secs, max_connection_secs, max_messages, max_delay_ms}` (SNMP over TCP). |

The two fixtures `tests/fixtures/illustrative-*.persona.yaml` exercise every section with
invented values (they are **not** product profiles).

## Tree descriptor (`rsh-snmp-tree/1`)

```yaml
format: rsh-snmp-tree/1
source: "where the walk came from"
objects: ["1.3.6.1.2.1.2.2.1.1"]        # declared objects (columns/scalars) for noSuchObject vs noSuchInstance
instances:
  - { oid: 1.3.6.1.2.1.1.7.0, type: integer, value: 6 }
  - { oid: 1.3.6.1.2.1.2.2.1.6.1, type: octet-string, hex: "02 00 5e 10 00 01" }
  - { oid: 1.3.6.1.4.1.32473.2.3.0, type: integer, raw: "02 04 00 00 00 05" }   # replayed verbatim
  - { oid: 1.3.6.1.2.1.1.3.0, type: timeticks, dynamic: { rule: uptime, clock: agent } }
```

Types: `integer`, `octet-string`, `null`, `oid`, `ip-address`, `counter32`,
`gauge32`/`unsigned32`, `timeticks`, `opaque`, `counter64`, `nsap-address`, `uinteger32`.
Dynamic rules: `uptime {clock}`, `series {series, divisor}`, `template {template}`
(`${fact}`, `$$` for `$`), `date_and_time {utc_offset_minutes, with_zone}`,
`jitter {base, spread}`, `engine_id`, `engine_boots`, `engine_time`, `stat {counter}`.
Static values are encoded once with the persona's value encoding; `raw` wins over it.

**Importer**: `import_walk` reads `snmpwalk -On` output (with or without `-Oe`; not `-Ot`,
which drops the type), and the default output of a walk without MIBs (`iso.3.6.1…`). `import_walk_with_names` also reads textual identifiers
(`SNMPv2-MIB::sysDescr.0`, `ifDescr.1`, `ifDescr[1]`, quoted string indexes) and textual OID values through a
`NameMap` loaded from `snmptranslate -Tz` output. Each record's identifier and the guesses
behind it are reported. It keeps types and flags what text cannot preserve: escaped strings,
unquoted (display-hinted) strings, colon-hex strings, enumeration labels, units, BITS labels,
Opaque floats, `Wrong Type` annotations, net-snmp's `.0` rendering of a zero-length OID.
Encoding forms (padding, raw malformed elements) never survive text: supply `raw` from a
packet capture. It reports skipped lines, duplicates, out-of-order records and end markers.

## Telemetry

Events (`SnmpEvent`, tagged by `event`): `request` (version, community/user, level, context,
ids, PDU, OIDs (bounded), wire features, outcome: response/report/dropped), `credential`,
`set`, `notification`, `anomaly` (decoding deviations with offsets), `amplification`
(truncated/too_big/dropped/exceeded), `walk` (per source: request ids, msg ids, bulk
parameters, starting points, furthest OID, end reached, communities, users, ports).

Credentials are `rsh_base::CapturedCredential`:

* community: `mechanism: "community"`, secret `Plaintext` (or `PlaintextBytes` if not
  UTF-8); decided by the persona table, then by `AuthPolicy` when `policy_access` is set.
* USM: `mechanism: "usm"`, `username`, `domain` = engine id (hex). Authenticated attempts
  carry `ChallengeResponse { scheme, challenge: whole message with zeroed auth parameters,
  response: received digest, crackable }`. `crackable` is the hashcat / John line
  `$SNMPv3$<type>$<msgID>$<message hex>$<engine id hex>$<digest hex>` with type 1 MD5,
  2 SHA-1, 3 SHA-224, 4 SHA-256, 5 SHA-384, 6 SHA-512, 0 = MD5-or-SHA-1 (12-octet digest,
  unknown user). Decisions: unknown engine/user, unsupported level, wrong digest, accept.

## Reflection and flood control

* Every answer (responses, reports, errors) ≤ `max(allowance_bytes, floor(max_factor ×
  request length))` unless `allow_exceed`; bulk answers are trimmed (whole varbinds or whole
  repetitions), otherwise tooBig, otherwise silence, each counted and reported.
* Global token bucket first (a spoofed flood creates no per-source state), then per-source
  bucket; over budget: silence or bounded delay.
* Bounded: tracked sources (LRU), overlays (sources, entries, value length, TTL), pending
  delayed responses, anomalies, OIDs per event, walk samples, scan work per request.
* `amplification_report` lists tree instances whose smallest get answer exceeds the cap.

## What is verified, and against what

* **Codec / USM**: RFC 3414 A.3.1/A.3.2 key localisation, RFC 2104/2202/4231 HMAC,
  NIST SP 800-38A F.3.13/15/17 CFB-AES, FIPS 81 DES-CBC, X.690 §8.19.5 OID example.
* **net-snmp 5.6.2.1 (installed locally, on an earlier development machine; the test skips
  where the tools are missing)**: full `snmpwalk`/`snmpbulkwalk` over v1, v2c, v3 MD5/DES and
  SHA/AES-128, compared instance by instance with the tree; wrong password refused.
* **net-snmp 5.9 (container `rsh-proto-snmp-netsnmp:1`, alpine + net-snmp-tools)**: bulk
  walks with SHA-224/256/384/512 and AES-128/192/256, which confirms the Blumenthal key
  extension for AES-192/256 matches net-snmp; `snmpset` creating, refusing and destroying
  rows (it names the persona's error statuses); `snmpset`, `snmpwalk` and an authPriv
  `snmpbulkwalk` over TCP; and textual walks, with and without MIBs, imported back to the
  same objects as the numeric walk, through the map `snmptranslate -Tz` prints.
* **MIB reader against net-snmp** (same container): over the 65 MIB files it ships, all 2636
  names `snmptranslate -Tz` prints resolve to the same identifiers (36 of them only as
  `Module::name`, because modules disagree on the bare name).
* **net-snmp 5.9.5.2 `snmptrapd` (container `rsh-proto-snmp-trapd:1`)**: decodes the
  scheduled v1 trap, v2c trap and inform and the authPriv (SHA-1, AES-128) v3 trap and
  inform; it answers the discovery, and its acknowledgements settle both informs (Linux
  only). Other v3 protocols and levels of notifications are only tested against this crate's
  own reading of RFC 3414 (`tests/notifications_v3.rs`).
* **RFC 2579** state table of RowStatus (`tests/rows.rs`), RFC 3416 trap and inform layout
  and retries (`tests/notifications.rs`), stream bounds (`tests/stream.rs`).
* The container tests run only when their image is present.
* Behaviour against **real devices is not verified**: there is no captured product persona.
  The fixtures are invented and marked `UNVERIFIED`.

## Assumed, not verified

* Reeder (`aes192-reeder`/`aes256-reeder`) and 3DES key derivations follow the drafts as
  understood; no interoperable peer was available to check them.
* Second field of the hashcat line is the msgID (tools ignore it, as far as known).
* Report security levels (notInTimeWindow at authNoPriv, others noAuthNoPriv), and RFC 3412
  never-report rules for Response/Report/Trap PDUs.
* `AuthPolicy` futures are polled once (sans-IO); a policy that is not immediately ready
  rejects with reason `policy_not_ready`.
* noSuchObject vs noSuchInstance inference from declared objects or sibling instances.
* RowStatus transitions and their error codes follow RFC 2579 as read; each code comes from
  the persona. Not checked against a real agent, and neither is how a real agent treats a
  stream. In stream mode the reflection cap is skipped, because TCP cannot be spoofed.
* A v2c inform is acknowledged by any Response with its request id from the receiver's
  address; the community of that Response is not checked. A v3 inform needs a Response at its
  own security level, from the learned engine, with a msgID the agent drew.
* A notification's contextEngineID is the agent's own engine id (RFC 3413 §3.3).
* Textual names resolve through the supplied map (the three roots `iso`, `ccitt` and
  `joint-iso-ccitt` need none); index syntax beyond numeric and quoted strings is not
  interpreted.

## Known gaps

* No TSM/DTLS and no proxy forwarding.
* The MIB reader takes names only: no types, index clauses or textual conventions. Textual
  indexes other than numbers and quoted strings (for example IMPLIED or display-hinted
  indexes) therefore stay unresolved and are reported.
* The stream entry point shares one agent behind a mutex; the integration crate owns the
  listener and limits the number of connections. A client that stops reading is dropped
  (`StreamEnd::WriteStalled`) after `safety.stream.idle_secs`.

## Tests

```sh
cd crates/rsh-proto-snmp
cargo test                                   # all suites; interop skips without tools/image
cargo clippy --all-targets -- -D warnings
cargo fmt --check
# optional container peers (about 20 MB each):
printf 'FROM alpine:3.21\nRUN apk add --no-cache net-snmp-tools\n' | docker build -t rsh-proto-snmp-netsnmp:1 -
printf 'FROM alpine:3\nRUN apk add --no-cache net-snmp net-snmp-tools\n' | docker build -t rsh-proto-snmp-trapd:1 -
```
