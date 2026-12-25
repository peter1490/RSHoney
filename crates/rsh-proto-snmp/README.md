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

`examples/udp_agent.rs` drives the agent from a tokio UDP socket and a TCP listener on the
same address and prints events as JSON:
`cargo run --example udp_agent -- <persona.yaml> <tree.yaml> [127.0.0.1:1161]`.

## Captured persona

`tests/fixtures/captured-net-snmp-5.9.4/` is net-snmp `snmpd` 5.9.4+dfsg-2+deb13u1 as Debian
13 packages it: `persona.yaml`, `tree.yaml` (3133 instances), the recorded conversation and
the set survey (`set_survey.json`: what a set of each instance was answered). Its `writes`
section is what `snmpd` let a manager with write access do, including creating USM users and
VACM rows (kept per source, without effect on access).
`PROVENANCE.md` there says how it was captured, what was changed and what to edit before
deploying it. The lab reference and the capture tools are in `lab/refs/net-snmp-5.9.4/`.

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
| `decoding` | Tolerance per deviation (`accept`/`reject`): non-minimal length/integer/sub-identifier, zero-length integer/OID, integer overflow, negative unsigned, sub-identifier overflow, NULL with content, trailing and inner trailing bytes, `varbind_trailing_bytes` (a third element in a varbind), `unknown_value_type`; `max_length_octets`, `max_integer_octets`, `max_oid_arcs`, `varbind_ends_with_value` (the next binding starts where the value ends, whatever the declared length says). Optional: `other_value_types` (value tags of other types that are taken, each with `min_octets`, `max_octets`, `unsigned`; when given it replaces `unknown_value_type`), `ip_address_length`, `max_unsigned_octets`, `zero_length_counter64`, and `v3` (bounds and order of the SNMPv3 header and USM checks: `exact_msg_flags`, `closed_header`, `max_engine_id`, `max_user_name`, `max_auth_params`, `max_priv_params`, `max_context_engine_id`, `max_context_name`, `unsigned31_boots_and_time`, `context_string_tags`, `bad_priv_params_are_decryption_errors`, `scoped_after_security`). |
| `limits` | `max_message_size` (answers), `max_request_size` (larger requests dropped unread), `max_varbinds`, `max_stream_message_size` (answers over TCP). |
| `errors` | `too_big` (which varbinds a tooBig carries, v1/v2; `community_overflow: too_big/silence` for a v1/v2c answer that does not fit a datagram), `v1_counter64` (`skip`/`send`), `malformed` (`silence`/`gen_err`), `bulk_in_v1` (`silence`/`gen_err`/`process`), `bulk` (`max_repetitions_cap`, `max_varbinds`, `stop_when_all_end`, `stop_ignores_last_repeater`, `truncate: varbind/repetition`, `negative: clamp/gen_err/silence`, `max_repeater_varbinds` shared by the repeaters, `over_msg_max_size: truncate/gen_err`), `missing.infer_from_instances` (noSuchObject vs noSuchInstance), `zero_request_id`, `null_set_value`, `v1_error_index` (`first`/`last` failing name). |
| `writes` | `mode: refuse/overlay`, `writable` subtrees, error codes `{v1, v2}` for `denied`, `refused`, `no_such`, `wrong_type`, `wrong_length`, `wrong_value`, `overlay_full`; `no_such_in` subtrees where a missing instance is `no_such`, `no_such_elsewhere` otherwise; `constraints` (`integer` range, `printable` text); `fail` (names a set fails on with a given error, `missing: true` also without an instance, `any_type: true` before the type is looked at, `values` only for those integers; error-status 0 accepts and forgets); `constraints` also take `values` (integer and unsigned ranges), `length` (octets of a string, arcs of an identifier), `number` (text that reads as a number), `no_leading_space`, `non_empty`, `no_nul`, `tags` (`{separators, list}`: SnmpTagValue or SnmpTagList), `oids` (accepted identifiers) and their own `error`; `spin_locks` (TestAndIncr objects: `{oid, wrong_value, wrong_type, any_instance}`); `empty_set_succeeds`; `count_bad_community_use`. Overlays are per source IP and never touch the shared tree. `rows` (default empty): creatable tables `{entry, status_column, columns: [{column, type, required, default, checks, row_checks, error, missing_row, read_only, copy_of, from_index, ends_at_nul, cases}], max_index_arcs (1..=128), inconsistent_value, wrong_value, no_creation, unknown_column, incomplete_create_and_go, repeated_status, first_status_counts, clone: {column, copy, no_source}, wait_status, stays_not_ready, active_not_in_service, destroy_missing, index: {parts: [integer/string/implied], error}}`. A column's `cases` (first match decides, before `error`) depend on the row: `{status, cloned, holds: [{column, oid}], same, values, oids, length, error, store}`. `checks` refuse a value whether or not the row is there; `row_checks` only for a row that is there or being made, a missing row being answered by `missing_row` first. A `copy_of` column (read only) holds what that column holds; an `ends_at_nul` column keeps a string up to its first NUL, also in rows of the tree. A required column is given only by a set, not by its default. Only an active row can be cloned, and only once: a later clone is accepted and changes nothing. RowStatus createAndGo, createAndWait, active, notInService and destroy act on the source's overlay; created rows show in gets and walks of that source only. |
| `timing` | `response`, `report`, `set` delay distributions (`fixed {us}`, `uniform {min_us,max_us}`, `empirical {samples_us}`), `per_varbind_us`. |
| `counting` | How the statistics counters advance where agents differ: `request_vars_when_answered`, `set_vars_never`, `set_requests_need_write_access`, `bulk_is_not_get_next`, `error_status_counters`, `unexpected_pdus_are_unknown_handlers`, `reports_not_counted_out`, `unknown_pdu_parse_errors`, `header_range_is_parse_error`, `access_denied_not_get_response`, `unsendable_responses_count_as_sent`. All default to off. |
| `notifications` | `inform: acknowledge/silence`. Traps are recorded, never answered. `send` (default empty): scheduled notifications `{to, version: v1/v2c/v3, community (v1/v2c), v3: {user, level, context, receiver_engine_id} (v3), kind: trap / {inform: {timeout_ms, retries}}, after_secs, every_secs, count, trap_oid, v1: {enterprise, agent_addr, generic, specific}, varbinds: [{oid, raw}], uptime_instance, trap_oid_instance}`. Varbinds without `raw` take their value from the tree, and are left out when the tree has none. `max_outstanding_informs` defaults to 16. A v3 message takes the protocols and keys of the named `v3.users` entry. A trap is secured for this engine. An inform is secured for the receiver: unless `receiver_engine_id` is set, its engine id is discovered and its clock taken from its reports (RFC 3414 §4), at most 3 extra sendings per inform; each resending has a new msgID. Informs need a pass phrase or a master key (a localized key is bound to one engine). |
| `v3` | `engine_id` (`{literal: {hex}}` or `{derived: {prefix_hex, octets, seed_fact}}` = prefix ‖ SHA-256("rsh-proto-snmp/engine-id" ‖ fact)[..octets]), `engine_boots`, `engine_time_clock`, `max_message_size`, `stream_max_message_size` (msgMaxSize over TCP; absent: the same), `time_window_secs`, offered `auth_protocols`/`priv_protocols`, `users` (name, auth/privacy `{protocol, key}` with key `{password}`, `{master: {hex}}`, `{localized: {hex}}` or `from_policy`; `min_level`; views), `contexts`, `context_name_ends_at_nul`, `accept_empty_context_engine_id`, `accept_any_context_engine_id`, `echo_context_engine_id`, `enforce_header_ranges`, `count_unreportable_classes`, `reports` (report/silence per case; `garbled_plaintext`; `ignore_reportable_flag`; level of notInTimeWindow reports; request id when unreadable, `priv_params_length_first`), `access_denied` (`keep_error_index`). |
| `stats_initial` | Starting values of statistics counters (snake_case names). |
| `safety` | `amplification {max_factor, allowance_bytes, allow_exceed}`, `rate {per_source, global, over_budget: silence/{delay: {max_delay_ms}}}`, `max_sources`, `source_idle_secs`, `max_pending`, `overlay {max_sources, max_entries_per_source, max_value_len, ttl_secs}`, `max_walk_samples`, `max_scan_per_request`, `max_event_oids`, `stream {idle_secs, max_connection_secs, max_messages, max_delay_ms}` (SNMP over TCP; also `max_request_size`, `wait_on_unfinished_header` and `max_length_octets`, 1..=8, the length octets a frame may use). |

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
`exact_objects` lists names that are noSuchInstance themselves while names below them are
not. `engine_id` (hex, optional) says which engine id the identifiers indexed by it (as
`usmUserTable` is) were recorded with: the agent presents them under its own. The dynamic
rule `ctime {utc_offset_minutes}` renders a C `ctime` string.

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

* **net-snmp 5.9.4 `snmpd` (Debian 13), captured** (`tests/captured_netsnmp.rs`). The
  recorded requests go into the decoy at the recorded times and every answer is compared
  element by element:
  * 1095 exchanges and 6 after a restart: v1, v2c, v3 discovery and each report with its
    level, get/getnext/getbulk edges, tooBig, sets, RowStatus on `vacmViewTreeFamilyTable`,
    malformed BER, 42 malformations of the SNMPv3 header and USM parameters (flag lengths,
    extra or short elements, over-long user names, engine ids, context and security
    parameters, boots and time out of range, unreadable scoped PDUs), 64 value tags and
    lengths in a set, the statistics counters around each kind of request, SNMP over TCP
    (v1, v2c and v3, split and joined segments, length headers of 5 to 127 octets), the
    net-snmp tools' own bytes and a whole walk;
  * 6888 exchanges with the tables a manager can create rows in (`usmUserTable`,
    `vacmSecurityToGroupTable`, `vacmAccessTable`, `vacmViewTreeFamilyTable`,
    `snmpTargetAddrTable`, `snmpTargetParamsTable`, `snmpNotifyTable`,
    `snmpNotifyFilterProfileTable`, `snmpNotifyFilterTable`, `schedTable`, `mteTriggerTable`,
    `mteObjectsTable`, `mteEventTable`, `nsDebugTokenTable`): every column a manager sets
    with a sweep of values, the refused ones also for a row that is not there, what is read
    back of accepted numbers and of a string holding a NUL, each RowStatus transition, sets
    on active rows, cloning a USM user; also sets of missing instances of the other table
    columns and of `nsExtendConfigTable`. Eleven reads after a refused value differ (see
    Known gaps);
  * 1351 exchanges changing the keys and protocols of rows cloned from users of each
    authentication and privacy protocol (a second reference holds the extra users);
  * 59 messages damaged inside the scoped PDU, with NUL in the context name or with a
    wrong length in a variable binding;
  * 24141 sets of every instance of the tree (its own value, another type, an implausible
    value, value sweeps), of which four differ (row index shape, see Known gaps);
  * 31452 probed names get the same noSuchObject / noSuchInstance / value answer.
  A further test changes one behaviour of the persona at a time and the replay must notice.
* **The same real clients against the reference and the decoy**
  (`lab/refs/net-snmp-5.9.4/capture/compare.sh`): 61 of 62 cases agree (net-snmp tools
  including `snmpusm` create, passwd, activate and deactivate and `snmpvacm`, nmap's SNMP
  scripts, `onesixtyone`, five walks); the one that differs is a get as a user `snmpusm`
  created. The set survey run live against both, before the `vacmAccessStatus` correction
  (see Known gaps), gave the same error-status for all of 24004 common probes but four. The
  normalisations are in `PROVENANCE.md`.
* **net-snmp 5.9.4 as a notification originator** (`capture/notify.py`): a v2c inform is
  acknowledged by a Response with its request id whatever its community or error status, a
  v3 inform only at its own security level and msgID, and the contextEngineID of traps and
  informs is the sender's engine id. The agent does the same; this was compared by reading
  the captured exit statuses, not by running both against one receiver.
* **Codec / USM**: RFC 3414 A.3.1/A.3.2 key localisation, RFC 2104/2202/4231 HMAC,
  NIST SP 800-38A F.3.13/15/17 CFB-AES, FIPS 81 DES-CBC, X.690 §8.19.5 OID example.
* **net-snmp 5.6.2.1 (installed locally, on an earlier development machine; the test skips
  where the tools are missing)**: full `snmpwalk`/`snmpbulkwalk` over v1, v2c, v3 MD5/DES and
  SHA/AES-128, compared instance by instance with the tree; wrong password refused.
* **net-snmp 5.9 (container `rsh-proto-snmp-netsnmp:1`, alpine + net-snmp-tools)**: bulk
  walks with SHA-224/256/384/512 and AES-128/192/256 (Blumenthal key extension);
  `snmpset` creating, refusing and destroying rows (it names the persona's error statuses);
  `snmpset`, `snmpwalk` and an authPriv `snmpbulkwalk` over TCP; and textual walks, with
  and without MIBs, imported back to the same objects as the numeric walk, through the map
  `snmptranslate -Tz` prints.
* **net-snmp 5.9.4 client (container `rsh-proto-snmp-client:1`)**: AES-192 and AES-256 with
  the Reeder key extension (`AES-192-C`, `AES-256-C`), and that the Blumenthal ciphers are
  refused for those users.
* **MIB reader against net-snmp** (same container as the 5.9 walks): over the 65 MIB files it
  ships, all 2636 names `snmptranslate -Tz` prints resolve to the same identifiers (36 of
  them only as `Module::name`, because modules disagree on the bare name).
* **net-snmp 5.9.5.2 `snmptrapd` (container `rsh-proto-snmp-trapd:1`)**: decodes the
  scheduled v1 trap, v2c trap and inform and the authPriv (SHA-1, AES-128) v3 trap and
  inform; it answers the discovery, and its acknowledgements settle both informs (Linux
  only). Other v3 protocols and levels of notifications are only tested against this crate's
  own reading of RFC 3414 (`tests/notifications_v3.rs`).
* **RFC 2579** state table of RowStatus (`tests/rows.rs`), RFC 3416 trap and inform layout
  and retries (`tests/notifications.rs`), stream bounds (`tests/stream.rs`).
* The container tests run only when their image is present.
* The other personas and trees under `tests/fixtures/` are invented and marked `UNVERIFIED`.
  No network device is captured: net-snmp on Linux is the one captured product.

## Assumed, not verified

* The 3DES key derivation follows the draft as understood: net-snmp 5.9.4 offers no 3DES,
  so there was no peer to check it.
* The second field of the hashcat line is the msgID (the field is taken to be ignored by
  the crackers; none was run).
* In the captured persona: the bound of 8 integer octets is read from net-snmp's `asn1.c`,
  and the 1 MiB bound on TCP answers is the platform's. Authentication and privacy were
  exercised with SHA, SHA-256, AES-128 and AES-256 users; users with MD5, SHA-224, SHA-384,
  SHA-512 and DES were only cloned from.
* The `writes` section is generalised from samples (`PROVENANCE.md`, "How `writes` is
  derived"): range and length bounds lie between sampled values, and combinations of several
  wrong columns in one set were not sampled.
* RowStatus of tables other than the captured ones (an imported or hand-written
  descriptor) follows RFC 2579 as read, with the persona's error codes.
* noSuchObject vs noSuchInstance for an imported tree without registration points is
  inferred from its instances (`missing.infer_from_instances`); the captured tree has the
  points net-snmp showed.

## Design choices that differ from a real agent

* The reflection cap trims large answers (`safety.amplification`): the captured reference
  sends up to 64 KiB to any source. Rate limits likewise. In stream mode the cap is skipped,
  because TCP cannot be spoofed.
* `AuthPolicy` futures are polled once (sans-IO); a policy that is not immediately ready
  rejects with reason `policy_not_ready`.

## Known gaps

* No TSM/DTLS and no proxy forwarding.
* The captured tree is a snapshot of a container: memory, storage and load figures are
  static, and addresses, sockets, processes and packages are those of the lab until edited.
* SNMPv3 lengths: net-snmp reads on past a wrong declared length of msgGlobalData, of
  msgSecurityParameters or of the scopedPDU, and past a slightly short outer length. The
  decoy does not answer such a message, or reports request id 0 for it.
* Created rows, several things in one set. Where one of them is refused, the error-index can
  differ, and the reference can leave half-made rows behind for a set over two rows. A
  destroy with a column of the same row is refused by the reference (keeping the row) in the
  notification tables, and for a user that is not there; the decoy accepts it. A key change
  before `usmUserCloneFrom` in the same set is taken by the reference and refused by the
  decoy; createAndWait with a `usmUserCloneFrom` naming no user is wrongValue there and
  inconsistentValue here.
* One refused creation can leave a half-made row on net-snmp in `vacmSecurityToGroupTable`,
  `vacmAccessTable` or `vacmViewTreeFamilyTable`: the corrected retry is then refused there
  and accepted by the decoy. A refused creation with the status first in
  `snmpNotifyFilterProfileTable` or `snmpNotifyTable` answers another error-index.
* A destroy of a configured row is answered noError but the row stays listed
  (`usmUserTable`, `mteTriggerTable`, `mteEventTable`, `nsVacmAccessTable`, where the status
  then reads 6, a value a RowStatus never returns). net-snmp removes the row, so creating
  the user again succeeds there and fails here.
* On configured rows of `vacmSecurityToGroupTable` and `vacmAccessTable`, net-snmp accepts a
  storageType (and `vacmAccessContextMatch`) and keeps its own value; the decoy returns what
  was set, including values no agent has.
* After a set it refuses, the reference can read a column of the row otherwise than before
  (seen for the view tree family mask, the integer columns of `snmpTargetParamsTable` and
  the tag list of `snmpTargetAddrTable`); the decoy keeps the row as it was.
* A new `mteTriggerTable` row does not bring the rows of the tables that extend it
  (`mteTriggerBooleanTable` and its siblings, `1.3.6.1.2.1.88.1.2.3` to `.6`).
* Sets are remembered per source and act on nothing else. A user created in `usmUserTable`
  cannot authenticate; a key change (`snmpusm passwd`) is answered as net-snmp answers it
  and changes no key; created VACM rows change no access and created notification targets
  send nothing. One address keeps at most
  `overlay.max_entries_per_source` values (64 in the captured persona: about five new rows),
  then sets answer `overlay_full`; net-snmp has no such limit.
* `usmUserTable` was captured on a first start of `snmpd`, with its users from `createUser`
  lines. After a restart net-snmp reloads them from its persistent file and then takes
  `usmUserStatus` `active` and `usmUserCloneFrom` `0.0` for them, and `snmpusm passwd` on an
  existing user succeeds; the decoy refuses these as a first start does (inconsistentValue,
  inconsistentName). Already on a first start net-snmp takes a `usmUserCloneFrom` that names
  an active user, after which the configured user takes status and key sets; the decoy
  refuses that too.
* The shape of a row index is checked only where the persona gives it (`mteObjectsTable`
  and `mteEventTable`). Elsewhere, for an index that cannot be, net-snmp answers
  inconsistentName or noCreation and the decoy wrongValue (four probes of the set survey).
* Sets the reference takes and the decoy refuses: rows of `nsLoggingTable`
  (`1.3.6.1.4.1.8072.1.7.2.1`; its RowStatus behaves like no other table's and the persona
  cannot express it), `dlmodTable` (`1.3.6.1.4.1.2021.13.14.2`), `nsVacmAccessTable`, and
  `ifLinkUpDownTrapEnable.2` (the reference creates it). Other error statuses: sets of
  `1.3.6.1.2.1.4.25.0` (noCreation) and `4.26.0` (genErr), and of missing rows of
  `ipAddressTable` and `ipNetToPhysicalTable` (inconsistentName and others); the decoy
  answers notWritable or noCreation.
* Four net-snmp objects answer according to what was set before (`ipAddressRowStatus`,
  `nsVacmAccessStatus`, `nsLoggingMaskStatus`, `vacmAccessStatus`); the decoy answers as for
  a row nothing has touched. For `vacmAccessStatus`, net-snmp refuses destroy of a
  configured row (wrongValue) until `nsVacmStorageType` was set, then accepts it; the decoy
  keeps refusing. A few sets were left out of the survey; the decoy's answers to them are
  assumed.
* `safety.max_scan_per_request` is granted to each variable, not to the whole request. In a
  persona whose view has a masked family, one datagram costs names times that bound in CPU
  (seconds). The captured persona has no mask.
* A declared length beyond the request bound closes a TCP connection; how net-snmp's
  integer truncation treats lengths of 2^31 and more is not emulated.
* `snmpSetSerialNo` and `ipAddressSpinLock`, which net-snmp draws at random when it starts,
  keep their captured values.
* The MIB reader takes names only: no types, index clauses or textual conventions. Textual
  indexes other than numbers and quoted strings (for example IMPLIED or display-hinted
  indexes) therefore stay unresolved and are reported; names resolve through the supplied map
  (the three roots `iso`, `ccitt` and `joint-iso-ccitt` need none).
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
docker build -t rsh-proto-snmp-client:1 ../../lab/refs/net-snmp-5.9.4/client
```
