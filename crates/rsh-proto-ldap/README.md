# rsh-proto-ldap

A persona-driven LDAPv3 server engine for decoys that pose as directory servers (an internal
directory or domain-controller façade), plus the connectionless root query (CLDAP) that
clients use to find one.

Nothing legitimate queries an internal directory decoy, so every connection matters (plan
docs/05 §6). The engine answers each request exactly as its persona says, captures every
credential, records precisely what was enumerated, and serves a believable directory to an
accepted honey account, with writes kept in a private per-principal overlay.

Everything an attacker could fingerprint comes from data (rule R1): the root entry and its
dynamic values, result codes and diagnostic texts for every outcome (bind failures by
account state included), controls, extended operations, SASL mechanisms, limits, paging
cookies, attribute order and name case, BER length forms, tolerated encoding deviations,
reactions to malformed input, referrals and pacing. One captured profile ships with the
crate: `tests/fixtures/captured-openldap-2.6.10/` (see below). The other fixtures are
invented and marked `UNVERIFIED`.

## Public API

```rust
// Stream (TCP, or TLS already terminated by the caller with conn.tls set).
pub async fn serve_connection(
    io: impl rsh_base::Io,
    conn: rsh_base::ConnInfo,
    persona: Arc<LdapPersona>,
    handler: Arc<dyn LdapHandler>,
    env: Arc<dyn rsh_base::Env>,
) -> Result<LdapSummary, LdapError>;            // Err only for an invalid persona

pub trait LdapHandler: Send + Sync + 'static {
    fn event(&self, conn: &ConnInfo, event: LdapEvent);
    fn directory(&self) -> &dyn DirectoryStore;
    fn auth_policy(&self) -> &dyn rsh_base::AuthPolicy;
    fn token_exchange(&self) -> Option<&dyn rsh_base::TokenExchangeFactory>; // SASL negotiate / NTLM
    fn tls_upgrader(&self) -> Option<&dyn rsh_base::TlsUpgrader>;             // StartTLS
    fn overlay(&self) -> Option<&WriteOverlay>;                                // accepted writes
    fn shapes(&self) -> Option<&EnumerationShapes>;                            // enumeration facts
}
// BasicHandler::new(directory, auth).with_tls(..).with_token_exchange(..)
//     .with_overlay(..).with_shapes(..).with_sink(Arc<dyn Fn(&ConnInfo, LdapEvent)>)

// Datagram (sans-IO).
impl CldapResponder {
    pub fn new(persona: Arc<LdapPersona>, directory: Arc<dyn DirectoryStore>) -> Result<Self, PersonaError>;
    pub fn handle_datagram(&mut self, now: SystemTime, peer: SocketAddr, bytes: &[u8]) -> Vec<CldapAction>;
}
pub enum CldapAction { Reply { to: SocketAddr, payload: Vec<u8> }, Event(Box<LdapEvent>) }

// Directory.
pub trait DirectoryStore: Send + Sync { /* schema, naming_contexts, lookup, entry, parent,
    children, subtree (store order), index_lookup (equality / prefix), constructed rules */ }
MemDirectory::from_yaml(&str) / from_descriptor(&DirectoryDescriptor) / from_ldif(..)
MemDirectoryBuilder::new(schema, &naming_contexts)?.add(..)?.index(..).build()?

// Codec, usable on its own.
msg::decode_message(frame, DecodeLimits, Tolerance) -> Result<Decoded, DecodeFailure>;
msg::encode_message(&LdapMessage, &EncodingStyle) -> Vec<u8>;
ber::frame_len(buf, &DecodeCtx) -> Result<Option<usize>, BerError>;
Filter::parse_str(&str) / Display (RFC 4515)
```

Modules: `ber` (bounded, lossless BER with deviation accounting), `msg` (every LDAP
operation, controls, unknown operations kept raw), `filter`, `dn`, `schema`, `values`
(dynamic value rules), `store` + `ldif` (in-memory directory), `eval` (three-valued filter
evaluation with a step budget), `persona`, `events`, `overlay`, `shapes`, `cldap`, and the
private `server` (`mod.rs` framing/dispatch/reactions, `bind.rs`, `search.rs`, `ops.rs`).

Elements the codec cannot interpret are kept as received and re-encode byte for byte:
`ProtocolOp::Unknown` and `LdapMessage::trailing` hold the raw element; `Filter::Unknown`
(an unknown choice number, or any non-context class when `tolerance.non_context_filter`
lets it through) and `BindAuth::Other` (vendor authentication choices) hold the decoded
`class` (filters), `tag`, `constructed` and `content` plus `raw`, the element as received,
which the encoder emits whenever it still matches those fields (`ber::element_is`); a value
built in code (`raw` empty) encodes from the fields. Known elements are re-encoded in the
model's normal form (minimal lengths and integers, reassembled strings, `0xFF` for TRUE);
the deviations seen are reported, and the caller keeps the raw stream.

## Persona reference (`LdapPersona`, YAML or JSON)

Enums with data are written as single-key maps (`equality: {attribute: cn}`); internally
tagged ones use their tag key (`action:`, `form:`, `kind:`, `behaviour:`, `mode:`,
`format:`, `rule:`). Quote YAML words that look like booleans (`"false"`) and DNs inside
flow lists (`["cn=a,dc=x"]`). `validate()` runs on load and rejects incomplete personas.

| Section | What it controls |
|---|---|
| `root_dse` | Root-entry attributes in wire order; values are text or rules (`time` with a format, `ticks`, `counter`, `text`/`hex`/`base64` with optional `honeytoken`); `on_request_only`; `anonymous_readable`. |
| `encoding` | Length form per role (`message`, `protocol_op`, `constructed`, `primitive`: `minimal`/`long1`/`long2`/`long4`); empty serverSaslCreds on SASL success; echo of unknown extended names; explicit FALSE criticality on paged response controls. |
| `tolerance` | Which BER deviations decode (and are reported) instead of being rejected. |
| `limits` | Decode caps (message size, depth, elements, filter items/depth, attributes, values, controls), entries examined and filter steps per search, raw bytes per event. |
| `results` | One `ResultSpec` (code, message template, `matched_dn` rule, referral) for **every** `Outcome`; templates use `{dn} {user} {oid} {attribute} {mechanism} {op} {code} {principal}`. |
| `bind` | Versions, anonymous/unauthenticated binds, bind-name forms (`dn`, `upn`, `down_level`, `plain`), account-state table (filter → bind-failure outcome, optionally only with the right password). |
| `sasl` | Mechanisms (`exchange` through the token-exchange factory, `plain`, `refuse`), vendor authentication choices by tag (`discovery`, `negotiate`, `response`), reaction to security-layer traffic, max legs. |
| `controls`, `extended` | Recognised OIDs and their built-in behaviour. Controls: paged results, server-side sort, ManageDsaIT, assertion, subentries, persistent search, content sync (refreshOnly and refreshAndPersist), VLV, `declared` vendor controls with a BER-template response, ignore. Extended operations: StartTLS, who-am-I template, password modify (generated passwords included), cancel, a static answer, refuse. |
| `access` | Never-returned attributes; privileged principals or filter; per class (anonymous / authenticated / privileged): search, compare, denial outcome, hidden attributes, hidden entries, size and time limits. |
| `paging` | Max page size, concurrent paged searches, cookie format (`random` or `counter`), total reporting, size-limit bypass, strict cookies. |
| `malformed` | Reaction (`close`, `notice`, `respond`, `ignore`) to oversized, undecodable, bad-operation, over-limit, unknown and response-type messages; notice responseName. |
| `security` | Transport × method rules (e.g. clear-text simple binds → confidentiality required). Credentials are captured anyway. |
| `start_tls` | Bytes pipelined after the request: `discard`, `close` or `feed` to the handshake; StartTLS after bind. |
| `connection` | Idle timeout and its reaction, lifetime, operations per connection, read-ahead while streaming. |
| `referrals` | Bases outside the naming contexts (`no_such_object` or `referral` URLs); continuation references. |
| `pacing` | Response delay ranges (bind success/failure, search, other). |
| `writes` | `refuse` or `overlay`; outcome for anonymous writes; overlay bounds; `checks_before_refusal`, `schema_checks` (overlay writes checked against the schema), `rename_subtrees` (modify-DN of non-leaf entries). |
| `aliases` | Optional: alias object class, target attribute, hop limit and per-search dereference bound (RFC 4512 §2.6); absent: aliases are ordinary entries. |
| `matching` | Evaluation of unknown attributes, unsupported rules, approximate match; implicit objectClass presence; hidden attributes as Undefined; in-chain bounds. |
| `search` | Selector keywords (`*`, `+`, `1.1` or others), attribute name case and order, range retrieval policy, outcomes for exhausted work and bad scope. |
| `cldap` | Request/response caps, amplification factor, per-source token bucket, filter-as-parameters, ping attributes built from parts (`hex`, `assertion`, `value`), single datagram; optional `directory` (anonymous searches beyond the root entry, bounded by `max_entries`). |

## Directory descriptor (`DirectoryDescriptor`)

`schema` (attribute types with syntax, `operational`, `sensitive`, `password` encoding;
matching rules by OID/name with kind `equality`/`ordering`/`bit_and`/`bit_or`/`in_chain`),
`naming_contexts`, `indexes`, `constructed` rules (`back_link`, `transitive`, `value`, `dn`,
`has_subordinates`), `entries` (wire-ordered attributes; entry- and value-level
`honeytoken`), optional inline `ldif` (RFC 2849 content records; `x-rsh-honeytoken` and
`x-rsh-honeytoken;<attr>` pseudo-attributes). Store order is load order.

`descriptors/heuristic-enumeration-shapes.yaml` is a **heuristic, unverified** table of
enumeration shapes (user/group/SPN/delegation/... queries) reported as neutral facts.

## Captured profile: OpenLDAP 2.6.10

`tests/fixtures/captured-openldap-2.6.10/` holds a persona and a directory built from the lab
reference (OpenLDAP slapd 2.6.10, Debian 13), with the fictional lab tenant. Every value
cites the scenario of `scenarios.yaml` it was read from, in the reference transcript
`reference.json`. Values the scenarios do not exercise are marked "not observed". The
`lab_scenarios` example replays the scenarios against a live server (`run`), compares two
recordings (`compare`, `stable`), replays them against the engine in memory (`engine`),
serves the engine on TCP for the lab's candidate slot (`serve`), and loads and validates the
fixture (`check`: 77 results, 9 controls, 6 extended operations, 11 entries, 256 scenarios).

Known differences from the reference, and choices not captured:

- search field validation is checked before controls;
- the persistent-search event is emitted when the search is registered;
- transactions are modelled as a refusal with strongerAuthRequired;
- password modify is not accepted;
- aliases are unset (the reference directory has none);
- the size bound for authenticated messages was not observed.

The engine-versus-reference comparison (`lab_scenarios engine`) has not been run since this
round's changes.

## Verified and assumed

Verified by 78 tests (unit tests included): codec known-answer vectors and round trips of
every operation in every length form; each BER deviation rejected or tolerated and reported;
unknown filter elements of every class and vendor authentication choices re-encoded exactly
as received (non-minimal, indefinite, high-tag-number forms);
filter tables (all forms, three-valued logic, bitwise and in-chain rules, constructed
attributes, bounded work); byte-exact answers of two differing personas; every bind outcome;
SASL multi-leg exchanges with a scripted token exchange; PLAIN; vendor choices; StartTLS with
a throw-away certificate including pipelined bytes; paging, sorting, range retrieval, size,
time and work limits; abandon while streaming; access per identity; overlay isolation and
bound; honeytokens; CLDAP and its amplification bound; 100 000 entries (built in ~1.3 s,
~78 MiB; indexed lookups in under a millisecond; a full scan in ~0.2 s in a debug build);
property tests on arbitrary and mutated input (no panic, bounded, every connection ends,
whatever decodes re-encodes to bytes that decode to the same message, for mutations of every
operation). `PROPTEST_CASES=<n>` sets the number of cases of every property test (the
mutation properties were last run with 5 000 000 and 3 000 000 cases, the others with
20 000).

Interoperability verified with `ldap3` 0.12.1 (root query, binds, paged search, who-am-I,
StartTLS) and the OpenLDAP 2.4.28 command-line clients shipped with macOS (`ldapsearch`,
`ldapwhoami`, `-E pr=3/noprompt`, `-ZZ`) over TCP on an ephemeral port. Those tests skip
when the tools are missing.

**Not verified against any real directory server**, except for what the captured profile
records. The engine's byte-level parity with the reference has not been re-measured. Every
value in the `illustrative-*` fixtures is invented. Behaviour that is assumed rather than
captured:

- DN attribute values compare case-insensitively; matchedDN is the closest existing ancestor.
- Paging state is an offset into the candidate list (stable for an unchanged directory).
- Server-side sort sorts by the smallest value of each key, up to `max_entries`.
- Approximate match is equality when enabled; no phonetic algorithm.
- Abandon is honoured while a search streams (read-ahead is bounded by `max_read_ahead`).
- Results of abandoned searches get no response; unbind closes without a response.
- Idle and lifetime timeouts and pacing sleeps use the tokio clock; values and randomness
  come from `Env`.

## Known gaps

- SASL security layers (signing/sealing after negotiate) cannot be provided: the token
  exchange exposes no wrap/unwrap. Wrapped traffic is detected and handled per
  `sasl.on_wrapped_traffic`. Channel-binding tokens are not inspected; requirements are
  expressed as transport × method rules.
- Tests are still to be written for the capabilities added in the last round: compare,
  schema-checked writes, subtree rename, generated passwords, cancel and static extended
  operations, persistent search, content sync, VLV, declared controls, aliases, subentries,
  and CLDAP directory answers.
- The message model drops what a known element carries beyond its grammar: tolerated
  trailing elements inside a control, AVA, `not`, substrings, extensible match or operation
  (reported as `trailing_data`), and an explicit `dnAttributes FALSE` (re-encoded as absent,
  unlike control criticality, which keeps explicit FALSE). Only the raw stream and
  `filter_raw` keep those bytes.
- Content sync serves only the principal's own overlay changes; no other source of change
  exists. Persistent search behaves the same way.
- Vendor change-tracking controls (dirsync and similar) are only as faithful as their
  `declared` template; they do not keep real change state.
- CLDAP sends one event per datagram, rate-limited datagrams included; callers should
  aggregate.
- Only one product profile exists (OpenLDAP 2.6.10). Active Directory and other products
  still have to be captured (plan R1).
