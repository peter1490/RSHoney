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
    fn tls_server_end_point(&self, conn: &ConnInfo) -> Option<Vec<u8>>;        // default None
    fn overlay(&self) -> Option<&WriteOverlay>;                                // accepted writes
    fn shapes(&self) -> Option<&EnumerationShapes>;                            // enumeration facts
}
// BasicHandler::new(directory, auth).with_tls(..).with_token_exchange(..)
//     .with_overlay(..).with_shapes(..).with_sink(Arc<dyn Fn(&ConnInfo, LdapEvent)>)
//     .with_tls_server_end_point(certificate_hash)

// Channel-binding tokens (also in BindEvent::channel_binding).
binding::inspect(sasl_mechanism: Option<&str>, token, certificate_hash: Option<&[u8]>)
    -> Option<ChannelBinding>;          // Ntlm { value, target_name, matches } | Gs2 { flag }
binding::expected_ntlm_value(certificate_hash) -> [u8; 16]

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

// Evaluation and schema, usable on their own.
eval::Evaluator::new(..).with_overlay(Option<&PrincipalView>)   // constructed values as seen
schema::Schema::implied_classes(values) -> Vec<&str>            // superclasses not listed
schema::Schema::structural_class(values) -> Result<Option<&ObjectClassDef>, ()>
schema::Schema::structural_conflict(values) -> Option<(&str, &str)>
schema::Schema::subtypes(key) / supertypes(key) -> &[String]     // from `sup`
schema::Schema::class_key(value) -> Option<Vec<u8>>              // name, alias or OID

// Persona types for writes and finer answers (see the persona reference).
persona::{Situation, Diagnostic, WriteAccess, WriteRule, Writer,
          OperationalWrites, OperationalAttribute, OperationalSource, MAX_FILTER_DEPTH}
```

Modules: `ber` (bounded, lossless BER with deviation accounting), `binding` (channel-binding
tokens), `msg` (every LDAP operation, controls, unknown operations kept raw), `filter`, `dn`, `schema`, `values`
(dynamic value rules), `store` + `ldif` (in-memory directory), `eval` (three-valued filter
evaluation with a step budget), `persona`, `events`, `overlay`, `shapes`, `cldap`, and the
private `server` (`mod.rs` framing/dispatch/reactions, `bind.rs`, `layer.rs` SASL security
layer, `search.rs`, `plan.rs` index use, `ops.rs`, `persist.rs`).

Elements the codec cannot interpret are kept as received and re-encode byte for byte:
`ProtocolOp::Unknown` and `LdapMessage::trailing` hold the raw element; `Filter::Unknown`
(an unknown choice number, or any non-context class when `tolerance.non_context_filter`
lets it through) and `BindAuth::Other` (vendor authentication choices) hold the decoded
`class` (filters), `tag`, `constructed` and `content` plus `raw`, the element as received,
which the encoder emits whenever it still matches those fields (`ber::element_is`); a value
built in code (`raw` empty) encodes from the fields. What a known element carries beyond its
grammar (a `trailing_data` deviation) is in `LdapMessage::surplus`, a list of
`Surplus { site, elements }` naming the operation, SASL credentials, compare assertion,
change, attribute, control or filter node (pre-order) that held it, and is encoded back
there. `dnAttributes` and control criticality are `Option<bool>`, so an explicit FALSE stays
distinct from absence. Otherwise known elements are re-encoded in the model's normal form
(minimal lengths and integers, reassembled strings, `0xFF` for TRUE); the deviations seen
are reported, and the caller keeps the raw stream.

## Channel binding

A bind whose token says something about channel binding reports it in
`BindEvent::channel_binding`: from an NTLM AUTHENTICATE message (bare or inside SPNEGO, SASL
or Sicily) `MsvAvChannelBindings` and `MsvAvTargetName`; from the first message of a SCRAM
or GS2 mechanism the GS2 flag. When the connection is TLS and
`LdapHandler::tls_server_end_point` gives the certificate's hash, `matches` says whether the
NTLM value is the one for that certificate. Nothing is refused because of it: enforcement
belongs to the token exchange and the `security` rules. A Kerberos binding is inside the
encrypted authenticator and is not reported.

**In the farm, bindings are never judged yet:** rsh-farm's handler does not override
`tls_server_end_point` (it already computes that hash for its other services), so `matches`
is never set there. The values themselves are reported.

## SASL security layers

After a successful SASL bind whose exchange hands out a
`rsh_base::SecurityContext` (`TokenExchange::security_context`; rsh-proto-ntlm does for raw
NTLM and SPNEGO when signing or sealing was negotiated), the connection speaks RFC 4422 §3.7
buffers: four octets of length, then the wrapped messages. The persona says which binds can
negotiate one, with `may_negotiate_layer` on the mechanism or on the vendor (Sicily)
`negotiate` choice. `BindEvent::layer` says what was negotiated.

- Unwrapped requests are decoded, answered and reported like any other; answers are wrapped.
- A plain message is still accepted until the client's first buffer (the length of a buffer
  within the size limit never starts with `0x30`, the octet an LDAP message starts with),
  unless the persona sets `sasl.plain_until_first_buffer: false`.
- A buffer longer than the message size limit in force plus 1 KiB, or one that does not
  unwrap (altered, replayed), is reported with its bytes and handled per
  `sasl.on_wrapped_traffic`; the connection cannot continue.
- The layer survives a rebind and a failed bind; a new successful bind replaces it.
- `sasl.response_buffer_bytes` gathers the messages of one answer into one buffer (0: one
  buffer per message). impacket sends a search again unless its whole answer is in one.

Without a context, a negotiated layer cannot be provided: wrapped traffic is detected and
handled per `sasl.on_wrapped_traffic`.

## Directory behaviour worth knowing

- A value of `objectClass` implies its superclasses (RFC 4512 §2.4) when the schema defines
  object classes, in filters and compare; a class may be named by its OID.
- An attribute type with `sup` is a subtype (RFC 4512 §2.5.1): a filter, compare or
  attribute list naming the supertype covers it.
- Indexes only narrow a search. What they cannot bound (a type with subtypes, constructed
  values, substrings of `objectClass`) is examined entry by entry; a property test requires
  the same answer with and without indexes for generated filters.
- The step budget (`limits`) also pays for normalising stored and written values, and the
  values the principal wrote are resolved into one map per search. Long searches yield.
- In-chain matching follows the directory as the principal sees it, overlay writes included.
- The filter decoder is iterative. Evaluation and dropping recurse, so
  `max_filter_depth` is capped at 256.
- RDN values are part of an added or renamed entry (RFC 4511 §4.7).
- Constructed values (member-of and the like, `hasSubordinates`) are computed over the
  directory as the principal sees it, overlay writes included.
- With `writes.schema_checks`: values are unique after normalisation, one structural class
  chain exactly, and the structural class cannot change (`object_class_mods_prohibited`,
  optional, falls back to `object_class_violation`).
- `mode: overlay` requires `writes.access`: the first rule about an attribute decides which bound identities
  may write it (`anyone`, `administrators`, `self`); no rule means nobody, so an empty rule
  list makes the overlay read-only. A rule without `attributes` also governs add, delete and
  rename. Password modify follows the rule for `userPassword` of its target. Anonymous writes
  are answered by `writes.anonymous`.
- With `writes.operational`, the persona names the attributes the server sets on add and on
  modify or rename, and their source (writer, structural class, UUID, a time or text value).
- Pre-read and post-read (RFC 4527) return the entry with a delete, modify, modify-DN or add,
  when the persona declares the controls. `WriteEvent::sensitive_attributes` names what they
  disclosed.
- A persona declaring subentries hides them from one-level and subtree searches without the
  control (RFC 3672 §3), CLDAP included.
- VLV follows draft-ietf-ldapext-ldapv3-vlv (offset scaling, range errors, entries without
  the sort attribute sort after all values); VLV with paged results is refused.
- Content sync: `reloadHint` with a cookie that cannot be resumed sends the full content;
  `refresh_deletes` in the persona reports a full refresh as a delete phase, as OpenLDAP
  does.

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
| `results` | One `ResultSpec` (code, message template, `matched_dn` rule, referral) for **every** `Outcome`; templates use `{dn} {user} {oid} {attribute} {mechanism} {op} {code} {principal} {index} {class} {change} {other}`. |
| `diagnostics` | Optional: per `Situation` (finer than an outcome: which write check failed, a repeated control, a root DSE write...) a `code`, `message` and `no_matched_dn`. Where the engine refuses anyway, an entry only changes the answer; the other situations are checked **only** when the persona has an entry. |
| `bind` | Versions, anonymous/unauthenticated binds, bind-name forms (`dn`, `upn`, `down_level`, `plain`), account-state table (filter → bind-failure outcome, optionally only with the right password). |
| `sasl` | Mechanisms (`exchange` through the token-exchange factory, `plain`, `refuse`), vendor authentication choices by tag (`discovery`, `negotiate`, `response`), reaction to security-layer traffic, max legs, `response_buffer_bytes` (at most 1 MiB), `plain_until_first_buffer`. |
| `controls`, `extended` | Recognised OIDs and their built-in behaviour. Controls: paged results, server-side sort, ManageDsaIT, assertion, subentries, pre-read, post-read, persistent search, content sync (refreshOnly and refreshAndPersist), VLV, `declared` vendor controls with a BER-template response, ignore. Extended operations: StartTLS, who-am-I template, password modify (generated passwords included), cancel, a static answer, refuse. |
| `access` | Never-returned attributes; privileged principals or filter; per class (anonymous / authenticated / privileged): search, compare, denial outcome, hidden attributes, hidden entries, size and time limits. |
| `paging` | Max page size, concurrent paged searches, cookie format (`random`, `counter` or entry id), total reporting, size-limit bypass, strict cookies, `signed_entry_cookie`. |
| `malformed` | Reaction (`close`, `notice`, `respond`, `ignore`) to oversized, undecodable, bad-operation, over-limit, unknown and response-type messages; notice responseName. |
| `security` | Transport × method rules (e.g. clear-text simple binds → confidentiality required). Credentials are captured anyway. |
| `start_tls` | Bytes pipelined after the request: `discard`, `close` or `feed` to the handshake; StartTLS after bind; `resets_identity`. |
| `connection` | Idle timeout and its reaction, lifetime, operations per connection, read-ahead while streaming, `cancels_waiting` (a queued search is dropped once an unbind or bind is behind it). |
| `referrals` | Bases outside the naming contexts (`no_such_object` or `referral` URLs); continuation references. |
| `pacing` | Response delay ranges (bind success/failure, search, other). |
| `writes` | `refuse` or `overlay`; outcome for anonymous writes; overlay bounds; `checks_before_refusal`, `schema_checks` (overlay writes checked against the schema), `rename_subtrees` (modify-DN of non-leaf entries), `access`, `operational`, `canonical_forms`, `replaced_attribute_last`. |
| `aliases` | Optional: alias object class, target attribute, hop limit and per-search dereference bound (RFC 4512 §2.6); absent: aliases are ordinary entries. |
| `matching` | Evaluation of unknown attributes, unknown object classes, unsupported rules, approximate match; attribute options (merged or distinct); implicit objectClass presence; hidden attributes as Undefined; in-chain bounds. |
| `search` | Selector keywords (`*`, `+`, `1.1` or others, `object_class_prefix` as in `@person`), attribute name case and order, range retrieval policy, outcomes for exhausted work and bad scope. |
| `cldap` | Request/response caps, amplification factor, per-source token bucket, filter-as-parameters, ping attributes built from parts (`hex`, `assertion`, `value`), single datagram; optional `directory` (anonymous searches beyond the root entry, bounded by `max_entries`). |

## Directory descriptor (`DirectoryDescriptor`)

`schema` (attribute types with syntax, `sup`, `operational`, `sensitive`, `password` encoding;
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
- writes are refused, so the write diagnostics observed later on slapd 2.6.15 are not in this
  persona (they are in `tests/docker_ref/observed.rs`, as a persona overlay for the test);
- aliases are unset (the reference directory has none);
- the size bound for authenticated messages was not observed.

The engine-versus-reference comparison (`lab_scenarios engine`) has not been run since this
round's changes.

## Verified and assumed

Verified by the crate's own tests (120 of them; the two in `interop_openldap` skip,
passing, where no OpenLDAP client tools are installed): codec known-answer vectors and
round trips of every operation in every length form; each BER deviation rejected or tolerated and
reported; unknown and surplus elements re-encoded exactly as received; filter tables;
byte-exact answers of two differing personas; every bind outcome; SASL multi-leg exchanges
with a scripted token exchange; PLAIN; vendor choices; StartTLS with a throw-away
certificate including pipelined bytes; paging, sorting, range retrieval, time and work
limits; abandon while streaming; access per identity; overlay isolation and bound; compare,
schema-checked writes and rename; persistent search; content sync including resumption from
a cookie; declared controls and static operations; CLDAP and its amplification bound;
channel-binding inspection; SASL signing and sealing against rsh-proto-ntlm; superclasses,
class OIDs, subtypes and write access; indexed lookups without a full scan, the page-size cap,
automatic ranges and entry-by-entry writes; property tests on arbitrary and mutated input
(no panic, bounded, every connection ends, whatever decodes re-encodes to bytes that decode
to the same message). `PROPTEST_CASES=<n>` sets the number of cases of the property tests in
`tests/proptests.rs`. `tests/scale.rs` (100 000 entries, timed) is a performance test: it is
not part of the count and was not run for this state of the code.

Against real peers, in containers (each test skips, passing, without Docker or its image):

| Test | Image (`docker build -t <image> tests/docker/<dir>`) | What it checks |
|---|---|---|
| `tests/docker_ref.rs` | `rsh-proto-ldap-ref:1` (`ref`, built on `client`) | OpenLDAP 2.6.15 slapd and the engine, same entries, same client commands and raw PDUs: result codes, diagnostic texts and entries of search, filters, paging, sort, VLV, subentries, aliases, content sync, cancel, who-am-I, password modify, compare, add, modify, modify-DN, delete, pre-read and post-read. 263 requests, **234 bound as the rootDN**, 21 anonymous and 8 as an ordinary user. **Among the requests compared, the 7 differences listed with their reasons in the test are the only ones.** |
| `tests/docker_client.rs` | `rsh-proto-ldap-client:1` (`client`) | The OpenLDAP 2.6 clients decode persistent search, content sync, a declared control, a static operation, StartTLS and paging as the engine sends them; the root entry, a failed bind with its text, and a bound search over StartTLS (`-ZZ`). |
| `tests/channel_binding.rs` | `rsh-proto-ldap-impacket:1` (`impacket`) | impacket binds by Sicily and GSS-SPNEGO over LDAPS: its channel binding is read, and judged right or wrong for the certificate. |
| `tests/sasl_layer.rs` | `rsh-proto-ldap-impacket:1` | impacket's sealed and signed LDAP sessions (NTLM inside GSS-SPNEGO): searches inside the layer are served and recorded. |

The engine compared by `docker_ref` is the captured persona **with settings added by the
test** (`tests/docker_ref/observed.rs`: diagnostics and result texts, write access,
operational attributes and the other switches observed on 2.6.15). The shipped persona does
not carry them.

### A second comparison: 329 requests

A reviewer's own request scripts (not part of the repository) were run once against the same
slapd 2.6.15 and the engine with the same settings, comparing whole responses, texts
included: **295 answered alike, 34 differently** (111 of the 329 bound as the rootDN, 12 as
an ordinary user, 206 anonymous). Among those requests these are the only differences:

| Count | Difference | Cause |
|---|---|---|
| 14 | `userPassword` hidden from anonymous (`@person`); SASL PLAIN not offered (two binds, the root DSE and who-am-I after StartTLS); root DSE naming context and control list (2); no `cn=Subschema` entry (5 schema reads); `posixAccount` unknown to slapd's schema (2) | the persona and the test directory, not the engine |
| 5 | entry order, and therefore which entry a size limit of 1 returns | the engine answers in store order; slapd in its index order |
| 1 | `~=` does no phonetic matching | gap |
| 1 | a bind with an unknown authentication choice (tag 10) and a name that is not a DN is answered 7; slapd reads the name first and answers 34 | gap |
| 1 | cancel of itself answered 119; slapd 0 | gap |
| 1 | a control with trailing elements is accepted; slapd disconnects | gap |
| 1 | a garbage assertion control value is answered; slapd disconnects | gap |
| 1 | the no-op control | gap |
| 5 | an RDN value in `#hex` form is accepted; slapd answers 34. Four later cases that list the entries then include the one left behind (two differ in order as well) | gap |
| 1 | attribute options on added values are not kept apart (`cn;lang-fr` is stored as one more value of `cn`, so later reads differ) | gap: the overlay stores one value list per type |
| 3 | unbind, bind and abandon behind running searches (a search and an unbind in one packet differ too in some runs: 35) | timing: how far a search has got |

Interoperability verified with `ldap3` 0.12.1 (root query, binds, paged search, who-am-I,
StartTLS) and the OpenLDAP 2.4.28 command-line clients shipped with macOS (`ldapsearch`,
`ldapwhoami`, `-E pr=3/noprompt`, `-ZZ`) over TCP on an ephemeral port. Those tests skip
when the tools are missing.

Beyond the captured profile and the comparisons above, nothing is verified against a real
directory server; response bytes are not compared by `docker_ref`, and the engine's
byte-level parity with the captured reference has not been re-measured. Every value
in the `illustrative-*` fixtures is invented. Behaviour that is assumed rather than captured:

- DN attribute values compare case-insensitively; matchedDN is the closest existing ancestor.
- Paging state is an offset into the candidate list (stable for an unchanged directory).
- Server-side sort sorts by the smallest value of each key, up to `max_entries`.
- Persistent search, declared controls and static operations have no reference here: the
  OpenLDAP clients only decode them.
- Approximate match is equality when enabled; no phonetic algorithm.
- Abandon is honoured while a search streams (read-ahead is bounded by `max_read_ahead`).
- Results of abandoned searches get no response; unbind closes without a response.
- Idle and lifetime timeouts and pacing sleeps use the tokio clock; values and randomness
  come from `Env`.

## Known gaps

- A SASL security layer needs an exchange that hands out a security context; rsh-proto-ntlm
  does, and no Kerberos (GSSAPI) context exists. No layer over GSSAPI wrap tokens has been
  tried.
- The differences from slapd listed above, the ones of the engine's own: attribute options,
  `#hex` RDN values, trailing elements in controls, assertion garbage, the no-op control,
  cancel of itself, phonetic matching, a bind's name checked before its method.
- Content sync serves only the principal's own overlay changes; no other source of change
  exists. Persistent search behaves the same way.
- Vendor change-tracking controls (dirsync and similar) are only as faithful as their
  `declared` template; they do not keep real change state.
- CLDAP sends one event per datagram, rate-limited datagrams included; callers should
  aggregate.
- Only one product profile exists (OpenLDAP 2.6.10). Active Directory and other products
  still have to be captured (plan R1).
