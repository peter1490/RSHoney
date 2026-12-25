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
reactions to malformed input, referrals and pacing. Two captured profiles ship with the
crate: `tests/fixtures/captured-openldap-2.6.10/` (OpenLDAP) and
`tests/fixtures/captured-samba-ad-4.22.11/` (an Active Directory domain controller, Samba);
see below. The other fixtures are invented and marked `UNVERIFIED`.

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
    fn author(&self, conn: &ConnInfo) -> String;      // default: the source address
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

schema::Schema::description_kind(desc, known_options) -> DescriptionKind   // attribute options
schema::Schema::variant_key(desc) -> String       // key of a tagged variant (`cn;lang-fr`)
schema::Schema::names(wanted_key, held_key) -> bool   // type, supertype and option coverage

// Persona types for writes, controls and finer answers (see the persona reference).
persona::{Situation, Diagnostic, WriteAccess, WriteRule, Writer,
          OperationalWrites, OperationalAttribute, OperationalSource, MAX_FILTER_DEPTH,
          ControlSpec, ControlKind, ControlOp, ControlFaults,
          EntryOrder, SiblingOrder, WalkWhen, SearchField, AliasMatched,
          WriteCheck, ValueTest, ObjectPolicy, DerivedValue, DnEscapes, PasswordChange}
ControlSpec::new(oid, kind)   // what the kind implies, and no faults of its own
```

Modules: `ber` (bounded, lossless BER with deviation accounting), `binding` (channel-binding
tokens), `msg` (every LDAP operation, controls, unknown operations kept raw), `filter`, `dn`, `schema`, `values`
(dynamic value rules), `store` + `ldif` (in-memory directory), `eval` (three-valued filter
evaluation with a step budget), `persona`, `events`, `overlay`, `shapes`, `cldap`, and the
private `server` (`mod.rs` framing/dispatch/reactions, `bind.rs`, `layer.rs` SASL security
layer, `search.rs`, `plan.rs` index use, `order.rs` entry order, `control.rs` request
controls, `ops.rs`, `persist.rs`), `netlogon` (the domain controller's CLDAP ping),
`positional` (filters read as a position in one buffer, the way liblber does). Private:
`idforms` (`<GUID=..>`, `<SID=..>`, `<WKGUID=..>` bases and extended DNs), `rewrite`
(ambiguous name resolution and value aliases), `sd` (SD flags), `phonetic` (`~=`).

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
NTLM value is the one for that certificate. By default nothing is refused because of it. With
`sasl.require_channel_binding_over_tls` (the Samba profile), an NTLM bind inside TLS whose
binding is absent or zero, or, where the certificate's hash is known, another certificate's,
is answered `bind_channel_binding` before the password is looked at. A Kerberos binding is
inside the encrypted authenticator and is not reported.

**In the farm, bindings are never judged yet:** rsh-farm's handler does not override
`tls_server_end_point` (it already computes that hash for its other services), so `matches`
is never set there, and another certificate's value is not refused. The values themselves
are reported.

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
- `sasl.response_buffer_bytes` gathers the messages of one answer into buffers of that many
  octets before sealing, the last one shorter (0: one buffer per message). impacket waits
  for ever unless a whole answer arrives in one buffer. `encoding.write_gather_bytes` does
  the same for the writes of a cleartext or TLS connection.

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
  values the principal wrote are resolved into one map per search.
- A connection lets others run after each request it is answered, so that requests sent in one
  go do not hold a worker. A long search lets other connections run too: between entries, and every 16 384 steps between
  the items of a filter on one entry. Persistent searches give way between changes. What is
  judged in one go has a bound of the engine's own instead:
  - matched values: (items, plus one for every 64 bytes of the control) times the values of
    an entry (a value counts once, and once more for every 256 bytes of it) is at most
    65 536; past it the search is answered as work exhausted (on the
    root entry, the values are left out);
  - the assertion control of a write or compare: 65 536 steps, past which it does not hold;
  - a CLDAP search of the directory: 262 144 steps a datagram, or the persona's budget if
    that is smaller.
- In-chain matching follows the directory as the principal sees it, overlay writes included.
- The filter decoder and the evaluation are iterative. Dropping a filter and other walks over
  it recurse, so `max_filter_depth` is capped at 256.
- RDN values are part of an added or renamed entry (RFC 4511 §4.7).
- `search.entry_order` orders the entries of one-level and subtree searches: load order (the
  default), or a walk of the tree, always or only when the scope is smaller than the filter's
  candidates. Counting the candidates is charged to the step budget, each distinct assertion
  once, and yields; when the budget is spent the store order is kept.
- With `attribute_options: distinct`, a written `cn;lang-fr` is an attribute of its own, its
  options lower-cased and sorted. Asking for, filtering or comparing `cn` (or `name`) covers
  it, `cn;lang-fr` covers only the variants holding that option, and modify works on the exact
  description. A variant satisfies a required type, not the naming attribute. Access rules are
  those of the type.
- With `matching.known_options`, a description with any other option is unrecognised: it
  selects nothing, and a write of it is refused where the persona has the diagnostic.
  `;binary` is valid on types with `binary_transfer`.
- A control applies to the operations of its `operations` list (default: what its kind
  implies). On another operation a critical control is refused and a non-critical one ignored.
  `faults` answers a wrong control, `conflicts_with` names the controls that count as a repeat.
  No text is built in: a fault with no entry is not checked.
- Matched values work is charged to the search's step budget, within the bound above.
- Proxied authorization changes the identity for one operation. Only a privileged identity may
  name another one than its own or the anonymous one.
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

## Writes as a server judges them

All of this is persona data; a persona that says nothing keeps the plain behaviour above.

- `writes.checks` refuses values and states with the server's own code and text (`ValueTest`):
  unknown or not-allowed attributes, syntax, DNs and missing targets, names in use, password
  quoting, length and complexity, account flags, group and class rules. A check marked
  `before_access` is judged before the access rules. `in_use` looks a value up in the store's
  index; an attribute the store does not index costs one pass over it per request.
- `writes.objects` gives a new object what the server makes up (identifiers, class templates,
  derived values, account flags), keeps linked attributes in step through renames and deletes,
  and may rewrite values in their canonical form. `password_change` judges a change by one who
  gives the old password; `bind.previous_password_secs` lets the old one sign in for a while.
- `writes.dn_escapes` is how DNs are written back; `schema.basic_dn_syntax` refuses the DN
  forms some servers do not read (numeric OIDs, `;`).
- `writes.request_checks_first` judges what needs no entry (descriptions, syntax, the new RDN,
  a move below itself) before the bind and access; `schema_checks_before_access` does the same
  for the schema checks of an add; `hidden_contexts` are contexts no write reaches.
- A matching rule may say where a DN value lies (`dn_one_level`, `dn_subtree`,
  `dn_subordinate`, `dn_superior`), and with `ia5` which values an assertion naming no
  attribute tries it on. A type with `subclasses_match` answers for superclasses; one with
  `presence_only` is present and equal to nothing.
- What the write checks need to know about a request is worked out once per request, not
  once per change or value. The changes of one modify may read at most 524 288 values of
  the entry again (a delete or an increment reads the values of its attribute; a security
  descriptor written over a held one counts 1 for each 32 bytes of it). A request past that
  is answered with the `overlay_full` result. This bound is the engine's own.

## What is recorded

- Every request has its event, with the credentials it carried, whatever happens to it:
  served, refused (every refused bind keeps what it carried), or received and not served. The
  last kind covers a control fault, the operation limit, bytes behind a StartTLS request and
  everything behind the point where a connection ends: an unbind, a message that closes the
  connection, a timeout, a failed write.
- When a connection ends, what is already there is recorded without waiting for more: what
  was read, then what the transport has ready, up to `connection.close_grace_bytes`. A request
  cut short, by a close or by silence until the idle timeout, is recorded as far as it came.
- A request over the size limit that the persona reads to its end
  (`malformed.oversized_read_up_to`) is dropped as it arrives, so it takes no memory; its
  first bytes (`limits.max_event_bytes`) are recorded.
- A request that is received and not served has the result `protocol_error` in its event.
  Nothing is sent for it.
- A bind or password write sent over CLDAP, which is never answered, is recorded the same way.
- The authentication policy is waited for at most `connection.auth_wait_ms` (default 30 000),
  and never past the connection's lifetime or grace time. An attempt it has not answered is
  refused and recorded.
- A client that closes before reading its answers is served to the end, unanswered. The
  first failed write stops the writing; what had been sent is still read and recorded, up to
  `connection.close_grace_ms` and `close_grace_bytes`. A search stops at that point and is
  recorded as abandoned. The connection ends with the write error.

### Passwords

A password is in one credential event and in no other field of any event.
`tests/secret_table.rs` checks this for each form of sending one, in each connection state
it lists, for each way the connection ends, in one packet, message by message and in pieces.

| Sent in | Event, with the credential's `mechanism` | In the other events |
|---|---|---|
| simple bind, SASL, other bind choices | `Bind` (`simple-bind`, `sasl-<name>`, `tag-<n>`, or the token exchange's) | nothing |
| password modify, old password | `PasswordModify.credential` | |
| password modify, new password | `PasswordWrite` (`ldap-password-write`, attribute `userPassword`) | `PasswordModify.new_password` is `*`, one for each byte |
| add or modify, a value written | `PasswordWrite` (`ldap-password-write`), one for each value | `Write.changes` holds `*` |
| modify, a value deleted | `PasswordWrite` (`ldap-password-delete`), one for each value | `Write.changes` holds `*` |
| compare | `PasswordWrite` (`ldap-password-compare`) | `Compare.value` is `*` |
| search filter | `PasswordWrite` (`ldap-password-filter`, `dn` is the base) | the filter and its bytes hold `*` |
| assertion or matched-values control | `PasswordWrite` (`ldap-password-filter`, `attribute` is the control's OID, the secret the whole value) | the control value is `*` |

Password attributes are those the schema marks, and `userPassword`, `unicodePwd`,
`authPassword` and `2.5.4.35`. A password generated by the server is not a client's secret:
it stays in `PasswordModify.new_password`.

- An anomaly never carries the bytes of a request that can hold a secret: a bind (also one
  found behind garbage or inside a wrong length), an extended operation, anything naming a
  password attribute, or a message cut before its operation can be told. It names the place,
  the length and a reason. Where no other event records the request (bytes that do not decode,
  or are cut short), the bytes go into a credential as `CapturedSecret::PlaintextBytes`: a
  `Bind` event with method `unread`, a `PasswordModify`, or a `PasswordWrite` whose attribute
  is `unread-request`. Other anomalies keep their bytes, except for unreadable bytes that
  follow a message that did not decode: those are only counted. The stream itself is for the
  caller to record.
- Bytes that are not a BER sequence are cut at the next thing that reads as a request, so
  that a request behind garbage is recorded as itself.
- A token that a token exchange answers with a challenge is not kept as a credential.
- A connection that the caller cancels (drops the future) records nothing more.
- A request whose declared length is wrong moves the cut between requests. Where the
  engine finds a request that goes on behind that cut (`server/record.rs`, `cut_apart`), it
  reads it whole, so a password that stands on the cut is in one credential.

## Passwords written through the overlay

A password written by a password modify, or by an add or modify of a `plain` or
`utf16le_quoted` password attribute, is what signs in next, by simple bind or SASL PLAIN and
as the old password of a later change. After a replacement the password before it is
refused; a value added to the attribute is accepted beside it. A deleted account takes no
password; a renamed one, and the accounts below a renamed subtree, keep theirs under the new
names. `writes.visibility` says who meets a write, and a written password with it:

- `principal` (default): each bound identity sees its own writes; a written password holds
  for the author who wrote it (`LdapHandler::author`, by default the source address).
- `actor`: every session of one author sees what that author wrote, anonymous ones too, and
  persistent searches and content synchronisation follow those changes. Nobody else does.
- `shared`: everybody, as on a real server. Attackers meet each other's leftovers.

The policy sees every attempt, and the bind event keeps the name as sent. Where the author's
own writes made a stored account answer to another name (a rename, say), and no written
password settles the attempt, the policy is asked about that entry's stored DN, without a
domain, in place of the name sent. The persona's account-state rules still apply. At most 1024 accounts are kept per overlay, the oldest dropped. Only a
SHA-256 digest of each password is kept, so its length does not matter.

Account state written over LDAP (disabled, expired, renamed, deleted) holds for every bind,
token exchanges included. Not covered: the written password in a token exchange (NTLM,
GSSAPI, SPNEGO), which still judges against the policy's password, so an account added over
LDAP cannot sign in that way; and a value written as a hash (`{SSHA}...`).

## Persona reference (`LdapPersona`, YAML or JSON)

Enums with data are written as single-key maps (`equality: {attribute: cn}`); internally
tagged ones use their tag key (`action:`, `form:`, `kind:`, `behaviour:`, `mode:`,
`format:`, `rule:`, `order:`). Quote YAML words that look like booleans (`"false"`) and DNs
inside flow lists (`["cn=a,dc=x"]`). `validate()` runs on load and rejects incomplete personas.

| Section | What it controls |
|---|---|
| `root_dse` | Root-entry attributes in wire order; values are text or rules (`time` with a format, `ticks`, `counter`, `text`/`hex`/`base64` with optional `honeytoken`); `on_request_only`; `anonymous_readable`, `comparable`, `compare_always_true`. |
| `encoding` | Length form per role (`message`, `protocol_op`, `constructed`, `primitive`: `minimal`/`long1`/`long2`/`long4`); empty serverSaslCreds on SASL success; echo of unknown extended names; explicit FALSE criticality on paged response controls; `control_refusal_as_extended`; `undecodable_control_as_unknown`; `write_gather_bytes`. |
| `tolerance` | Which BER deviations decode (and are reported) instead of being rejected, `wrong_tag` included; `sequence_only` (a stream not starting with a sequence); `positional_search` (read a search filter as liblber does); `message_id_32_bits`; `first_trailing_only` (of the bytes behind an operation, one element must read). |
| `limits` | Decode caps (message size, octets of the outer length, depth, elements, filter items/depth, attributes, values, controls), entries examined and filter steps per search, raw bytes per event. |
| `results` | One `ResultSpec` (code, message template, `matched_dn` rule, referral) for **every** `Outcome` (a few newer ones are optional and fall back to another); templates use `{dn} {user} {oid} {attribute} {mechanism} {op} {code} {principal} {index} {class} {change} {other}`. |
| `diagnostics` | Optional: per `Situation` (finer than an outcome: which write check failed, a repeated control, a root DSE write...) a `code`, `message` and `no_matched_dn`. Where the engine refuses anyway, an entry only changes the answer; the other situations are checked **only** when the persona has an entry. |
| `bind` | Versions (`accept_any_version`), anonymous/unauthenticated binds, bind-name forms (`dn`, `upn`, `down_level`, `plain`, `at_domain`), `name_checked_first` (the name before the version and the method), `trims_name`, `accept_requires_entry`, `failed_bind_keeps_identity`, account-state table (filter → bind-failure outcome, optionally only with the right password). |
| `sasl` | Mechanisms (`exchange` through the token-exchange factory, `plain`, `refuse`), vendor authentication choices by tag (`discovery`, `negotiate`, `response`), reaction to security-layer traffic, max legs, `response_buffer_bytes` (at most 1 MiB), `plain_until_first_buffer`, `results` (texts of SASL bind results where they differ), `always_send_creds`, `token_only_on_success`, `anonymous_exchange`, `require_protection_on_cleartext`, `refuse_protection_over_tls`, `require_channel_binding_over_tls`, `exact_mechanism_names`, `account_attribute` (look an exchange's user up by it when the domain finds nobody). |
| `controls` | Recognised OIDs, their behaviour, `operations`, `conflicts_with` and `faults`. Behaviours: paged results, server-side sort, ManageDsaIT, assertion, subentries, pre-read, post-read, persistent search, content sync (refreshOnly and refreshAndPersist), VLV, no-operation, matched values, proxied authorization, permissive modify, relax rules, search options (domain scope and phantom root flags), session tracking, SD flags, show-deleted, change notification, extended DN, tree delete, attribute-scoped query, DirSync, refused because not registered, `declared` vendor controls with a BER-template response, ignore. Matched values: `lenient_items`, `item_undecodable`, `unknown_rule`. |
| `extended` | StartTLS, who-am-I template, password modify (generated passwords included; `verify_old_password` does not refuse an old password a simple bind would accept; `stored` writes the new password to an attribute as salted SHA-1), cancel, a static answer, refuse. |
| `access` | Never-returned attributes; privileged principals or filter; per class (anonymous / authenticated / privileged): search, compare, denial outcome, hidden attributes, hidden entries, size and time limits; `bare_entry_attribute` (entries that carry it are listed to the unprivileged with no attributes). |
| `paging` | Max page size, concurrent paged searches, cookie format (`random`, `counter` or entry id), total reporting, size-limit bypass, strict cookies, `signed_entry_cookie`. |
| `malformed` | Reaction (`close`, `notice`, `notice_twice`, `notice_kept`: notice and go on, `respond`, `ignore`, `stall`: close when the next message comes) to oversized, undecodable, bad-envelope, bad-operation, over-limit, unknown and response-type messages; `oversized_read_up_to`; `assertion_value`, `control_surplus` (bytes after a control value), per-part reactions (by part and operation tag); notice responseName. |
| `security` | Transport × method rules (e.g. clear-text simple binds → confidentiality required); `without_password` covers a simple bind that names a user and gives no password. Credentials are captured anyway. |
| `start_tls` | Bytes pipelined after the request: `discard`, `close` or `feed` to the handshake; StartTLS after bind; `resets_identity`. |
| `connection` | Idle timeout and its reaction, lifetime, operations per connection, read-ahead while streaming, `cancels_waiting` (a queued search is dropped once an unbind or bind is behind it), `close_grace_ms` (default 2000, at most 60 000) and `close_grace_bytes` (default 256 KiB, at most 16 MiB): what is still read once a write fails, and the most read to record what was received when a connection ends; `auth_wait_ms` (default 30 000, 1 to 600 000): the longest the authentication policy is waited for. |
| `referrals` | Bases outside the naming contexts (`no_such_object` or `referral` URLs); continuation references. |
| `pacing` | Response delay ranges (bind success/failure, search, other). |
| `writes` | `refuse` or `overlay`; `visibility` (`principal`, `actor`, `shared`); outcome for anonymous writes; overlay bounds; `checks_before_refusal`, `schema_checks` (overlay writes checked against the schema), `rename_subtrees` (modify-DN of non-leaf entries), `require_delete_old_rdn`, `access` (with `created`: what the creator of an entry may do with it), `rename_access_first`, `rename_checks_first`, `request_checks_first`, `schema_checks_before_access`, `hidden_contexts`, `dn_escapes`, `operational`, `canonical_forms`, `replaced_attribute_last`, `checks` (per-attribute value and state checks, each with its diagnostic), `objects` (what a new object gets: identifiers, class templates, links, account flags, derived values; `canonical_values`, `keep_other_naming_attribute`, `password_change`; single-valued and undeletable rules), `root_operations`. |
| `aliases` | Optional: alias object class, target attribute, hop limit, per-search dereference bound (RFC 4512 §2.6), `problem_matched` (matched DN of a dangling or looping alias); absent: aliases are ordinary entries. |
| `matching` | Evaluation of unknown attributes, unknown object classes, unsupported rules, approximate match (equality, or `metaphone_words` as slapd); ambiguous name resolution; attribute options (merged or distinct, `known_options`); `empty_assertion_undefined`; `ignore_dn_attributes`; implicit objectClass presence; hidden attributes as Undefined; in-chain bounds; `integer_form`; `compare_assertion_first` (the compare value is judged before the entry is looked up); `options_undefined_on_operational`. |
| `search` | Selector keywords (`*`, `+`, `1.1` or others, `object_class_prefix` as in `@person`), attribute name case and order, `entry_order`, `field_order` (which fields are checked before the controls), range retrieval policy (`beyond_empty`, `scanf`: the option read as a C library's `sscanf` reads it), `refuse_approx`, `ignore_client_size_limit`, `ignore_types_only`, `object_identifiers` (angle-bracket bases and their texts), `computed` (constructed attributes: from the class schema, the groups, the reader, the parent and so on) with `class_schema`, outcomes for exhausted work and bad scope. |
| `cldap` | Request/response caps, amplification factor (at most 64), per-source token bucket, `reply_bytes_per_second`, filter-as-parameters, ping attributes built from parts (`hex`, `assertion`, `value`), `netlogon` (the domain controller's record; `and_only`, `answers_unnamed`, `absent_version` and `unknown_aac` say which pings are answered and how), `omit_attributes`, `answer_bad_base`, `answer_bad_scope`, `answer_other_requests`, `ignores_trailing_bytes`, single datagram; optional `directory` (anonymous searches beyond the root entry, bounded by `max_entries`). |

## Directory descriptor (`DirectoryDescriptor`)

`schema` (attribute types with syntax, `sup`, `operational`, `sensitive`, `password` encoding,
value aliases and text forms;
matching rules by OID/name with kind `equality`/`ordering`/`bit_and`/`bit_or`/`in_chain`/
`dn_one_level`/`dn_subtree`/`dn_subordinate`/`dn_superior` and `ia5`,
`binary_transfer`, `strict_dn_attribute_types`, `reject_hex_dn_values`, `checked_dn_values`,
`strict_dn_values`, `basic_dn_syntax`, `open_classes`; per type `value_form`: `uuid`, `csn`,
`ia5`, `object_class`, `boolean`, `printable_string`, and `subclasses_match`,
`presence_only`),
`naming_contexts`, `indexes`, `constructed` rules (`back_link`, `transitive`, `value`, `dn`,
`has_subordinates`), `entries` (wire-ordered attributes, `name;option` ones included;
entry- and value-level `honeytoken`), optional inline `ldif` (RFC 2849 content records; `x-rsh-honeytoken` and
`x-rsh-honeytoken;<attr>` pseudo-attributes). Store order is load order.

`descriptors/heuristic-enumeration-shapes.yaml` is a **heuristic, unverified** table of
enumeration shapes (user/group/SPN/delegation/... queries) reported as neutral facts.

## Captured profile: OpenLDAP 2.6.10

`tests/fixtures/captured-openldap-2.6.10/` holds a persona and a directory built from the lab
reference (OpenLDAP slapd 2.6.10, Debian 13), with the fictional lab tenant. Every value
cites the scenario of `scenarios.yaml` it was read from, in the reference transcript
`reference.json`. Values the scenarios do not exercise are marked "not observed".

The `lab_scenarios` example replays the scenarios against a live server (`run`), compares two
recordings (`compare`, `stable`), replays them against the engine in memory (`engine`),
serves the engine on TCP for the lab's candidate slot (`serve`, with `--cldap` for a persona
that has a `cldap` section), and loads and validates the fixture (`check`).

`tests/openldap_parity.rs` replays the main scenarios against one handler and compares every
frame the client receives. It does not compare `search-then-abandon-pipelined`, which the
reference does not answer the same way twice; the other 666 are identical.
`tests/openldap_replays.rs` adds recordings of what was open before, all identical: 778
searches, compares and assertion controls that do not read (the texts slapd has for each),
144 `~=` searches (matched by sound, word by word), 21 steps of one session's writes as others
meet them, 39 reads of attribute options in DNs, 39 reads of an entry that holds attributes
with options and 3 writes of them. One limit remains: slapd reads 1000 nested filter
operators, the engine stops at the persona's depth (at most 256) with slapd's text for a
filter that is too deep. The same test replays two further sets, each recorded in file order
against a freshly loaded server: 643 and 274 conversations on assertion values that are not
of their attribute's syntax, compare and matched-values judgments, DN forms, bytes behind an
operation and password modify, identical after masking what each load and write draws anew
(`entryUUID`, `entryCSN`, times, password hashes and generated passwords).

`checks-*` adds 159 conversations, identical: the `@class` attribute selectors, the DN matching
rules, filters on `structuralObjectClass`, `subschemaSubentry`, `hasSubordinates` and
`telephoneNumber`, telephone number syntax in writes, and which refusal a faulty write gets
first from an anonymous client and from a user.

Also compared by hand against the live reference (those scripts are not in the repository),
with no difference in what the client shows, before the changes above:

- 162 command lines of Apple's OpenLDAP clients (`ldapsearch`, `ldapwhoami`, `ldapcompare`,
  `ldappasswd`, `ldapadd`, `ldapmodify`, `ldapmodrdn`, `ldapdelete`, `ldapexop`);
- 13 steps of Python `ldap3` 2.9.1 sessions;
- nmap 7.98: `-sV`, `ldap-rootdse`, `ldap-search` (anonymous and as a user), `ldap-brute`.

Tool verdicts (2026-12-24): the OpenLDAP 2.6.10 client tools and nmap 7.95 (`ldap-rootdse`,
`ldap-search`) were run in one container against the lab reference and against the engine
serving this profile, 24 command lines (their script is not in the repository): anonymous, user and StartTLS/LDAPS searches, `~=`,
wrong password, bad DN, who-am-I, an unknown extended operation, compare, paging, sorting,
VLV, subentries, content sync, an anonymous modify, a password change with the old and new
password tried afterwards, and 12,000 searches on one connection. 23 outputs were the same.
The other, a user's tree with operational attributes, differed in the values the reference
image makes when it is built (`entryUUID`, `entryCSN`, create and modify times, the salted
`userPassword`). One difference found by these runs is closed: the profile closed a
connection after 10,000 operations where slapd answers on; the bound is now 1,000,000.

Known differences from the reference, and choices not captured:

- The persona shares writes between the sessions of one author (`writes.visibility:
  actor`), not between everybody as slapd does: attackers do not meet each other's writes.
- On a TLS port, bytes that are not TLS are answered by the caller's TLS layer. slapd closes
  without a word or waits for more.
- The persistent-search event is emitted when the search is registered.
- Transactions are modelled as a refusal with strongerAuthRequired.
- The size bound for authenticated messages was not observed.
- Extensible matches cover the rules the directory descriptor lists; slapd's other rules were
  not probed. `cn=config` is the only database a write target can lie below unseen.

## Captured profile: Samba 4.22.11 AD domain controller

`tests/fixtures/captured-samba-ad-4.22.11/` holds a domain controller of the fictional
domain `northwind-trading.example` (2462 entries), read from the lab reference
`samba-ad-4.22.11`; `PROVENANCE.md` there says what was taken how, and what is assumed. It
answers the root DSE, anonymous and authenticated searches, simple, SASL NTLM and
GSS-SPNEGO binds with Active Directory's diagnostics (`data 52e`, `533`, `701`, `773`,
`530`, `531`, the channel-binding and "Sign or Seal" refusals), signed and sealed sessions,
the AD controls, and CLDAP netlogon pings.

| Replay | What is compared | Result |
|---|---|---|
| `tests/samba_ad_replays.rs` | 440 LDAP and LDAPS conversations, every byte | 433 identical after blanking times, the change counter and the NTLM challenge; 5 sorted results identical as a set; 2 differ (below) |
| the same | 355 conversations that change nothing (netlogon over TCP, controls, descriptors, constructed attributes, filters, request sizes), every byte | 345 identical after the same blanking; 10 differ: `replPropertyMetaData`, `tokenGroups` of the root DSE and DirSync content (below) |
| the same | 425 conversations that write, decoded, without what counts changes and logons or is drawn at random | all identical except 1 (below); the new object read back in one of them without its `nTSecurityDescriptor` |
| the same | 616 more writes and what follows them, compared the same way: binds with accounts written over LDAP (71), request controls (53), security descriptors (26), refused values and password changes (333), names, DN escaping, range options and linked attributes (133; objects made over LDAP as a set) | all identical except 3 (below) |
| the same | 239 CLDAP datagrams, each to a fresh responder | all identical |
| the same | 24 paged searches of collectors: those of BloodHound.py 1.9.0 for `-c DCOnly` (read from its source; without `lastLogon` and `lastLogonTimestamp`) and common enumeration queries | all identical |
| `tests/samba_ad_ntlm.rs` | 58 SASL NTLM / SPNEGO bind sequences with a search after each | all identical (a reset and an orderly close count as the same) |

Client tools were run against the reference and against the engine on the same network
(`capture/run.sh tools`, verdicts in `PROVENANCE.md`), among them nmap's LDAP scripts,
`ldapsearch`, `net ads`, five impacket tools and ldapdomaindump: of 23 outputs all were
identical against a reference that had already served logons, and 22 against a freshly
started one (the last logon of one account). windapsearch 0.3.0, every module, against a
freshly started reference: the same entries on both, logon history apart.
BloodHound.py and ldapdomaindump over NTLM end with a terminated session against both, over
LDAPS too (checked with `--use-ldaps`), so no collector run with them succeeds against this
reference; hence the recorded searches above, sent after a simple bind.

Known differences:

- Logon history (`lastLogon`, `lastLogonTimestamp`, `logonCount`, `badPwdCount`) is what
  the directory held when it was dumped; binds do not move it.
- Sorted results whose keys are equal or missing come in the order of the reference's C
  library sort, which the engine does not reproduce (the 5 above).
- `(&(objectClass=*)(!(objectClass=zz)))` on a container the user may only list matches in
  the engine and not on the reference; `(!(objectClass=zz))` alone matches on both.
- The extended-DN control with a format other than 0 or 1 closes the connection; the
  reference does so without TLS `close_notify`.
- Where the reference resets the TCP connection (a plain message after a sealed or signed
  bind, for one) the engine closes it in order: the engine cannot ask its stream to reset.
- CLDAP is rate limited by the persona (4 datagrams at once, then 1 per second per source,
  and an amplification cap); the reference is not. Deliberate: a decoy must not amplify.
- No Kerberos (GSSAPI) binds: there is no context to hand to a security layer. `GSSAPI` is
  listed in the root DSE, as on the reference.
- An anonymous NTLM bind that asked for signing or sealing on a cleartext connection
  succeeds, and the next message ends the connection; sealed traffic with the anonymous key
  is not served.
- `<GUID=..>`, `<SID=..>` and `<WKGUID=..>` work as a search base and in DN filter
  assertions, not yet in compare, modify or bind names.
- A base DN whose value is not UTF-8 is answered `noSuchObject` (32); the reference answers
  an operations error (1).
- The root DSE has no `tokenGroups`; the reference returns the reader's SIDs for it, the last
  attribute, when it is asked for by name.
- `replPropertyMetaData` is not returned.
- DirSync answers the ordinary search. The reference returns only replicated attributes that
  changed, with `objectGUID` and `instanceType`, omits entries without any, sends no
  references and orders by its replication data.
- A new object carries no `nTSecurityDescriptor`.
- Adding a member to a group does not change the `tokenGroups` of the member.
- An administrator does not get a written `userPassword` back (the reference returns it), and
  no password history is kept (the reference refuses a password used earlier).
- With the show-deleted control, a deleted object is not listed under `CN=Deleted Objects`.
- After a paged search with a negative page size the engine's next one on the connection
  answers an empty cookie; the reference says one entry remains.
- Objects made over LDAP come back from a search in the order they were made; the reference
  orders them by identifiers it draws at random.
- The number after `value #` in the text of a refused modify may differ.
- A computer account that signs in cannot write its own `servicePrincipalName` (the
  reference accepts it), a write of its own `dNSHostName` is refused with another code and
  text, and a repeated add of a `servicePrincipalName` it holds, which the reference
  accepted, is refused.
- After a write, values of `member` and `tokenGroups` can come in another order (the
  reference orders them by the identifiers of the linked objects, which are drawn at
  random), and a drawn `sAMAccountName` is another.
- Entries under `CN=DisplaySpecifiers` are missing, and no entry outside the domain
  partition has a security descriptor (`PROVENANCE.md`).
- The global catalogue ports (3268, 3269) were not captured and are not served.
- Change notification beyond a request being accepted was not observed, and the other
  items under "Assumed" in `PROVENANCE.md`.

## Verified and assumed

Verified by the crate's own tests (on 2026-12-24, Linux x86_64, `cargo test` passed 235
tests, `tests/scale.rs` among them, with the container images built and the OpenLDAP client
tools installed; without those the container tests and `interop_openldap` skip, passing): codec known-answer vectors and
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
automatic ranges and entry-by-entry writes; what is recorded of refused, unreadable and
pipelined requests (`tests/recording.rs`), where passwords go whatever the state and the end
of the connection (`tests/secret_table.rs`), clients that close early, over loopback sockets
(`tests/early_close.rs`), the written password at the next bind; property tests on arbitrary and mutated input
(no panic, bounded, every connection ends, whatever decodes re-encodes to bytes that decode
to the same message). `tests/write_cost.rs` sends the AD persona single writes whose two
counts are both large, and requires each answer within 10 s. `tests/search_fairness.rs`
sends long filters on entries of many values and requires, on one thread, that a second
connection is answered before the long search is over; it also covers the three bounds and
what long assertions and presence items cost. `tests/samba_ad_hostile.rs` bends the recorded datagrams and requests and
serves them with the AD persona. `PROPTEST_CASES=<n>` sets the number of cases of the property tests in
`tests/proptests.rs`. `tests/scale.rs` (100 000 entries) is timed.

Against real peers, in containers (each test skips, passing, without Docker or its image).
On Linux the containers share the host network. On macOS they are bridged and reach the host
as `host.docker.internal` (`tests/common`). The images follow `alpine:3`, so the versions of
the peers depend on when they are built:

| Test | Image (`docker build -t <image> tests/docker/<dir>`) | What it checks |
|---|---|---|
| `tests/docker_ref.rs` | `rsh-proto-ldap-ref:1` (`ref`, built on `client`) | OpenLDAP 2.6.15 slapd and the engine, same entries, same client commands and raw PDUs: result codes, diagnostic texts and entries of search, filters, paging, sort, VLV, subentries, aliases, content sync, cancel, who-am-I, password modify, compare, add, modify, modify-DN, delete, pre-read and post-read. 263 requests, **234 bound as the rootDN**, 21 anonymous and 8 as an ordinary user. **Among the requests compared, the 7 differences listed with their reasons in the test are the only ones.** |
| `tests/docker_client.rs` | `rsh-proto-ldap-client:1` (`client`) | The OpenLDAP 2.6 clients decode persistent search, content sync, a declared control, a static operation, StartTLS and paging as the engine sends them; the root entry, a failed bind with its text, and a bound search over StartTLS (`-ZZ`). |
| `tests/channel_binding.rs` | `rsh-proto-ldap-impacket:1` (`impacket`) | impacket binds by Sicily and GSS-SPNEGO over LDAPS: its channel binding is read, and judged right or wrong for the certificate. |
| `tests/sasl_layer.rs` | `rsh-proto-ldap-impacket:1` | impacket's sealed and signed LDAP sessions (NTLM inside GSS-SPNEGO): searches inside the layer are served and recorded. |

The engine compared by `docker_ref` is the captured persona **with the test's settings laid
over it** (`tests/docker_ref/observed.rs`: the diagnostics, result texts, write access,
operational attributes and switches as 2.6.15 behaves). The shipped persona has its own
diagnostics, write access and operational attributes, read from 2.6.10.

Interoperability verified with `ldap3` 0.12.1 (root query, binds, paged search, who-am-I,
StartTLS) and the OpenLDAP 2.4.28 command-line clients shipped with macOS (`ldapsearch`,
`ldapwhoami`, `-E pr=3/noprompt`, `-ZZ`) over TCP on an ephemeral port. Those tests skip
when the tools are missing.

Beyond the captured profile and the comparisons above, nothing is verified against a real
directory server; response bytes are not compared by `docker_ref`. Every value
in the `illustrative-*` fixtures is invented. Behaviour that is assumed rather than captured:

- DN attribute values compare case-insensitively; matchedDN is the closest existing ancestor.
- Paging state is an offset into the candidate list (stable for an unchanged directory).
- Server-side sort sorts by the smallest value of each key, up to `max_entries`.
- Persistent search, declared controls and static operations have no reference here: the
  OpenLDAP clients only decode them.
- Approximate match is equality unless the persona selects the phonetic one, which is
  modelled on slapd's Metaphone coding of words and covered by the 144 recorded searches.
- Abandon is honoured while a search streams (read-ahead is bounded by `max_read_ahead`).
- Results of abandoned searches get no response; unbind closes without a response.
- Idle and lifetime timeouts and pacing sleeps use the tokio clock; values and randomness
  come from `Env`.

## Known gaps

- A SASL security layer needs an exchange that hands out a security context; rsh-proto-ntlm
  does, and no Kerberos (GSSAPI) context exists. No layer over GSSAPI wrap tokens has been
  tried.
- Written passwords are not judged in token exchanges or when stored as hashes, and are lost
  with the overlay at restart.
- The differences listed under the two captured profiles.
- A later replay by a reviewer showed further differences in single requests (a write of
  `userAccountControl` that is no number, a rename, two security descriptor cases); their
  causes were not analysed.
- Vendor change-tracking controls keep no change state: DirSync answers the ordinary search,
  a `declared` one is as faithful as its template.
- CLDAP sends one event per datagram, rate-limited datagrams included; callers should
  aggregate.
- Filter work is still items times values: every item normalises the attribute's values
  again. A search stays within the persona's step budget and gives way meanwhile, but the
  budget is seconds of CPU in an unoptimised build, and a client can spend it with every
  message. One item (a chain rule, or an assertion on a very large attribute) is not
  interrupted. Every open persistent search spends a budget of its own on each change. How
  either reference answers past the engine's own bounds was not observed.
- Two product profiles exist (OpenLDAP 2.6.10, Samba AD DC 4.22.11). Windows Active Directory
  and other products are not captured.
