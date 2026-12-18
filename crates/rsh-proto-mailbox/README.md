# rsh-proto-mailbox

Persona-driven IMAP4rev1 (with IMAP4rev2 behind ENABLE) and POP3 server engines for RSHoney decoy mail servers.

The crate captures every credential an attacker tries. When the `AuthPolicy` accepts a honey
credential, the attacker gets a believable mailbox they can browse, search and download with a
real client. Every step is reported as a typed event.

The engines are mechanisms only. Everything an attacker could fingerprint comes from a
serde persona, including:

- the greeting, capability lists and their order;
- response texts and codes, and the order of untagged responses;
- continuation texts, delays, limits and timers;
- the case and placement of FETCH items, LIST attributes and SEARCH formatting.

Nothing observable is a constant in code; behaviours that are options with defaults not yet
compared with a real server are listed under [Known gaps](#known-gaps).

The crate depends only on `rsh-base` and external crates. It never binds or listens.

## Public API

```rust
// One call per accepted connection; the caller owns the socket and records the raw stream.
pub async fn imap::serve_connection(
    io: impl rsh_base::Io, conn: ConnInfo, persona: Arc<ImapPersona>,
    handler: Arc<dyn MailboxHandler>, env: Arc<dyn Env>,
) -> Result<ImapSummary, ImapError>;          // ImapSummary = MailboxSummary
pub async fn pop3::serve_connection(
    io: impl rsh_base::Io, conn: ConnInfo, persona: Arc<Pop3Persona>,
    handler: Arc<dyn MailboxHandler>, env: Arc<dyn Env>,
) -> Result<Pop3Summary, Pop3Error>;          // Err only for an invalid persona, before any byte

pub trait MailboxHandler: Send + Sync + 'static {
    fn on_event(&self, conn: &ConnInfo, event: &MailboxEvent);
    fn tls_upgrader(&self) -> Option<&dyn TlsUpgrader>;
    fn auth_policy(&self) -> &dyn AuthPolicy;
    fn token_exchange(&self) -> Option<&dyn TokenExchangeFactory>;   // NTLM, SPNEGO…
    fn mail_store(&self) -> &dyn MailStore;
    fn append_sink(&self) -> &dyn AppendSink;
    fn shutdown_signal(&self) -> BoxFuture<'_, ()>;
}
// Ready-made handler: services wired from parts. Defaults reject every login, have no TLS,
// and drop events and appended bytes.
MailboxServices::new(store).with_observer(o).with_tls(t).with_auth_policy(p)
    .with_token_exchange(f).with_append_sink(s).with_shutdown(CancellationToken);

pub trait MailStore: Send + Sync { /* folders, status, open, messages, read, search,
    set_flags, expunge, copy, move_messages, append_budget, append, create, delete, rename,
    subscribe — all keyed by principal; with default bodies: expunged_since (QRESYNC),
    storage_quota (QUOTA), lock_maildrop / unlock_maildrop (POP3) */ }
// MessageMeta.modseq and FolderStatus.highest_modseq carry CONDSTORE mod-sequences.
MemoryStore::new(&StoreSeed, StoreLimits) -> Result<MemoryStore, PersonaError>;
MemoryAppendSink::new(budget) / NullAppendSink;   EventLog::new(cap) (observer for tests)
```

### Telemetry

`MailboxEvent { seq, elapsed_ms, protocol, kind }` reports the following kinds:

| Kind | Content |
|---|---|
| `SessionStart` | the session opened |
| `Command` | tag, verb and raw bytes (capped, with secrets replaced by `***`), plus the final status and code |
| `Credential` | a `CapturedCredential`, the SASL authzid and the decision |
| `AuthAborted` | the client cancelled an authentication |
| `ClientId`, `Enabled` | IMAP ID and ENABLE |
| `StartTls` | refused, upgraded (with the bytes discarded or carried over) or failed |
| `FolderList`, `FolderStatus`, `FolderSelected` | mailbox listing, STATUS, SELECT and EXAMINE |
| `MessagesRead` | UID ranges and bytes delivered |
| `Search` | the criteria and the number of hits |
| `FlagsChanged`, `Expunged`, `Copied` | changes to messages |
| `Appended` | size, SHA-256, flags, date, and whether the message was stored and accepted |
| `FolderChanged` | CREATE, DELETE, RENAME, SUBSCRIBE |
| `Idle` | duration and how it ended |
| `Anomaly` | a protocol anomaly, with an excerpt of the bytes |
| `ErrorLimitReached` | the error limit closed the session |
| `ClientProfile` | raw material for fingerprinting: tags, verbs used before and after authentication, ID, ENABLE, lowercase verbs, bare LF, LITERAL+ and SASL-IR use |
| `SessionEnd` | how the session ended |

Credentials are recorded in these forms:

| Method | `mechanism` | Secret |
|---|---|---|
| IMAP LOGIN | `imap-login` | plaintext |
| POP3 USER/PASS | `pop3-user` | plaintext |
| SASL PLAIN, LOGIN | `plain`, `login` | plaintext |
| XOAUTH2, OAUTHBEARER | `xoauth2`, `oauthbearer` | the token, as plaintext |
| CRAM-MD5 | `cram-md5` | challenge–response; `crackable` is `$cram_md5$<b64 chal>$<b64 resp>` (hashcat 16400) |
| SCRAM-SHA-1/-256/-512 | `scram-sha-…` | challenge–response: `challenge` is client-first-bare `,` server-first (salt and iterations), `response` the client-final message; no `crackable` line |
| APOP | `apop` | challenge–response; `crackable` is `digest:timestamp` (hashcat 20) |
| NTLM, SPNEGO | from the `TokenExchange` | whatever the exchange reports |

CRAM-MD5, SCRAM and APOP are accepted only if the policy accepts them *and* the digest or
proof verifies against `AuthPolicy::known_password`.

## Persona reference

The fixtures under `tests/fixtures/illustrative-*.yaml` are complete, commented examples.
Unknown fields are rejected, and so are unknown template placeholders, both when the persona
is loaded. `validate()` checks everything serde cannot: ranges, atoms, verbs, mechanisms and
reply shapes. The error names the dotted path of the offending field.

Replies are written either as a shorthand string (`"NO [CODE] text"`, or `"+OK text"` for
POP3) or as a map with these keys:

- `line`, or `status`, `code` and `text`;
- `raw`, for exact bytes;
- `delay_ms`;
- `close`.

Templates accept placeholders such as `{hostname}`, `{capabilities}`, `{user}`, `{mailbox}`,
`{exists}`, `{uid_validity}`, `{limit}`, `{rand_digits:N}`, `{uuid}` and `{apop_timestamp}`.
The full table is in `src/template.rs`. `{{` and `}}` are literal braces.

**IMAP (`ImapPersona`):**

| Section | Fields |
|---|---|
| `identity` | `hostname` |
| `date_format` | optional |
| `greeting` | `reply` (OK, PREAUTH or BYE), `delay_ms`, `early_talker` (tolerate, discard_input or reject) |
| `greeting` (cont.) | `preauth_principal` (store principal of a PREAUTH session, default `""`) |
| `capabilities` | `plain`, `tls`, `authenticated`, `tls_authenticated` (optional). Extensions are switched on by appearing here: LITERAL+, LITERAL-, SASL-IR, IDLE, NAMESPACE, ID, ENABLE, UNSELECT, UIDPLUS, MOVE, CHILDREN, SPECIAL-USE, LOGINDISABLED, STARTTLS, AUTH=…, CONDSTORE, QRESYNC, ESEARCH, LIST-EXTENDED, LIST-STATUS, QUOTA, MULTIAPPEND, BINARY, COMPRESS=DEFLATE, UTF8=ACCEPT, IMAP4rev2 (the last four, CONDSTORE and QRESYNC also need `enable.enableable` where ENABLE applies) |
| `syntax` | `line_ending` (crlf_only or lf_accepted), `verbs_case_insensitive`, `mailbox_encoding`, `mailbox_quoting`, `max_quoted_len`, `check_order` (`[enabled, state, arguments]` in any order), `expunge_order` (ascending or descending) |
| `condstore` | required with CONDSTORE/QRESYNC: `highest_modseq` (SELECT line text), `closed` (`[CLOSED]` line text), `modified` (tagged reply of a STORE that failed UNCHANGEDSINCE, `{set}`), `vanished_ranges_max` |
| `quota` | required with QUOTA: `root` (name of the single root), `ok`, `no_such_root`, `set_refused` (SETQUOTA is never allowed) |
| `compress` | required with COMPRESS=DEFLATE: `ok`, `already_active`, `unknown_algorithm` |
| `limits` | `line_max`, `command_max`, `literal_max`, `literals_per_command`, `append_max`, `sequence_ranges_max`, `search_keys_max`, `nesting_max`, `fetch_items_max`, `id_fields_max`, `flags_max`, `mime_depth_max`, `mime_parts_max`, `search_scan_bytes_max`, `list_results_max`, `auth_line_max`, `auth_legs_max`, `session {max_input_bytes, max_secs, write_timeout_secs}` |
| `timeouts` | `not_authenticated_secs`, `authenticated_secs`, `idle_secs`, `literal_secs`, `auth_secs`, `tls_handshake_secs`, `autologout` |
| `commands` | verbs allowed per state: `not_authenticated`, `authenticated`, `selected` |
| `errors` | `unknown_command`, `syntax_error`, `missing_tag`, `empty_line`, `needs_auth`, `needs_selected`, `already_authenticated`, `no_such_mailbox`, `read_only`, `invalid_sequence`, `server_failure`, `over_long_line {reply, tagged}`, `command_too_large`, `bad_limit`, `bad_limit_reply`, `shutdown` |
| `literals` | `continuation`, `too_large`, `nonsync_too_large` (discard or disconnect), `nonsync_unadvertised` |
| `starttls` | `ok`, `unavailable`, `already_active`, `pipelined_input` (discard, process or reject) |
| `auth` | `login_ok`, `authenticate_ok`, `untagged_capability_on_success`, `login_failed`, `authenticate_failed`, `login_disabled`, `mechanisms {NAME: {kind: plain, login, cram_md5, xoauth2, oauthbearer or token_exchange}}`, `accept_unadvertised`, `cram_md5_challenge`, `login_username_prompt`, `login_password_prompt`, `empty_continuation`, `oauth_failure`, `final_token` (challenge or omit), `unsupported`, `cancelled`, `bad_base64`, `max_failures`, `too_many_failures` |
| per-command replies | `id`, `enable`, `namespace`, `list` (attribute styles), `status`, `select` (`untagged` lines with `when` conditions, read-write and read-only OK), `mailboxes`, `list` also `root_attributes` (of `LIST "" ""`, default `[\Noselect]`), `fetch` (`uid_placement`, `header_fields_case`, `report_implicit_seen`, `internaldate_day`, `bodystructure_case`, `unknown_cte` (required with BINARY), `rfc2231_params` (raw, merge or decode), `envelope_missing_host`, `section_strings` (literal or quoted), `missing_section` (nil or empty)), `search` (`charsets`, `bad_charset`, `empty_trailing_space`, `esearch_order`), `store`, `copy`, `append` (`early_checks`, `multi_ok_uidplus` (`{set}` of UIDs; required with MULTIAPPEND and UIDPLUS)), `idle` (`continuation`, `keepalive`, `poll_secs`), `flags` (`mailbox`, `permanent`), `replies` |

**POP3 (`Pop3Persona`):**

| Section | Fields |
|---|---|
| `identity` | `hostname` |
| `greeting` | `reply`, `delay_ms`, `early_talker`, `apop_timestamp` (APOP is offered when this is present) |
| `capabilities` | the CAPA lines per state: `authorization`, `authorization_tls`, `transaction`. USER, SASL, STLS and PIPELINING here switch those features on |
| `syntax` | `line_ending`, `verbs_case_insensitive` |
| `limits` | `line_max`, `auth_line_max`, `auth_legs_max`, `over_long_line`, `session` |
| `timeouts` | `authorization_secs`, `transaction_secs`, `auth_secs`, `tls_handshake_secs`, `reply` |
| `commands` | verbs allowed per state: `authorization`, `transaction` |
| `errors` | `unknown_command`, `syntax_error`, `needs_auth`, `already_authenticated`, `empty_line`, `invalid_number`, `no_such_message`, `message_deleted`, `server_failure`, `bad_limit`, `bad_limit_reply`, `shutdown` |
| `auth` | the same SASL fields as IMAP, plus `user_ok`, `pass_without_user`, `ok`, `failed`, `plaintext_disabled`, `apop_unsupported`, `list_mechanisms`, `auth_failed` |
| `stls` | `ok`, `unavailable`, `already_active`, `pipelined_input` |
| `maildrop` | `stat_ok`, `list_all_ok`, `list_one_ok`, `uidl_all_ok`, `uidl_one_ok`, `uidl_format` (for example `{uid_validity_hex8}{uid_hex8}` or `{guid}`), `retr_ok`, `top_ok`, `dele_ok`, `retr_marks_seen`, `locked` (optional: maildrop held by another session; locking is off when absent) |
| `replies` | `capa_ok`, `noop_ok`, `rset_ok`, `quit_ok`, `quit_update_ok` |
| `pipelining` | `flush` (each_reply or when_input_drained) |

**Store seed (`StoreSeed`):**

- Top level: `delimiter`, `empty_uid_validity`, `default_account`, and `accounts`.
- Each account has `folders` and an optional `quota_bytes` (the QUOTA STORAGE limit).
- SASL mechanisms (both protocols) also take `{kind: scram, hash: sha1|sha256|sha512,
  iterations, salt_key, salt_len, nonce_len}`; the salt of a user is derived from
  `salt_key`, so it is stable across sessions.
- Each folder has `name`, `special_use`, `attributes`, `subscribed`, `uid_validity`,
  `uid_next` and `messages`.
- Each message has `uid`, `flags`, `internal_date` (RFC 3339), `recent`, `guid`, and either
  `raw` (bare LF is converted to CRLF) or `raw_base64`.
- `StoreLimits` bounds the overlay of each principal: principals, append bytes, folders,
  messages, keywords, flags and name length.

## Verified against a real system, and what is not

**Verified by tests, against real client code:**

- **async-imap 0.12** (over TCP on port 0) logs in, lists, selects, and fetches ENVELOPE,
  BODYSTRUCTURE and BODY[]. It also runs UID SEARCH, APPEND, STORE and LOGOUT.
- **curl 8.7.1** works against both protocols over TCP on port 0. It lists folders and
  fetches over `imap://`, and lists and retrieves over `pop3://`. curl negotiates CRAM-MD5
  with both engines, and the engines verify the digest. These tests are skipped when curl or
  its protocol support is missing.
- **rustls** performs real TLS after STARTTLS and STLS, with a throw-away rcgen certificate.

**Not verified against any real server.** Both persona pairs are `illustrative-*`, written
from memory and marked `UNVERIFIED`. No product profile ships with this crate.

The following engine behaviours follow the RFCs, but are not compared with captures from
real servers:

- the order of EXPUNGE responses;
- where the implicit `\Seen` FETCH goes;
- LIST attribute order;
- the line counts of `message/rfc822` parts;
- the order of the CAPABILITY response after login.

## Tests

```
cargo test                                # 107 tests: unit, conversations, auth, mailbox, POP3, interop, proptests
PROPTEST_CASES=4000 cargo test --test proptests   # longer fuzzing run
```

What the suites cover:

- **Transcripts:** byte-exact scripted conversations for two different personas per protocol.
- **Parser:** tables with literals in every astring position and hostile nesting in every
  list position.
- **States and STARTTLS:** every state violation, and STARTTLS/STLS with pipelined bytes
  (discarded, processed or rejected).
- **Authentication:** each mechanism, accepted and rejected, plus cancellation, bad base64
  and the failure limit.
- **Mailbox:** FETCH and BODYSTRUCTURE known-answer tests, about 40 SEARCH known answers,
  APPEND variants, the overlay across sessions of one principal, and isolation between
  principals.
- **IDLE and timers:** IDLE across sessions, and timers under paused time.
- **Proptests:** arbitrary bytes into all four personas, and arbitrary command sequences
  after login. Every session must end, without a panic, with bounded buffers.

## Known gaps

- **Missing IMAP extensions:** CATENATE, ACL, METADATA, SEARCHRES (`RETURN (SAVE)` is a
  syntax error), NOTIFY, SORT/THREAD, URLAUTH, the `-PLUS` SCRAM variants (no channel
  binding), DIGEST-MD5.
- **IMAP4rev2** (after ENABLE) changes only: UTF-8 mailbox names, ESEARCH for every
  SEARCH, no `\Recent`, and the `imap4rev1` / `imap4rev2` SELECT line conditions. STATUS
  SIZE and DELETED, LIST replacing LSUB and the other RFC 9051 differences are not modelled.
- **Partial extension semantics:**
  - CONDSTORE/QRESYNC: every FETCH that returns FLAGS also returns MODSEQ once CONDSTORE is
    on (the engine's reading of RFC 7162). The `MemoryStore` keeps 4096 vanished UIDs per
    folder; an older `modseq` falls back to announcing every UID not present.
  - BINARY: base64 and quoted-printable are removed; any other transfer encoding sends the
    item as NIL and ends with `fetch.unknown_cte`. `BINARY[]` is the stored message.
  - MULTIAPPEND: messages are stored one after the other once all are received; a store
    failure part-way leaves the earlier ones stored.
  - QUOTA: one root per principal, STORAGE only, usage is the sum of raw message sizes.
  - COMPRESS: raw DEFLATE at level 6, flushed with a sync flush after each batch of
    responses; the session input limit counts inflated bytes.
  - UTF8=ACCEPT: UTF-8 names, `UTF8 (~{n})` APPEND, CHARSET refused in SEARCH; header
    fields are not checked for UTF-8 validity.
- **MIME:** SEARCH decodes RFC 2047 words in UTF-8, ISO-8859-1 and windows-1252 (treated as
  Latin-1), quoted-printable and base64 bodies. Its case folding is ASCII only. RFC 2231
  decoding knows UTF-8, US-ASCII and ISO-8859-1 only.
- **POP3 locking** goes through `MailStore::lock_maildrop`; a store that keeps the default
  body never refuses, and a lock dies with the process.
- **Not verified:** none of the new persona options (check order, expunge order, section
  strings, missing host, root attributes) has values captured from a real server; their
  defaults keep the earlier bytes. No tests exist yet for the extensions added in this
  round.
- **Time:** sleeps and timeouts use tokio timers, not `Env`, because `Env` has no sleep. The
  times in events and templates do come from `Env`.
- **Store:** the `MemoryStore` overlay lives in memory and is lost on restart. A persistent
  `MailStore` belongs in an integration crate.
