# rsh-proto-mailbox

Persona-driven IMAP4rev1 (with IMAP4rev2 behind ENABLE, or alone) and POP3 server engines for RSHoney decoy mail servers.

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
    subscribe — all keyed by principal; with default bodies: append_all (MULTIAPPEND, all or
    nothing), expunged_since (QRESYNC), storage_quota (QUOTA),
    acl / set_acl (ACL; the default keeps none and refuses changes),
    metadata / set_metadata (METADATA; the same),
    changes (a watch channel which tells IDLE and NOTIFY of changes; none by default),
    absent_subscriptions / emptied_parents (names LSUB and LIST show without a mailbox),
    lock_maildrop / unlock_maildrop (POP3) */ }
// MessageMeta.modseq and FolderStatus.highest_modseq carry CONDSTORE mod-sequences.
// MessageMeta.flags is `Flags`, a shared list (`Arc<[String]>`): copies of a message share it.
// set_flags returns `FlagUpdates` (UID, Flags); expunged_state gives the last Flags and
// mod-sequence of a removed message, where the store remembers them.
// `SearchLimits.work` bounds the work of one search; `StoreLimits.overlay_bytes_per_principal`
// what a principal's changes may hold.
MemoryStore::new(&StoreSeed, StoreLimits) -> Result<MemoryStore, PersonaError>;
MemoryAppendSink::new(budget) / NullAppendSink;   EventLog::new(cap) (observer for tests)
```

### Telemetry

`MailboxEvent { seq, elapsed_ms, protocol, kind }` reports the following kinds:

| Kind | Content |
|---|---|
| `SessionStart` | the session opened |
| `Unanswered` | why what follows is not answered (see [A client that leaves](#a-client-that-leaves)) |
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

Credentials are recorded in these forms, those of refused, malformed or interrupted attempts
too (decision `reject` when the policy was not asked):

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

### A client that leaves

Attack tools write every command at once and close. A failed write or read loses the client,
not what it sent: the engine writes nothing more and keeps reading what had arrived, for at
most `session.close_grace_ms` (default 2000) and `session.close_grace_bytes` (default
262144). Zero reads nothing more.

When the server itself ends the session (too many failures, the BAD limit, a timer, LOGOUT),
only what is already buffered is read, and of it only the passwords, the APPEND messages and
the unfinished line are recorded. The other commands are counted in one `UnrecordedCommands`
anomaly, so that a flood behind the error limit stays a few events.

What is read from a lost client follows an `Unanswered` event and is recorded, never served:

- every command, with no status; no command changes the store;
- every password of USER/PASS, APOP, LOGIN, and of the SASL mechanisms whose client speaks
  first (PLAIN, LOGIN, XOAUTH2, OAUTHBEARER). The policy is not asked: the decision says
  `reject`;
- the messages of APPEND, which reach the `AppendSink` and are reported as not stored;
- the piece left at the end (`UnterminatedLine`). A password in it is a credential and is cut
  from the excerpt.

The end reason is the failure that lost the client. Commands that were answered before the
failure showed are served as usual: a server processes the input it has buffered.

## Persona reference

One persona pair is captured from a real server, Dovecot 2.4.1 as Debian 13 packages it:
`tests/fixtures/captured-dovecot-2.4.1/{imap,pop3}.yaml` with its mailbox `seed.yaml`
([PROVENANCE](tests/fixtures/captured-dovecot-2.4.1/PROVENANCE.md)). The fixtures under
`tests/fixtures/illustrative-*.yaml` are complete, commented examples written from memory.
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
| `capabilities` | `plain`, `tls`, `authenticated`, `tls_authenticated` (optional). Extensions are switched on by appearing here: LITERAL+, LITERAL-, SASL-IR, IDLE, NAMESPACE, ID, ENABLE, UNSELECT, UIDPLUS, MOVE, CHILDREN, SPECIAL-USE, LOGINDISABLED, STARTTLS, AUTH=…, CONDSTORE, QRESYNC, ESEARCH, SEARCHRES, SORT, THREAD=ORDEREDSUBJECT, THREAD=REFERENCES, ACL (and RIGHTS=), METADATA, METADATA-SERVER, NOTIFY, LIST-EXTENDED, LIST-STATUS, QUOTA, MULTIAPPEND, BINARY, COMPRESS=DEFLATE, UTF8=ACCEPT, IMAP4rev2 (UTF8=ACCEPT, IMAP4rev2, CONDSTORE and QRESYNC also need `enable.enableable` where ENABLE applies) |
| `syntax` | `line_ending` (crlf_only or lf_accepted), `verbs_case_insensitive`, `mailbox_encoding`, `mailbox_quoting`, `max_quoted_len`, `check_order` (`[enabled, state, arguments]` in any order), `expunge_order` (ascending or descending) |
| `condstore` | required with CONDSTORE/QRESYNC: `highest_modseq` (SELECT line text), `closed` (`[CLOSED]` line text), `modified` (tagged reply of a STORE that failed UNCHANGEDSINCE, `{set}`), `vanished_ranges_max`; optional `expunge_ok` (tagged OK of an EXPUNGE that removed messages under QRESYNC, `{modseq}`), `uid_only_with_qresync_enabled` |
| `quota` | required with QUOTA: `root` (name of the single root), `ok`, `no_such_root`, `set_refused` (SETQUOTA is never allowed) |
| `compress` | required with COMPRESS=DEFLATE: `ok`, `already_active`, `unknown_algorithm` |
| `sort` | required with SORT or THREAD=: `sort_ok`, `thread_ok`. Charsets are `search.charsets` |
| `acl` | required with ACL: `rights` (every right, in the order listed), `virtual_rights` (RFC 2086 `c` and `d` with what they stand for), `owner_rights`, `owner_always`, `others_always`, `listrights_optional` (tied groups), `keep_empty_entries`; replies `getacl_ok`, `setacl_ok`, `deleteacl_ok`, `listrights_ok`, `myrights_ok`, `bad_rights`, `bad_identifier`, `denied`, `refused` |
| `metadata` | required with METADATA or METADATA-SERVER: `server_entries`, `server_writable`, `read_only`, `private`, `absent_as_nil`, `max_value`, `max_entries`; replies `get_ok`, `get_longentries`, `set_ok`, `bad_entry`, `denied`, `too_big`, `too_many`, `no_private`, `refused` |
| `notify` | required with NOTIFY: `events` (those offered), `poll_secs`, `ok`, `bad_event` (`{arg}`: the events), `bad_arguments`, `too_complex` |
| `limits` | `line_max`, `command_max`, `literal_max`, `literals_per_command`, `multiappend_messages_max` (default `literals_per_command`), `command_work_max` (default 2^30, see [Budgets](#budgets)), `echo_chars_max` (default 256: characters of a client's value a reply repeats), `append_max`, `sequence_ranges_max`, `search_keys_max`, `nesting_max`, `fetch_items_max`, `id_fields_max`, `flags_max`, `mime_depth_max`, `mime_parts_max`, `search_scan_bytes_max`, `sort_messages_max` (default 10000), `sort_header_bytes_max` (default 32768), `preview_scan_bytes_max` (default 1 MiB: most bytes of a part decoded for PREVIEW), `acl_entries_max` (default 64), `acl_identifier_max` (default 128), `metadata_entry_max` (default 256), `notify_mailboxes_max` (default 256), `list_patterns_max` (default 16: patterns of one LIST), `list_results_max`, `auth_line_max`, `auth_legs_max`, `session {max_input_bytes, max_secs, write_timeout_secs, close_grace_ms, close_grace_bytes}` |
| `timeouts` | `not_authenticated_secs`, `authenticated_secs`, `idle_secs`, `literal_secs`, `auth_secs`, `tls_handshake_secs`, `autologout` |
| `commands` | verbs allowed per state: `not_authenticated`, `authenticated`, `selected` |
| `errors` | `unknown_command`, `syntax_error`, `missing_tag`, `empty_line`, `needs_auth`, `needs_selected`, `already_authenticated`, `no_such_mailbox`, `read_only`, `invalid_sequence`, `server_failure`, `over_long_line {reply, many_words, tagged}`, `command_too_large`, `bad_limit`, `bad_limit_reply`, `shutdown` |
| `literals` | `continuation`, `too_large`, `nonsync_too_large` (discard or disconnect), `nonsync_unadvertised` |
| `starttls` | `ok`, `unavailable`, `already_active`, `pipelined_input` (discard, process or reject) |
| `auth` | `login_ok`, `authenticate_ok`, `after_capability_ok` (the OK for a client which asked for CAPABILITY before authenticating; it gets the capabilities untagged first), `untagged_capability_on_success`, `login_failed`, `authenticate_failed`, `login_disabled`, `mechanisms {NAME: {kind: plain, login, cram_md5, xoauth2, oauthbearer or token_exchange}}`, `accept_unadvertised`, `cram_md5_challenge`, `login_username_prompt`, `login_password_prompt`, `empty_continuation`, `oauth_failure`, `final_token` (challenge or omit), `unsupported`, `cancelled`, `bad_base64`, `max_failures`, `too_many_failures` |
| per-command replies | `id`, `enable`, `namespace`, `list` (attribute styles), `status`, `select` (`untagged` lines with `when` conditions, read-write and read-only OK), `mailboxes`, `list` also `root_attributes` (of `LIST "" ""`, default `[\Noselect]`), `fetch` (`uid_placement`, `header_fields_case`, `report_implicit_seen`, `internaldate_day`, `bodystructure_case`, `unknown_cte` (required with BINARY), `rfc2231_params` (raw, merge or decode), `envelope_missing_host`, `section_strings` (literal or quoted), `missing_section` (nil or empty)), `search` (`charsets`, `bad_charset`, `empty_trailing_space`, `esearch_order`), `store`, `copy`, `append` (`early_checks`, `multi_ok_uidplus` (`{set}` of UIDs; required with MULTIAPPEND and UIDPLUS), `empty_message` (a zero-length message cancels the APPEND; required with MULTIAPPEND)), `idle` (`continuation`, `keepalive`, `poll_secs`, `push_delay_ms`: how soon after a change it is pushed, with a store that tells of changes), `flags` (`mailbox`, `permanent`), `replies` |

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

**Further options the capture needed** (all optional; also in the tables of `src/persona/`):

| Where | Fields |
|---|---|
| `syntax` | `fetch_macros_only_alone`, `fetch_item_suffix_ignored` |
| `flags` | `order`, `keyword_length` (`max`, `reply`), `repeated_keyword_ends_list`, `keywords_known_when_named` (a SEARCH or SORT key, or a STORE which changes nothing, makes the keyword known for the rest of the session) |
| `select` | `keyword_update_read_only` |
| `search` | `charsets_by_label` (every label of the WHATWG Encoding Standard besides `charsets`), `invalid_key` (a string which is not text of its charset), `dateless_sent_at_epoch` |
| `fetch` | `repeated_items_once`, `nul_sent_as`, `expunged` (FETCH of messages another session removed); in `structure`: `header_ends_at_blank_line`, `message_global_basic`, `leaf_part_one_is_itself` |
| `copy` | `expunged` |
| `fetch`, `append` | `fetch.binary_sections` (BINARY takes `HEADER`, `TEXT` and `MIME` and decodes the parts inside a section), `append.internaldate_kept` (`from`, `before`) |
| `notify` | `status_flag_change_enables_condstore`, `full_first_status`, `inbox_first_change_twice` |
| `mailboxes` | `name_lengths` (`level_max`, `level_reply`, `total_max`, `total_reply`), `rename_under_self`, `selected_gone` (the selected mailbox was deleted or renamed) |
| `compress` | `unsupported` (`algorithms` the product knows and does not offer, `reply`) |
| POP3 `maildrop` | `expunged` (RETR and TOP of a message another session removed; a QUIT whose deletions are already gone then succeeds) |

**Behaviour options** (all optional; left out, the engine keeps the RFC-style behaviour):

| Area | IMAP fields |
|---|---|
| Login phase served separately | `not_authenticated`: its own `line_max`, `sasl_line_max` (AUTHENTICATE lines), `literal_max`, `over_long_line`, error texts, `argument_errors`, `uncounted_errors`, `bad_limit`, reply texts |
| Reading the line | `syntax.streaming_checks` (refuse as the bytes arrive: binary probes get an answer with no line end; a long line is refused without its end), `extra_arguments_ignored`, `verb_aliases`, `bare_tag_is_missing_command` |
| Arguments | `syntax.tag_max`, `id_arguments` (pairs, keyed_list or any), `lenient_quoted_escapes`, `trailing_space_ignored`, `open_partials`, `part_zero`, `changed_since_zero`, `empty_select_options`; also in `not_authenticated`: `tag_max`, `id_arguments` |
| Errors | `errors.argument_errors` by reason (`incomplete`, `invalid_atom_byte`, `atom_8bit`, `nul_in_string`, …; `VERB:reason` for one command), `refused_commands`, `bad_count_resets_on_success` |
| Login failures | `auth.penalty` (delay rising per address), `failure_jitter_ms`, `rejected_early`, `username_chars`, `foreign_authzid_refused`, `continuation_untrimmed`, `login_disabled_untagged`, `login_disabled_mechanisms`, `bad_base64_initial` |
| Mailbox replies | `list.*` (RETURN and extended data order, `implied_parents`), `status.item_order`, `status.ok_selected`, `status.echo_requested_name`, `select.keyword_update`, `select.new_messages_recent`, `select.closes_first`, `mailboxes.*` (with `name_rules`, `delete_root`, `rename_same`, `rename_inbox`, `rename_target_exists`, `undecodable_name`), `fetch.*` (`items_ahead`, `header_fields_keep_quotes`, `seeded_save_date`, `implicit_seen_modseq_after`, `unknown_cte_omits_item`), `store.*` (`modseq_first`), `copy.no_messages`, `append.judged_before_literal`, `append.replace`, `sort.empty_thread_space`, `idle.keepalive.aligned`, `idle.exact_done`, `replies.expunge_read_only`, NOTIFY strictness |
| Message descriptions | `fetch.envelope`: `combine_duplicates`, `collapse_text`, `missing_mailbox`, `syntax_error_host`, `invalid_route`; `fetch.structure`: `text_charset`, `default_encoding`, `unterminated_line_not_counted`, `language_list_always`, `broken_type_shown`, `empty_disposition_shown`, `closing_delimiter_line_break_kept`; `fetch.header_blanks_kept` |

| Area | POP3 fields |
|---|---|
| Login phase | `not_authenticated`: `line_max`, `sasl_line_max`, `over_long_line`, `unknown_command`, `bad_limit` |
| Reading the line | `syntax.nul_ends_line`, `over_long_at_once`, `echo_bytes_unchanged` |
| Arguments | `syntax.arguments_skip_spaces`, `auth_splits_once`; `errors.number_too_large`, `size_too_large`, `refused_commands` |
| Errors and login | `errors.trailing_noise`, `invalid_size`, `size_noise`, `noise_keeps_cr`, `bad_count_resets_on_success`; `maildrop.seen_at_quit`; `auth.penalty`, `failure_jitter_ms`, `rejected_early`, `username_chars`, `bad_base64_initial`, `user_takes_rest`, `plaintext_disabled_mechanisms`; `replies.quit_deleted_ok` |

`StoreSeed.new_folders_unsubscribed` leaves folders made with CREATE unsubscribed;
`StoreSeed.wildcard_names` lets a name hold `%` and `*`; `parents_implied` makes CREATE of
`a.b.c` make that mailbox only, its parents listed as such without existing;
`subscriptions_by_name` keeps a subscription when its mailbox is deleted or renamed;
`bare_lf_as_crlf` keeps an uploaded message with CRLF line endings, `cr_as_from_lf_store`
stores a lone CR as the reference's mbox-style conversion does;
`keywords_in_folder_order` lists the keywords of a message in the order its folder first saw
them; `modseq_per_keyword` advances HIGHESTMODSEQ by what a change does, not once a command;
`special_use_by_name` ties a special use to the mailbox name. Keywords are matched whatever
their case and keep the spelling the folder first saw.

Offering REPLACE, SAVEDATE, WITHIN, SORT=DISPLAY, THREAD=REFS or a `…=FUZZY` capability
switches the commands, items and keys of those on.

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
  messages, keywords (256 per folder), flags (128 per message), name length and
  `overlay_bytes_per_principal` (see [Budgets](#budgets)).

## Budgets

The decoy's own limits, not the reference's: what one session or principal may cost.

| Limit | Default | What it bounds | Beyond it |
|---|---|---|---|
| `limits.command_work_max` | 2^30 units (about one octet looked at) | one command: FETCH (messages, items, octets read and sent, flags), SEARCH, SORT and THREAD keys, the octets a SEARCH scans, header octets read again for each copy of a message (names compared, transfer encodings), the headers and address fields read for ENVELOPE and BODYSTRUCTURE, LIST pattern matching | the command ends `NO` with `errors.server_failure`, what was answered stays, anomaly `WorkBudgetSpent` |
| `StoreLimits.overlay_bytes_per_principal` | 32 MiB | what APPEND, COPY, MOVE and STORE make the store hold: 256 a message, 48 and its length a flag, new keywords | `append.over_quota` (`NO [OVERQUOTA]`), APPEND, COPY, MOVE and STORE alike |
| `limits.search_scan_bytes_max` | persona | octets of messages one SEARCH scans | the rest does not match; the event says it was cut |
| session keys resolved to ranges | 2^20 ranges | keys such as `OLDER` turned into UID ranges | refused as past `command_work_max` |
| `limits.multiappend_messages_max` | 64 in the captured persona | messages of one MULTIAPPEND | the command is refused |

The loops over messages, items, keys, mailboxes and flags yield to the other sessions every
65536 units of work (the keys relative to the session are the exception, see
[Known gaps](#known-gaps)), whether or not the loop is one the budget can refuse (STORE, COPY, MOVE,
EXPUNGE, STATUS and the like are bounded by the store's limits and are never refused). Parsing
a message above 256 KiB, sorting and threading, and the store's own search and copy run on
tokio's blocking pool, as does writing the ENVELOPE of a header above 256 KiB and a BODY or
BODYSTRUCTURE which reads more than that; a FETCH keeps the last two so written for the copies
of a message. An address field is parsed once for From, Sender and Reply-To, and a phrase in it
is read once (the first word of an address without `<…>`, and a phrase not well formed, may be
read twice). A section of FETCH copies what its partial asks for and no more of the
message, a SEARCH string is made ready once however often it is looked for, and a SEARCH whose
future is dropped ends after the message it is at.

`tests/budgets.rs` holds the list of looping commands, each asked for as much as the persona
and the store let through: SEARCH (flag, age, set, text and header keys), SORT, THREAD (three
algorithms), FETCH (metadata, ENVELOPE, also with an address field of 30 MiB, alone and inside
BODYSTRUCTURE, header fields, PREVIEW, BODY, BINARY, BODY[], long
sets), STATUS, LIST, SELECT with QRESYNC, pipelined NOOP and CHECK, NOTIFY, MULTIAPPEND,
STORE, COPY, MOVE, EXPUNGE, CLOSE, RENAME and DELETE; also header fields over a 16 MiB line or
name, non-ASCII SEARCH strings of 60 KB over 1000 fields or parts, a megabyte-long charset name
and pipelined POP3 TOP. On a debug build each of these is answered (`OK` or `NO`) within 60 s
and keeps no other session waiting 2 s.

## Verified against a real system, and what is not

**Verified by tests, against real client code:**

- **async-imap 0.12** (over TCP on port 0) logs in, lists, selects, and fetches ENVELOPE,
  BODYSTRUCTURE and BODY[]. It also runs UID SEARCH, APPEND, STORE and LOGOUT.
- **curl 8.7.1** works against both protocols over TCP on port 0. It lists folders and
  fetches over `imap://`, and lists and retrieves over `pop3://`. curl negotiates CRAM-MD5
  with both engines, and the engines verify the digest. These tests are skipped when curl or
  its protocol support is missing.
- **rustls** performs real TLS after STARTTLS and STLS, with a throw-away rcgen certificate.

- **Python 3 `imaplib` and `poplib`** (over TCP on port 0, `tests/python_clients.rs`): QUOTA,
  ENABLE, CONDSTORE and QRESYNC, BINARY, UTF8=ACCEPT, SORT, THREAD=REFERENCES, SEARCHRES,
  ACL and the POP3 maildrop lock. COMPRESS runs through Python's own `zlib`. Skipped when
  `python3` is missing.
- **RFC rules and examples** (`tests/extensions.rs`): RFC 7162, 4731, 5182, 5256 (also unit
  tests in `src/sortthread.rs`), 4314, 5464, 5465, 3516, 3502, 9208, 4978, 6855, 9051 (the parts listed under
  Known gaps as modelled), 1939 and 2449. The reply texts
  in these tests are invented.

**Compared with a real server** (Dovecot 2.4.1, the lab reference `lab/refs/dovecot-2.4.1`;
what exactly, and what is left out, is in the fixture's PROVENANCE):

- `tests/dovecot_parity.rs` replays 521 captured conversations, 4642 exchanges, against the
  captured persona and compares reply bytes, connection ends and imposed delays: greetings
  and capabilities, STARTTLS/STLS, every login path with its delays and growth, the mailbox,
  message and extension commands (IDLE with changes made by other connections, NAMESPACE, ID,
  ENABLE, CONDSTORE, QRESYNC, SORT, THREAD, ESEARCH, NOTIFY, COMPRESS, PREVIEW, SAVEDATE,
  REPLACE, literals), ENVELOPE and BODYSTRUCTURE of well- and ill-formed uploaded messages,
  POP3 in both states, malformed input, limits, timeouts and the disconnect after bad
  commands, several sessions on one mailbox, keywords, mod-sequences, charsets, mailbox name
  limits. 14 exchanges differ by choice or as quirks and 57 more are gaps (below); both are
  listed in the test with the reason, and each must still differ. Many conversations were
  recorded to complete the persona or the engine, so their replay is a regression check; the
  PROVENANCE says which were recorded before the code that answers them.
- `tests/real_clients.rs` runs `imaplib`, `poplib`, plain TLS sockets, `curl` and
  `openssl s_client` (86 steps) and compares what they print with what they printed against
  the reference. Skipped when one of them is missing.
- `tests/dovecot_hostile.rs`: property tests of both engines with the captured persona,
  input cut into pieces, and search keys nested as deep as the persona takes.
- `tests/list_bounds.rs`: LIST with the most and longest patterns against a full store is
  answered in bounded time.

The `illustrative-*` persona pairs are written from memory and marked `UNVERIFIED`.

Behaviours of the engines that no capture covers follow the RFCs: what other products do
differently in the order of EXPUNGE responses, where the implicit `\Seen` FETCH goes, LIST
attribute order or the CAPABILITY list after login is set by persona options whose values for
those products nobody has captured.

## Tests

```
cargo test                                # unit, conversations, extensions, interop, proptests, parity
PROPTEST_CASES=4000 cargo test --test proptests   # longer fuzzing run
PROPTEST_CASES=3000 cargo test --test dovecot_hostile
PARITY_ONLY=imap-penalty cargo test --test dovecot_parity   # one group of captured conversations
# new conversations recorded from the reference, to look for differences nobody has seen
PARITY_SUITE=/abs/scenarios.yaml:/abs/transcripts.json cargo test --test dovecot_parity
# against a lab reference (lab/up.sh dovecot-2.4.1): record it again
cargo run --example capture_reference -- --scenarios … --out …   # see PROVENANCE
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
- **Extensions:** the RFC rules above, a compression bomb against the session input limit,
  and the POP3 lock released by QUIT, disconnect and a cancelled session.
- **Proptests:** arbitrary bytes into all personas, arbitrary command sequences after login
  (including the extension commands), and arbitrary bytes as a DEFLATE stream. Every session
  must end, without a panic, with bounded buffers. Messages glued from header syntax, MIME
  delimiters and arbitrary bytes are described as ENVELOPE and BODYSTRUCTURE, and headers and
  HTML parts of megabytes are read within a time bound.

## Known gaps

- **Against Dovecot 2.4.1, advertised by the captured persona and not done:**
  `APPEND CATENATE` / URL-PARTIAL (answered `Invalid arguments`); the
  `SEARCH RETURN (CONTEXT|UPDATE|PARTIAL)` and `CANCELUPDATE` of CONTEXT=SEARCH; also not
  `RETURN (RELEVANCY)` and `INTHREAD`. A client that uses them sees an error where the
  reference answers.
- **Against Dovecot 2.4.1, other:** APPEND above `limits.append_max` is refused (the reference
  takes any size). After ENABLE in a selected mailbox the reference repeats HIGHESTMODSEQ
  once; when CONDSTORE is first enabled on a selected mailbox the reference gives every
  message the highest mod-sequence, the engine keeps the seeded ones; after one session has
  enabled CONDSTORE the reference adds HIGHESTMODSEQ to the SELECT of all. SEARCH looks at
  the mailbox as it is, the reference at what the session has been told of it (flags changed
  elsewhere and messages whose EXPUNGE is pending). Folders created or renamed in a session
  are listed last, not in directory order; the `\Marked`/`\UnMarked` attributes are not
  sent. Of a message another session expunged the reference still serves what its cache
  holds; the engine has nothing of it left. For a name longer than it can handle the
  reference answers an internal error with its wall-clock time; the engine says the mailbox
  does not exist. PREVIEW does not convert UTF-7, keeps the blanks at the end of
  quoted-printable lines and does not pass the EUC-KR byte 0x81 on. SAVEDATE of an appended
  message is its INTERNALDATE, not the time of the APPEND. NOTIFY: after `NOTIFY SET STATUS`
  the reference reports every mailbox once more before the first change, tells some changes a
  second time, sends no FETCH line for STORE when no SELECTED item was asked for, and raises
  HIGHESTMODSEQ by two on an APPEND into a mailbox nobody has selected; none of that is done. The mod-sequences the reference gives seeded messages depend on when it
  first indexed them.
  REPLACE in a read-only mailbox and the reading of a broken APPEND line differ. By reading
  the reference's source, not captured: a line which only begins with a multipart boundary is
  a delimiter there, and not here; RFC 2231 values in charsets other than UTF-8, US-ASCII and
  ISO-8859-1 are converted there, and stay encoded here. UTF-7, which the reference converts,
  is accepted as a charset but only its ASCII is searched. Line limits are exact only for the
  commands measured; the TLS alerts come from the `TlsUpgrader`, not from this crate. Probing
  new inputs found differences in each round, so others are likely.
- **Limits chosen differently:** the reference takes longer lists than the engine at some
  point; the captured persona bounds them at 65536 ranges of a sequence set, 4096 literals of
  one command (a command past it ends the session), 64 messages of a
  MULTIAPPEND, 1024 search keys, 256 levels of nesting, 128 FETCH items, 512 ID fields and
  flags of one command, 128 LIST patterns, and the engine at 512 STATUS items, 64 SORT
  criteria, 256 keywords per folder and 128 flags per message. Beyond them the command is
  refused or the session ends. A command the reference finishes may run past
  `command_work_max` here and be refused (FETCH of many large items on a large mailbox).
- **Cost of one command:** the keys relative to the session (`$`, RECENT, OLD, NEW) are
  charged in one sum and then worked out without a turn, up to 1024 keys times 10000 messages
  (about 0.5 s in an optimised build, about 4 s in a debug build).
- **Memory of an ENVELOPE:** a long From is given three times (From, Sender, Reply-To) and the
  line is written whole, so a session holds several times a large message while it answers, the
  kept copies included. It is bounded by the size of the messages the store holds. Measured with
  one message of 30 MiB and a client that stops reading: about 200 MiB a session for ENVELOPE,
  about 320 MiB for BODY and BODYSTRUCTURE of a message/rfc822 part, until the write timeout.
- **PREVIEW of a long header:** a Content-Transfer-Encoding value of any length is read in one
  step, once for the copies of a message in a command, and charged as no more than
  `preview_scan_bytes_max`. At 30 MiB another session waited up to 0.4 s in an unoptimised build.
- **A client that leaves during a command** is noticed when the command has ended; until then
  it runs on, up to `command_work_max`.
- **User names:** the reference lower-cases them (`LOGIN JSMITH` opens the mailbox of
  `jsmith`). The engine hands the name to the `AuthPolicy` as typed; the policy decides.
- **Order of replies:** the engine answers pipelined commands in the order received.
- **A client that leaves:** bytes still on their way when a connection is reset never reach
  the server's memory. CRAM-MD5, SCRAM and token exchanges are not run for a client that
  cannot be answered: their later lines answer a challenge it never got, and are recorded as
  commands if they come anyway. Input that a persona throws away (`early_talker` discard or
  reject, `stls.pipelined_input: discard`) is in the transport recording only, apart from the
  excerpt of its anomaly.
- **Missing IMAP extensions:** CATENATE, URLAUTH (refused in the persona's words), the
  contexts of RFC 5267, the `-PLUS` SCRAM variants (no channel
  binding: `rsh_base::TlsSummary` carries none), DIGEST-MD5.
- **IMAP4rev2** (after ENABLE, or from authentication on when the capability list offers
  IMAP4rev2 without IMAP4rev1): UTF-8 mailbox names, ESEARCH for every SEARCH, no
  `\Recent`, the `imap4rev1` / `imap4rev2` SELECT line conditions, `[CLOSED]`, the UID in
  unsolicited FETCH responses, BAD for text that is not UTF-8, and everything it folded in
  works without its own capability (NAMESPACE, UNSELECT, UIDPLUS, ESEARCH, SEARCHRES,
  ENABLE, IDLE, SASL-IR, LIST-EXTENDED, LIST-STATUS, MOVE, LITERAL-, SPECIAL-USE, STATUS
  SIZE and DELETED, the FETCH side of BINARY). The LIST response of SELECT is a SELECT line
  of the persona (`when: imap4rev2`), and a rev2-only persona leaves LSUB and CHECK out of
  its command lists. OLDNAME after RENAME or name normalisation is not sent.
- **Partial extension semantics:**
  - ACL: the logged-in user owns every mailbox they see, so a list only changes what that
    user may do here; rights are read when a mailbox is selected and kept until the next
    SELECT (RFC 4314 §5.1.1); identifiers are compared byte for byte (no SASLprep); the
    CHILDREN attributes may still count a child the user may no longer list; POP3 ignores
    the lists.
  - METADATA: server annotations a client sets stay with its principal; `/shared` and
    `/private` are stored alike (one user owns the mailbox); no unsolicited METADATA
    responses and no ENABLE METADATA; a command names at most 64 entries. What access lists
    and annotations grow by counts against the principal's append budget.
  - NOTIFY: changes are found by looking at the store (when the store tells of a change, else
    every `notify.poll_secs`; during IDLE and before each command), and whatever a command of this client changed counts as
    seen, including what another session changed during that command. A rename shows as a
    deletion and a creation (no OLDNAME), AnnotationChange never fires (no message
    annotations), the CONTEXT extensions of §7 are absent, and NOTIFY NONE only removes the
    registration: the selected mailbox is still reported during commands.
  - SORT and THREAD: strings are compared upper-cased, not with the full `i;unicode-casemap`
    collation; a message is linked to at most 256 ancestors, so a longer chain is split; a
    command orders at most `limits.sort_messages_max` matches and reads at most
    `search_scan_bytes_max` of headers (the event says when that cut something).
  - CONDSTORE/QRESYNC: by default every FETCH that returns FLAGS also returns MODSEQ once
    CONDSTORE is on (the engine's reading of RFC 7162; `fetch.modseq_with_flags`, which the
    captured persona turns off). NOMODSEQ mailboxes are not modelled. The
    `MemoryStore` keeps 4096 vanished UIDs per folder; an older `modseq` falls back to
    announcing every UID not present.
  - BINARY: base64 and quoted-printable are removed; any other transfer encoding sends the
    item as NIL and ends with `fetch.unknown_cte`. With `fetch.binary_sections` the encoded
    parts inside a section (`BINARY[]`, a multipart, `TEXT`) are decoded too and their header
    says `binary`; without it `BINARY[]` is the stored message.
  - MULTIAPPEND: all messages are received, then stored as one operation
    (`MailStore::append_all`). A store that keeps the default body undoes a partial append by
    expunging what it had stored.
  - QUOTA: one root per principal, STORAGE only, usage is the sum of raw message sizes.
  - COMPRESS: raw DEFLATE at level 6, flushed with a sync flush after each batch of
    responses; the session input limit counts inflated bytes.
  - UTF8=ACCEPT: UTF-8 names, `UTF8 (~{n})` APPEND, CHARSET refused in SEARCH, BAD for
    commands that are not UTF-8. APPEND without ENABLE accepts 8-bit header fields (RFC 6855
    says NO), and header fields are not checked for UTF-8 validity. Python 3.12 `imaplib`
    does not send the RFC form of the UTF8 APPEND, so that form is tested by hand only.
- **MIME:** SEARCH decodes RFC 2047 words, quoted-printable and base64 bodies and their
  charsets (`encoding_rs`, the WHATWG set; other charsets are searched as bytes). A string
  outside ASCII is compared by lower-case forms, not by the reference's full Unicode
  casemap. RFC 2231 decoding knows UTF-8, US-ASCII and ISO-8859-1 only.
- **POP3 locking** goes through `MailStore::lock_maildrop`; a store that keeps the default
  body never refuses, and a lock dies with the process. A cancelled session releases its lock
  from a task spawned on the current tokio runtime.
- **Not verified:** QUOTA, ACL, METADATA, BINARY beyond FETCH, MULTIAPPEND and UTF8=ACCEPT
  are not offered by the captured reference: they are checked against the RFC texts and
  Python clients only. No second product is captured (no Courier, Cyrus or Exchange).
- **Time:** sleeps and timeouts use tokio timers, not `Env`, because `Env` has no sleep. The
  times in events and templates do come from `Env`.
- **Store:** the `MemoryStore` overlay lives in memory and is lost on restart. A persistent
  `MailStore` belongs in an integration crate.
