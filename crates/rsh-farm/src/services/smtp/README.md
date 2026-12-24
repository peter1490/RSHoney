# Mail services: SMTP, IMAP, POP3

Three farm services (feature `svc-mail`) attach the `rsh-proto-smtp` and `rsh-proto-mailbox`
engines to the farm node. A decoy that presents a mail server serves real sessions end to end:
in clear text, with STARTTLS/STLS, and on implicit-TLS surfaces, with full telemetry.

| Service | Protocols claimed | Engine | Implicit TLS |
|---|---|---|---|
| `smtp::service()` | `smtp`, `submission`, `smtps` | `rsh_proto_smtp::serve_connection` | `smtps` |
| `imap::service()` | `imap`, `imaps` | `rsh_proto_mailbox::imap::serve_connection` | `imaps` |
| `pop3::service()` | `pop3`, `pop3s` | `rsh_proto_mailbox::pop3::serve_connection` | `pop3s` |

Layout:

- `src/shared/mail.rs` holds what all three share: descriptor loading, TLS (STARTTLS and
  implicit, recorded and reported), NTLM, the event pump, message capture and event helpers.
- `imap/mailbox.rs` holds what IMAP, POP3 and SMTP delivery share: the mailbox descriptor, the
  per-decoy-version mail store, the engine handler and the instance.
- `pop3/` imports `imap::mailbox`.

## Public API

```rust
pub fn smtp::service() -> Arc<dyn Service>;   // SmtpService, SmtpInstance
pub fn imap::service() -> Arc<dyn Service>;   // ImapService, ImapInstance
pub fn pop3::service() -> Arc<dyn Service>;   // Pop3Service, Pop3Instance
pub mod smtp::descriptor;                      // SmtpDescriptor, DeliveryDescriptor, PERSONA_KIND
pub const smtp::{ENGINE, DESCRIPTOR_KIND};     // "smtp", "smtp"
pub const imap::ENGINE; pub const pop3::ENGINE;
```

`ServiceInstance::warnings()` returns the build warnings that `--check` prints.

## Catalogue documents

Everything an attacker could fingerprint comes from documents (rule R1). The services
themselves hold no banners, codes or texts.

| Kind (`catalog.descriptors`) | Name | Content |
|---|---|---|
| `smtp` | profile name (`illustrative-gateway`) | `SmtpDescriptor` (below) |
| `imap`, `pop3` | profile name | `MailboxDescriptor` (below) |
| `smtp-persona` | descriptor `persona` | `rsh_proto_smtp::SmtpPersona`, validated at build |
| `imap-persona`, `pop3-persona` | descriptor `persona` | `ImapPersona` / `Pop3Persona`, validated |
| `mailbox-seed` | descriptor `store` | `rsh_proto_mailbox::StoreSeed` |

The other documents come from their usual catalogue maps:

- TLS personas from `tls_personas`;
- certificates from the persona's `certificates` (by id) or the catalogue;
- NTLM personas from `ntlm_personas`.

### SMTP descriptor (`smtp/<profile>.yaml`)

```yaml
persona: illustrative-postfix-like      # smtp-persona document
by_protocol:                            # optional, per surface protocol
  submission: { persona: other-persona }
  smtps: { tls: { tls_persona: x, certificate: y } }
tls:                                    # STARTTLS, and implicit TLS without a surface tls block
  tls_persona: illustrative-modern
  certificate: mail                     # certificate id in the decoy persona
ntlm_persona: name                      # required iff the engine persona offers NTLM/GSSAPI
delivery:                               # optional local delivery (see below)
  store: illustrative-mailbox           # mailbox-seed; same as the IMAP/POP3 descriptors
  store_limits: { ... }                 # must equal theirs, or the stores are not shared
  folder: INBOX
  flags: []
  addresses: { sales@example.test: alice }   # explicit address -> principal
  domains: [example.test]               # otherwise local part -> principal for these domains
  max_message_bytes: 1048576            # larger messages are recorded but not delivered
  utc_offset_minutes: 0                 # internal date offset of delivered messages
  prepend: ["Return-Path: <{sender}>"]  # {sender} {recipient} {client_name} {client_ip} {queue_id}
bridge: { event_queue: 1024 }           # engine -> bus queue; overflow is dropped and counted
world: { roots: [mailboxes] }           # optional: the world's addresses are local recipients
```

### IMAP / POP3 descriptor (`imap/<profile>.yaml`, `pop3/<profile>.yaml`)

```yaml
persona: illustrative-imap-a            # imap-persona or pop3-persona document
by_protocol: { imaps: { persona: ..., tls: ... } }
tls: { tls_persona: illustrative-modern, certificate: mail }
ntlm_persona: illustrative-standalone-server   # required iff the persona offers AUTH=NTLM
store: illustrative-mailbox             # mailbox-seed
store_limits:                           # rsh_proto_mailbox::StoreLimits, all required but the last
  max_principals: 64
  append_bytes_per_principal: 4194304
  folders_per_principal: 64
  messages_per_folder: 512
  keywords_per_folder: 32
  flags_per_message: 16
  folder_name_max: 255
  overlay_bytes_per_principal: 33554432 # memory a principal's changes may hold (default 32 MiB)
bridge: { event_queue: 1024 }
```

All descriptors use `deny_unknown_fields`.

**Mailboxes of a generated world** (`SERVICES.md`). The mailbox seed, shared by IMAP and POP3,
may name them:

```yaml
# UNVERIFIED example, in the mailbox-seed document
world:
  roots: [mailboxes]
  folders: { inbox: INBOX, sent: Sent, drafts: Drafts, deleted: Trash, archive: Archive }
  special_use: { sent: '\Sent', drafts: '\Drafts', deleted: '\Trash' }
  uid_validity: 1700000000       # each folder adds its position
  quota_bytes: 1073741824        # optional, what IMAP QUOTA reports
  headers: []                    # optional lines before each message: {from_address}
                                 # {message_id} {date}
  delivery_delay_secs: 0         # arrival after sending
  max_total_bytes: 134217728     # optional
```

A persona account that lists `imap`, `pop3`, `smtp` or `*` reads the mailbox of the person
with its user name, or the one whose address is its `email` or has its user name before the
`@`. A folder the seed lists itself wins over the world's.

TLS resolution, first match wins:

1. the surface `tls` block;
2. `by_protocol.<protocol>.tls`;
3. the descriptor `tls`.

Errors and warnings:

- An implicit-TLS surface with no TLS source is a build error.
- So is a persona that advertises STARTTLS/STLS with no TLS source.

## Behaviour

**Credentials.**
- Every attempt goes to the decoy's `HoneyAuth` (`crate::shared::auth`).
- Plaintext secrets and challenge-response schemes (`cram-md5`, `apop`, `ntlmv2`, `ntlmv1`, `ntlmv1-ess`, `lm`) are verified by `HoneyAuth` itself against the account's password; the farm's mail code never reads the password. The engines still re-check CRAM-MD5 and APOP (and the NTLM exchange derives its session keys) through `AuthPolicy::known_password`, which rsh-base defines.
- Every attempt becomes an `rshoney.credential` event with `honey_account`. Aborted AUTH exchanges that carry a user name are reported too.

**TLS.**
- STARTTLS/STLS and implicit TLS use `rsh_tls::PersonaUpgrader`, wrapped by `ctx.recording_upgrader`, so the recording follows the upgrade.
- The ClientHello is stored as a body, and an `rshoney.tls` event (JA3/JA4) is emitted.
- The TLS metrics are counted, and `emitter.set_tls` tags later events.

**Messages.**
- Every message the engine reads (DATA/BDAT, IMAP APPEND) streams into `ctx.recorder` as `message/rfc822`.
- It is then reported as an `rshoney.line` event with `state: message`, carrying:
  - ECS `email.*` from the head;
  - the envelope, size, sha256, truncated/complete/accepted, queue id and `delivered_to`;
  - `capture.request_body_sha256`.
- An `rshoney.file` event is also emitted (`artifact.origin: upload`, `via: smtp|imap|pop3`).

**No relay.**
- Nothing leaves the node: the services open no socket, file or process. A test scans their shipped code for those APIs.
- A message the persona accepts for a remote recipient (for example an authenticated relay) is recorded and reported, then dropped.
- **Local delivery** (optional): an accepted, complete, untruncated message is appended to the mailbox of each local recipient. The recipient is resolved to a principal that can read the store: a seeded account, or a principal of the persona's IMAP/POP3 accounts. Matching is exact first, then case-insensitive, including `DOMAIN\user`. Recipients nobody can read are not delivered. The store's append budget bounds delivery.

**Mail store.**
- There is one `rsh_proto_mailbox::MemoryStore` per decoy version (decoy id + `name@version`), seed and limits, in a process-wide registry of weak references.
- Every IMAP, IMAPS, POP3, POP3S and SMTP-delivery surface of that version shares it.
- It lives while any of them is built, so a principal's changes (folders, flags, expunges, POP3 deletions, appends, deliveries) persist across sessions and protocols for the life of the node. Principals stay isolated.
- If the services of one version name the same seed with different contents or limits, they get separate stores and a warning.

**Fingerprint material.**
- `rshoney.line` per command: verb as sent, argument, tag, raw line, reply code(s), sequence, line ending, and the effects of the command (MAIL/RCPT verdicts, STARTTLS outcome, folders listed or selected, messages read, flags, expunges, appends, IDLE, ID, ENABLE).
- At session end, one `rshoney.line` event with `state: client_profile`: greeting verb and EHLO name, verb order, capabilities and SASL mechanisms used, anomalies, lower-case verbs.
- `rshoney.anomaly` for engine anomalies and error limits.

**Cancellation.** `ctx.cancel` is the engines' shutdown signal, so they send the persona's shutdown reply and close. The summary's `close_reason` is `cancelled`.

**Bounds.**
- Engine limits (line, literal, message, session bytes and duration, errors) come from the persona.
- On the farm side, the following are bounded:
  - event texts (2 KiB);
  - message heads kept for parsing (16 KiB);
  - header values (1 KiB);
  - pending objects (4);
  - effects per command (16);
  - client-profile lists (48 verbs, 16 others);
  - the event queue (descriptor).

## Build warnings (`--check`)

- The TLS persona offers ALPN on a mail surface.
- STARTTLS is advertised on an implicit-TLS surface.
- No persona account accepts the service.
- The engine hostname is neither the persona host name nor its FQDN.
- A seed account no login yields, or a principal with no seeded mailbox (and no default account).
- An NTLM persona is named but no token exchange is offered.
- A delivery address maps to a principal nobody can read.
- The same seed is used with different contents or limits.

## Verification

**Verified against a real client.** System `curl` 8.7.1 (macOS, LibreSSL) was run in `tests/it/svc_mail.rs`:

- `smtp://` clear and STARTTLS (`--ssl-reqd`), and `smtps://`, with AUTH;
- `imap://` clear and STARTTLS: LIST, UID FETCH, and a wrong password giving exit 67;
- `imaps://`;
- `pop3://` clear and STLS (RETR), and `pop3s://`.

curl chose SASL CRAM-MD5 on all three protocols, so the challenge-response path is exercised by a real client.

**Verified with the test's own clients (rustls):**
- EHLO keyword switch after STARTTLS;
- AUTH PLAIN accepted and refused;
- relay denied unauthenticated;
- stored message bytes equal what was sent;
- IMAP CREATE/APPEND/LIST/STATUS persistence across sessions (clear, then implicit TLS) and isolation between principals;
- POP3 DELE persistence across clear, implicit-TLS and STLS sessions, and visibility from IMAP;
- SMTP delivery reaching the recipient's POP3 and IMAP mailbox only;
- cancellation;
- `--check`;
- floods (1 MiB unterminated line, then 200 bad commands);
- a proptest of arbitrary bytes on all seven surfaces.

**Verified against Postfix 3.10.13 captures** (`tests/it/svc_smtp_captured.rs`). The farm serves the captured engine persona of `rsh-proto-smtp` with the captured Postfix TLS persona of `profiles/tls` for STARTTLS, both read in place. The engine's runner replays the 208 quick scenarios over TCP: reply bytes, grouping and how each step ends equal the reference's. In `addr-literals` the reference's own address is replaced by the decoy's, both ways. Arrival times, the six slow scenarios and the TLS bytes are not compared here. In three junk-command scenarios the reference shows an end of stream where the farm resets: the reference was behind a `socat` gateway, which hides a reset. The persona, the certificate and the service descriptor around the captured documents are illustrative.

**Not verified against a real server.** Every other persona, seed and descriptor used by the tests is an `illustrative-*` fixture written from memory: the engines' fixtures in their crates and `tests/fixtures/svc-mail/`. Nothing about how Dovecot or Exchange behaves is claimed here.

## Known gaps

- rsh-core has no client-fingerprint payload. The client profile is an `rshoney.line` event with `state: client_profile`, and the per-command effects sit in `line` extras.
- Events dropped by a full bridge queue go through `Emitter::event_dropped("mail-bridge")`: counted in `service_events_dropped` and reported by a few `events_dropped` anomaly events per session.
- The store is in memory only: it does not survive a node restart, and a decoy version that is torn down and rebuilt starts again from its seed.
- Delivery adds no `Received:` header of its own; use `prepend`, which has no `{date}` placeholder yet.
- `rsh-world`-sourced mail content is not implemented; the seed is the only source.
- XOAUTH2/OAUTHBEARER tokens are reported as credentials and decided by `HoneyAuth` as non-plaintext, so they are refused.
