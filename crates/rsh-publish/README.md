# rsh-publish

This crate turns what the decoys learn into things other security tools consume, and delivers
them reliably:

- blocking feeds for firewalls and proxies;
- indicator sets for EDR and threat-intelligence platforms (plain lists, CSV, JSON lines, STIX
  2.1, MISP, TAXII 2.1);
- alerts for SIEM, syslog, chat, paging, webhooks and files.

It is a standalone library. It depends only on `rsh-base` and external crates, never binds a
socket, and takes its time and randomness from `rsh_base::Env`. Plan references: docs/05 §2.13,
§2.14, §5 (Integrations) and §6; docs/06 §2, §4.4 and §9; docs/07 (opsec).

Two rules drive the design:

- **A wrong blocking entry can cut off a partner or the company's own egress.** The guard rails
  are the core of the crate and are tested as a matrix.
- **Every string is attacker-originated** and will be rendered inside SOC tooling. Each output
  format has its own escaping, and that escaping is tested.

## Modules

| Module | Role |
|---|---|
| `indicator`, `net`, `timestamp` | Typed indicators (address, network, URL, domain, file hash, client fingerprint), canonicalisation, protected ranges, millisecond timestamps |
| `policy`, `compiler`, `diff` | `FeedPolicy` (serde), `FeedCompiler` (guard rails, merge, aggregation, caps), deterministic `CompiledFeed`, `diff` |
| `format::{plain, csv, jsonl, stix, misp}` | Pure renderers driven by descriptors |
| `taxii` | TAXII 2.1 server as pure functions: read-only `handle(cfg, store, request)` (objects, manifest, versions), and `handle_request(cfg, write_cfg, store, auth, request, now)` with POST of objects, DELETE, status resources and a `TaxiiAuth` hook (`TokenAuth`: Bearer or Basic, SHA-256 token digests, per-collection grants); in-memory store |
| `psl` | Public-suffix list read from an operator-supplied file (`FeedPolicy::public_suffix`) and read again when it changes; no list is embedded, `scripts/fetch-public-suffix-list.sh` fetches one |
| `escape`, `template` | Per-format escapers; a small safe template language (`{{ path \| filter }}`) |
| `sink::{webhook, intake, syslog, chat, paging, file}` | One `Sink` trait. HTTP goes through reqwest with rustls only; syslog uses RFC 5424 with octet counting over TCP or TLS, or RELP (plain or TLS), and optional CEF |
| `delivery` | Sans-IO `Lane` per destination (bounded queue, batching, backoff with jitter, `Retry-After`, circuit breaker, token bucket) plus the `DeliveryEngine` tokio driver: dead letters, audit log, drain. `delivery::durable`: file-backed `FileDeadLetters` (journal, replay, compaction) and `FileDeliveryLog` (rotated JSON lines) |
| `delivery::outbox` | A durable queue for destinations created at run time: entries in an `OutboxStore` the caller provides, claims with an expiry (at least once, shared by several processes), retry, dead letters with `retry`, one entry per destination in flight, a bound on what waits for one destination, events that are sent first and given up last |
| `egress` | `EgressPolicy` and `GuardedHttps` for user-named URLs: HTTPS only, every resolved address checked (an IPv4 address carried in an IPv6 one included), the connection pinned to them, no redirect or proxy |
| `spellings` | Protected names and addresses however a text writes them: what the opsec filters here and in the API read with |
| `destination`, `secret`, `opsec` | URL validation and redirect policy; secrets through `SecretResolver`, redacted everywhere; opsec filter and per-destination field allow-list |
| `package` | Evidence and disclosure packages: deterministic ustar archive, SHA-256 manifest, custody record, optional Ed25519 signature (`manifest.sig`), verifiers |

## Public API sketch

```rust
// Feeds
let compiler = FeedCompiler::new(policy)?;                    // FeedPolicy::validate() first
let report: CompileReport = compiler.compile(&candidates, &*env); // or compile_at(&c, now)
report.feed.to_json();                                        // byte-identical for identical input
report.rejected;                                              // Vec<Rejection{index, key, reason}>
report.rejection_counts();                                    // BTreeMap<code, n>
rsh_publish::diff(&previous_feed, &report.feed).to_text();    // "+ key", "- key", "~ key fields"

// Formats (pure)
format::plain::render(&feed, &PlainListDescriptor::generic(PlainListKind::Addresses))?;
format::csv::render(&feed, &CsvDescriptor::default())?;
format::jsonl::render(&feed);
format::stix::render(&feed, &StixDescriptor::new(namespace, "producer", created))?;
format::stix::validate_bundle(&bytes);                        // Vec<StixViolation>
format::misp::render(&feed, &MispDescriptor::new(namespace, "org", org_uuid))?;
taxii::handle(&taxii_cfg, &store, &TaxiiRequest { method, path, query, accept });
let auth = TokenAuth::new(&TokenAuthConfig { realm, principals })?;  // or impl TaxiiAuth
taxii::handle_request(&taxii_cfg, &TaxiiWriteConfig::default(), &mut store, &auth,
    &TaxiiHttpRequest { method, path, query, accept, content_type, authorization, body }, now);
// Public suffixes: FeedPolicy { public_suffix: Some(PublicSuffixPolicy { file, sha256, .. }), .. }
// `FeedCompiler::new` follows the file; `compiler.public_suffix_file()` gives the handle
// (`current()`, `last_error()`), which can be shared with another compiler:
FeedCompiler::new(policy)?.with_public_suffix_file(Arc::new(PublicSuffixFile::open(p)?));
FeedCompiler::new(policy)?.with_public_suffix_list(Arc::new(PublicSuffixList::load(&p)?)); // fixed

// Delivery
let engine = DeliveryEngine::start(vec![DestinationSpec { sink, opsec, policy, min_severity, kinds }],
                                   env, delivery_log, dead_letters);
let dead = Arc::new(FileDeadLetters::open(FileDeadLetterConfig::new("/var/lib/rsh/dead"))?);
let log = Arc::new(FileDeliveryLog::open(FileLogConfig::new("/var/lib/rsh/delivery"))?);
engine.submit(&alert_envelope.to_item());                     // routing + opsec, then queue
engine.requeue_dead_letters(Some("siem"));
engine.shutdown(Duration::from_secs(30)).await;               // DrainReport

// Sinks (all `impl Sink`)
WebhookSink::new(WebhookConfig, resolver, env)?;  IntakeSink::new(..)?;  ChatSink::new(..)?;
PagingSink::new(..)?;  SyslogSink::new(SyslogConfig, env)?;  FileSink::new(FileConfig)?;
sink::webhook::verify_signature(secret, ts, body, header, now_secs, tolerance_secs);

// Packages
EvidencePackageBuilder::new(case, actor, now).add_file(..)?.add_json(..)?.custody(..).write_to(w)?;
package::build_disclosure(&input, &opts, actor, now, w)?;  package::verify_package(&bytes)?;
let signer = PackageSigner::from_secret(&resolved_seed, "evidence-2026")?;
builder.sign_with(signer.clone());  package::build_disclosure_signed(&input, &opts, actor, now, &signer, w)?;
let trusted = PackageVerifier::from_keys(&[TrustedKey { key_id, public_key }])?;
let (manifest, signature) = package::verify_signed_package(&bytes, &trusted)?;

// Destinations named at run time
let policy = EgressPolicy::default().allow(internal).deny(decoys);   // deny wins over allow
let client = GuardedHttps::new(policy, resolver, http, env)?;       // the caller's `Transport` posts through it
client.refuses_literal(&url);                                        // at configuration time
let policy = OutboxPolicy { max_waiting: 500, urgent_events, ..OutboxPolicy::default() };
let outbox = Outbox::new(store, transport, env, policy);             // store: impl OutboxStore

// Protected values in free text
let read = spellings::Reading::read(text);       // read.unread: what is past a bound
let (read, took) = spellings::Reading::read_bounded(text, share);  // one document, one budget
spans.extend(read.unread);                       // treat it as protected
for reading in read.readings {                   // or Reading::all(text), the readings only
    let found = spellings::needle_spans(reading.text(), &needles)    // names, lower case, longest first
        .into_iter()
        .chain(spellings::address_spans(reading.text(), &|addr, prefix, form| holds(addr, prefix, form)));
    spans.extend(found.filter_map(|r| reading.origin(r)));
}
let (clean, replaced) = spellings::redact(text, spans, "[redacted]");
```

Every configuration type is `serde`-deserialisable with `deny_unknown_fields`. Enums are
internally tagged, as in `{"type": "tls", ...}`.

## Guard rails (`FeedCompiler`)

Checks run in this order. The first one that fails is the rejection reason, with a stable
`code()`.

1. **`input_limit`**: more than `limits.max_candidates` candidates.
2. **`invalid_value`**: the value fails canonicalisation:
   - IPv4-mapped addresses become IPv4;
   - URLs: WHATWG form, scheme allow-list, rejected when they carry credentials, length limit;
   - domains: IDNA, label rules, `min_domain_labels`;
   - hashes: length and hex;
   - fingerprints: printable ASCII;
   - confidence above 100.
3. **`protected`**: the value is in or overlaps a protected range. Protection always wins, over
   any evidence and over the allow-list. Protected:
   - 24 built-in ranges:
     - IPv4: 0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12, 192.0.0/24, 192.0.2/24,
       192.168/16, 198.51.100/24, 203.0.113/24, 224/4, 240/4;
     - IPv6: ::, ::1, 64:ff9b::/96, 64:ff9b:1::/48, 100::/64, 2001:db8::/32, 3fff::/20,
       fc00::/7, fe80::/10, fec0::/10, ff00::/8;
   - operator `own_ranges` and `own_domains`;
   - special-use names (`localhost`, `local`, `internal`, `corp`, `home`, `lan`, `arpa`, `test`,
     `example`, `invalid`, `example.com/net/org`…), including **parents** of a protected name;
   - URL hosts are checked the same way, after normalisation (case, trailing dot);
   - digests of empty input.
4. **`allow_listed`**: research scanners, CDNs, shared egress, operator. Matchers:
   - network (by overlap);
   - domain (the name, its subdomains and its parents);
   - hash;
   - fingerprint.
5. **`public_suffix`**: with `public_suffix` configured, a domain that is itself a public
   suffix in the operator's list (a registry-level name such as a country second level or a
   shared hosting suffix). The list's digest is folded into `policy_sha256`.
6. **`kind_not_accepted`**.
7. **`no_justification`**: no session reference.
8. **`invalid_evidence`**: malformed session id, or an observation further in the future than
   the clock skew allows.
9. **`source_class_excluded`**: own tooling is always excluded; research scanners are excluded
   from blocking feeds; plus operator exclusions.
10. **`below_confidence`**.
11. **`invalid_times`**: first sighting after the last, last sighting in the future, or expiry
    not after the first sighting.
12. **`missing_expiry`**: expiry is mandatory.
13. **`expired`**: `expires <= now`, with `now` from `Env`. Exactly-now is expired; now + 1 ms is
    accepted.
14. **`network_too_broad`**: shorter than `min_prefix_v4` / `min_prefix_v6`.
15. **`insufficient_evidence`**, blocking feeds only. The candidate needs `min_blocking_stage`
    (at least `trigger`, enforced by `validate`) or, when `honey_credential_qualifies`, a
    honey-credential use. Probes never qualify, however many there are.
16. **`cap_exceeded`**: per-kind caps, then the feed cap. Priority order:
    1. higher confidence;
    2. further exploit stage;
    3. honey-credential use;
    4. more sessions;
    5. more recent last sighting;
    6. canonical value.

After the checks:

- **Merging.** Duplicates merge by canonical key.
- **Aggregation into networks** happens only when `aggregation` is set and enough members fall
  in one prefix. It never happens across a protected or allow-listed range. An aggregate takes
  its weakest member's confidence.
- **Expiry clamp.** Expiries are clamped to `now + max_ttl_secs`, with a warning.
- **Ordering.** Entries are sorted canonically, so output is the same whatever the input order.
- **Audit.** `policy_sha256` records which policy produced the feed.

## Escaping by format

| Format | Rule |
|---|---|
| CSV | Every text cell is quoted, quotes doubled. A leading `'` guards `= + - @ TAB CR` and their full-width forms. Dangerous characters are made visible. Explicit `…[truncated]`, with the guard counted in the limit |
| Plain lists | Canonical, printable-ASCII values only. Lines that would start with the comment prefix are skipped. Entries are never cut, only skipped, and reported in `Rendered::skipped` |
| JSON / JSON lines | Always through serde, then `json_line_safe` escapes U+2028/2029, bidi controls and BOM as `\uXXXX` |
| STIX patterns | `'` and `\` escaped in string literals; `pattern_well_formed` checks the result |
| Syslog | Header fields are printable ASCII or `-`. SD-PARAM values escape `\ " ]`. The message has no raw controls. Octet counting means one frame per item whatever the content. SD values are capped so the whole message fits `max_message_bytes` |
| CEF | Header escapes `\ |`; extension values escape `\ =` and write CR/LF as `\r`/`\n` |
| Chat | Markdown escapes metacharacters. Slack-style escapes `& < >`. HTML escapes `& < > " '`. All three break `@mentions` with U+200B. Messages are truncated explicitly |
| Defanging | `hxxp`, `[.]`, `[:]` in CSV when `defang` is set, and in the `defang` template filter |

Templates read data paths and `secret.<name>`. Secrets come from the render context's secret
map only, never from the document. Filters: `default`, `truncate`, `upper`, `lower`, `defang`,
`json`, `join`, `first`, `len`. Source, placeholder, value and output sizes are limited.

## Destination safety

- **Destinations come from configuration only.**
  - URL checks: scheme allow-list (`https` by default), no credentials in the URL, no fragment,
    optional pinned hosts (`*.suffix` allowed).
  - `no_proxy` is set.
  - Redirects are refused by default. Same-host redirects (same scheme, host and port, at most
    3) can be enabled per destination. Cross-host redirects are always refused.
- **Secret URLs.** Webhook, intake, chat and paging configurations accept `url_secret`: the
  secret's value replaces `{secret}` in `url` (the placeholder must come after the host), or,
  when `url` has no placeholder, is the whole URL, which must keep `url`'s scheme, host and
  port. The host stays in reviewable configuration and is validated and pinned when the sink
  is built; the resolved URL is validated again at each delivery and redacted from errors.
- **Secrets** come through `SecretResolver`.
  - `SecretString` is zeroized on drop and prints `<redacted>`.
  - Secret header values are marked sensitive.
  - Error details are passed through a `Redactor`.
  - `ConfigUrl` and `DestinationUrl` print only `scheme://host:port/[redacted]`.
- **Addresses of destinations named at run time** (`EgressPolicy`). Special-purpose blocks are
  refused; `allow` opens one, `deny` refuses whatever `allow` says. An IPv6 address that
  carries an IPv4 one (NAT64, 6to4, Teredo, IPv4-compatible) needs both to be permitted, and an
  IPv4-mapped address is judged as the IPv4 one. `GuardedHttps::refuses_literal` says while a
  destination is configured that an address written in it (or `localhost`) would be refused; a
  name is judged only when it is resolved, at each delivery.
- **Opsec filter** (`OpsecPolicy`). It runs in `DeliveryEngine::submit` before anything is
  queued. It removes or replaces decoy internals (`strict_default`: `rshoney.decoy/response/
  capture/sensor`, `destination.*`, `observer`, `host`, `agent`), scrubs sensor addresses and
  operator-declared sensitive strings anywhere (values and keys), applies an optional
  per-destination field allow-list, and limits depth.
- **Spellings** (`spellings`). Names are found whatever their case, and addresses also in these
  forms: escaped (`%2E`, `%u002E`, `\x2e`, `\u002e`, `&#46;`, `&period;`, a backslash before
  punctuation), as UTF-16LE text whose NULs are kept or escaped, defanged (`[.]`, `(.)`, `{.}`,
  `[dot]`, `[:]`, `hxxp[://]`), in full-width characters or with ideographic dots, with soft
  hyphens, zero-width spaces or joiners in between, as `inet_aton` reads them (octal,
  hexadecimal, one integer, fewer parts), with `-` or `_` between the octets in either order,
  with commas as FTP
  writes address and port, as `in-addr.arpa`, `ip6.arpa` or `.ipv6-literal.net` names, and
  every spelling of an IPv6 address, with a port after it or not. An escape right before an
  address does not hide it. A network written with its length (`/24` to `/31`, `/64` to `/127`)
  is replaced when it holds a protected address, and so is a range (`a.b.c.1-20`, address
  to address, the octet ranges and wildcards of `nmap`, IPv6 ranges). Escaping is undone at
  most `MAX_DECODE_PASSES` (3) times. Names are also found as punycode (`xn--`) and with the
  capitals of other alphabets, and a value cut by a line break, or by blanks next to a
  separator, is read joined.
- **Encoded text.** Base64 (the NTLM and SPNEGO messages and Basic credentials of HTTP headers
  and mail logins; standard or URL alphabet, padded or not, broken into lines or not),
  hexadecimal text (digits together, or bytes a blank or a colon apart) and gzip bodies are
  decoded, up to `MAX_ENCODING_DEPTH` (3) of these one inside another, and read the same way.
  A gzip body is read where its bytes stand as characters, percent-encoded, or in backslash
  escapes (`\x1f`, `\u001f`, `\u{1f}` to start with; after that also `\n`, `\r`, `\t`, `\b`,
  `\f`, `\v`, `\a`, `\e`, `\0`, quotes, `\/` and `\\`), in any mix with characters that are
  themselves. Tested with what Python 3.13.18 wrote (`repr` of bytes, `json.dumps` with and
  without `ensure_ascii`, `urllib.parse.quote` and `quote_plus`; captured, see
  `tests/fixtures/captured-python-3.13.18/`) and with Rust's `escape_ascii`, `{:?}` of a text
  and `serde_json`. Octal escapes (`\037`), arrays of numbers (`[31, 139, 8]`) and character
  references are not read as gzip.
  Every such place a gzip member starts is tried, also after bytes that only look like a start and
  inside other decoded bytes (a member after other text, members one after another or one
  inside another), and the bytes around a member are read as well. They are read with
  UTF-16 in either byte order included (text in the Latin, Greek, Cyrillic, Armenian, Hebrew
  and Arabic scripts). A finding replaces the whole encoded run, or, in a run where an NTLM
  message starts later on, the part from the message on. A run of either with nothing protected inside is left as it is.
  Decoded bytes are read stretch by stretch, so a name with accents keeps them whatever bytes
  that are no text stand around it.
  An NTLM message is also read from where its marker stands inside a run, once for each of the
  four alignments, so the work grows with the length of the text and not with the number of
  markers in it.
- **Bounds of the reader.** One text gives at most `MAX_DERIVED_BYTES` (8 MiB) of further
  readings, what its gzip members expand to included, and a gzip body at most `MAX_INFLATED`
  (1 MiB). A member written among characters is read for that many compressed bytes and 1 KiB
  more; one that goes on past them is unread. Trying a member costs 1 KiB of the budget and
  what it reads of the text, so a text made of false starts runs out of it. What is past a
  bound is reported as unread
  (`Readings::unread`), and the opsec filter replaces it rather than let it pass, as it does
  when the budget is used up with work left. `Reading::all`, for a caller that cannot be told
  what was left out, has 64 more bytes of budget for each byte of the text. A punycode label
  longer than 63 bytes is not decoded.
- **Bounds of a document** (`OpsecFilter::apply`), so that its time stays in proportion to its
  size whatever its values expand to. Each string and key has 4 KiB and 32 bytes of further
  readings for each of its bytes of its own, and may take more from
  `MAX_DOCUMENT_DERIVED_BYTES` (32 MiB) for the whole document, up to the 8 MiB of one text.
  Each joined text has 4 KiB and 16 bytes for each of its bytes, takes more from
  `MAX_JOINED_DERIVED_BYTES` (8 MiB), and no more than 64 KiB in all. A string that needs
  more than is left is replaced; values read before it, and later values that stay within
  their own share, are kept. `Reading::read_bounded` gives the same accounting to a caller
  with a document of its own.
- **Values cut between fields.** The filter also joins the strings and numbers of one object
  or array, with nothing or a dot between, and replaces the parts of a protected value:
  - addresses of sensor hosts and of networks of `/24` (IPv6 `/64`) or longer, written as
    addresses usually are, from any two values (up to 24; beyond, neighbours) or a run of up
    to 8 neighbouring values;
  - names of at least `MIN_JOINED_NAME` (8) bytes, from neighbouring text values only, never
    from numbers or dates;
  - an encoded value cut in two, when the run across the cut looks like base64 (10
    characters, both cases) or hexadecimal text (14 digits).

  Two values that are each a number with one dot are read as the halves of an address only
  when both are texts and the address is a sensor host itself: `10.0` beside `0.94` is a
  score beside a ratio far more often than an address of `10.0.0.0/24`. So `"198.51"` beside
  `"100.10"` is found for a sensor host `198.51.100.10`, and not for a protected `/24`.

  A joined text is read in every way only where something in it can write a value otherwise:
  an escape, a defanged or non-ASCII character, punycode, a line break, or a blank beside a
  separator. Else only a run of base64 or hexadecimal text standing across a cut is read in
  every way, and else the text is only looked at as it is written.

  What a bound leaves unread of a join is replaced. The text is first read with no gzip
  member expanded; if that reading is not complete, every piece of the join is replaced.
  Then it is read with the members; if one cannot be read to its end, the value it starts in
  is replaced (without its start a member is nothing), and one that starts in the last value
  is left to that value's own reading. So a short value that expands past 64 KiB can be
  replaced for standing before others, although it was read to its end by itself.

  Each object or array may join 512 bytes for each byte of its values whatever the rest of
  the document has used, which covers a few values however they are written, and takes more
  from `MAX_JOINED_BYTES` (32 MiB) for the document; a joined text that is read in every way
  counts eight times its length. Past that, an object or array whose values were not all
  looked at has them all replaced. The trade-off: a shorter name (`web1`, `db1`), a name cut
  between values that are not neighbours or with a number or date, and an address of a wide
  sensor network cut into values are not found, and only the 96 bytes on either side of a cut
  are looked at, so a gzip body whose start lies further back is not put together again. A
  short name is made by chance of a word and a number or time (`web` and `1433`), and a wide
  network holds what any few small numbers spell.
- **Wide networks.** An address with fewer than four numbers, one integer, 32 hexadecimal
  digits and octets in reverse order are also how versions, sizes, digests and other hosts are
  written. They count for a protected host and for a network of `/24` or longer (`/64` in
  IPv6); with `10.0.0.0/8` protected, `Windows NT 10.0` stays as it is. Declare decoys as hosts
  or narrow networks to have those forms replaced too.
- Tests of both: the unit tests in `opsec`, `tests/written_gzip.rs` (gzip bodies as real
  writers escape them), `tests/spelling_bounds.rs` and `tests/opsec_joins.rs`, and the property
  tests of the API's `modules::sharing::opsec`, which spell protected values these ways at
  random. The property `a_small_budget_passes_nothing_a_full_one_replaces` (in `opsec`) sets
  the bounds of a string and of a document anywhere from nothing to their own, on values made
  of protected ones cut across fields, gzip members and ordinary text, and requires every
  value the full bounds change to be changed under the smaller ones too.

## Delivery semantics

- **Delivery guarantee.**
  - At least once: a batch keeps its id across retries, and the id is the idempotency key.
  - Intake, chat, paging and syslog skip requests an earlier attempt already got through.
  - The file sink treats an existing file for the batch as delivered.
- **Retry.**
  - Exponential backoff with jitter drawn from `Env`.
  - Never earlier than `Retry-After` (seconds or HTTP-date), capped by `max_retry_after_ms`.
  - Permanent errors (4xx except 408/425/429, refused redirects, local errors) and exhausted
    retries go to the `DeadLetterStore`.
- **Circuit breaker.** Opens after N consecutive transient failures, goes half-open after
  `open_for_ms` (one probe), and closes on success.
- **Rate limit and queue.** A token bucket per destination, and a bounded queue: a full queue
  dead-letters with `QueueFull`.
- **Audit.** Every attempt becomes a `DeliveryRecord` in the `DeliveryLog`.
- **The outbox's bounds** (`delivery::outbox`). At most `max_waiting` entries wait for one
  destination; beyond that the oldest become dead letters (`QueueFull`), so a receiver that is
  down cannot take the whole queue. An entry being sent is left to its sender. Events in
  `urgent_events` are sent first, given up only when nothing else waits for their destination,
  and their dead letters are the last to be trimmed; entries queued with `.urgent(true)` come
  next, before all others. Over all destinations at most `max_waiting_total` entries wait:
  beyond that, the destinations with most waiting give up their oldest. A store that says what
  it holds in all (`OutboxStore::capacity`) and is full gives up an entry of lower rank for an
  urgent one. A dead letter of an urgent entry that is dropped is logged as an error.
- **Dead letters** are stored before the log says so (`LaneEvent::DeadLettered` comes before
  its `Attempt`), so a crash between the two loses neither the letter nor the work. A store
  holds an item once per destination: a batch sent again after a restart and given up again
  replaces what was there. `requeue_dead_letters` leaves alone what it cannot queue.
- **Crashes.** `FileDeliveryLog` and `FileDeadLetters` repair an unfinished last line when they
  open: a complete record is terminated, a partial one is cut off and logged (size only). The
  line format is unchanged. One process writes a directory.
- **Shutdown.** `shutdown(grace)` flushes without lingering and dead-letters what remains at
  the deadline.
- **Determinism.** Lane timelines are deterministic under `TestEnv` (tested).

## Verified against a real system, and not

Verified against a local mock only:

- HTTP: axum on port 0;
- syslog: a TCP listener, a TLS listener with an rcgen certificate, and a fake RELP
  collector that stops answering, refuses or drops the connection;
- file sink: a temporary directory.

Checked against real software:

- RELP against rsyslog 8.2504.0 with `imrelp` (Debian trixie, `tests/relp/Dockerfile`),
  plain and over TLS with client and server certificates, through a restart between two
  batches and one in the middle of a batch of 20000 messages (`tests/relp_rsyslog.rs`,
  `SKIPPED` without the image);
- **TAXII, against the OASIS client and reference server.** `tests/taxii_conformance.rs`
  drives this server and medallion 3.0.0 with taxii2-client 2.3.0 through the same
  additions, version filters, pages, manifests, versions, deletions and permission cases,
  and compares what the client saw. The image is built by `tests/taxii/build.sh`; without it
  the test prints `SKIPPED`. The differences are listed in the test, each with the clause of
  TAXII 2.1 it follows: an exact duplicate is not a failure (§5.4); the versions resource is
  in the order versions were added (§3.5); a deleted version or object answers 404, as does a
  version the object never had, and a `DELETE` without `match[version]` removes every version
  (§5.7).

Nothing else has been checked against a real product. In particular, these are
**assumptions**:

- **MISP.** The default attribute map (address/network → `ip-src`, fingerprint → `text` with
  `to_ids=false`, hashes → `Payload delivery`) and the event layout are written from general
  knowledge.
- **Paging.** `PagingConfig::generic_body()` is a neutral example, not any vendor's schema.
- **Webhook signing.** `X-RSH-*` headers, HMAC-SHA256 over `"{timestamp}.{body}"`. This is
  RSHoney's own convention.
- **Package signatures.** `manifest.sig` (Ed25519 over a domain-separated manifest) is
  RSHoney's own convention, not a standard signature container.
- **Public-suffix matching** follows the publisher's documented algorithm (exceptions,
  wildcards, implicit `*`); it has not been run against the published list.
- **STIX.**
  - Client fingerprints use the custom `x-rshoney-client-fingerprint` object path in patterns
    (no standard SCO exists).
  - Networks use `ISSUBSET` on `ipv4-addr` / `ipv6-addr`.
  - `validate_bundle` is a structural check, not the OASIS validator.
- **Plain lists.** `PlainListDescriptor::generic()` is not any firewall's documented format. No
  vendor limits are hard-coded: put them in descriptors captured from the product.
- **Syslog.** No UTF-8 BOM before the message (RFC 5424 says SHOULD; many collectors mishandle
  it). Facility 16 (local0) is the default.
- **Golden files.** The files in `tests/fixtures/illustrative-*` start with
  `UNVERIFIED — not captured from a reference system`. Regenerate them with
  `RSH_PUBLISH_BLESS=1 cargo test --test formats`.

## Known gaps

- **Syslog over TCP/TLS has no application acknowledgement.** A connection the collector
  closed between two batches is noticed before writing, but bytes in flight when a connection
  breaks can still be lost: these transports are not strictly at-least-once. Use the `relp` or
  `relp_tls` transport where every alert has to arrive. RELP is at least once: a message
  whose answer was lost is sent again. `relp_tls` presents a client certificate when
  `identity: { certificate_file, key_file }` is set, which rsyslog's `imrelp` asks for unless
  it is set up not to; `tls` has no client certificate. RELP compression is not offered.
- **TLS provider.** rustls uses the `ring` provider, which has no post-quantum key exchange
  (its constructor is deprecated in rustls 0.23.48; used with `#[allow(deprecated)]`, as in
  sibling crates). Switching to `aws-lc-rs` would bring hybrid key exchange.
- **Domain policy.** No public-suffix list is embedded: without an operator file
  (`public_suffix`), `min_domain_labels` (default 2) is the only guard against publishing a
  registry-level domain. A followed file is looked at (time, size, identity) at each
  compilation; a change that keeps all three would be missed. The list is fetched by the
  operator (cron, a timer): nothing here opens a connection for it.
- **TAXII.** Writes are processed synchronously (statuses are always `complete`), and STIX
  2.1 is the only version stored. Deletion needs a store that implements
  `TaxiiWriteStore::delete_objects` (the in-memory one does) and an HTTP layer that routes
  `DELETE` and the `versions/` path. `TokenAuth` covers Bearer and Basic only; rate limiting
  of writers belongs to the HTTP layer. Pagination uses an opaque keyset cursor (`next`).
- **Packages.** Signing key management (rotation, revocation, distribution of trusted public
  keys) is the caller's; there is no trusted timestamp on signatures.
- **Persistence.** `FileDeadLetters` and `FileDeliveryLog` write synchronously on the delivery
  path (small appends, optional sync per record; without `sync`, a power loss can lose or
  reorder the last writes). `tests/crash.rs` kills a process that is writing both (SIGKILL,
  five times at different points, with rotation and compaction going on) and reads the files
  back; power loss is not simulated. The engine's queues are in memory: queued and re-queued
  items do not survive a crash (use `delivery::outbox` for that). A database-backed store for
  many nodes belongs to the integration crate.
- **The spelling reader** does not undo compression other than gzip, an encoding nested more
  than three deep, or encodings not listed above (base32, quoted-printable, octal escapes,
  ROT13, encryption), nor UTF-16 text of other scripts (CJK among them) that the encoded bytes
  hold.
  It does not join a value cut between different objects, or at a blank with no separator
  beside it, and does not know an abbreviation of a name or a part of it (see "Values cut
  between fields" for what the filter leaves to stay out of ordinary documents).
- **Also not read by the filter.** Object keys are not joined with values or with each other;
  a run of three or more values is joined up to 256 bytes together; base64 shorter than 8
  characters and hexadecimal text shorter than 6 are not decoded; a number longer than 128
  characters and a character reference longer than 10 are not read as such; a continued line
  is joined over at most 8 characters of indent; names and sensitive strings shorter than 3
  bytes are ignored. `Reading::all` cannot say what it left out (the filter does not use it).
- **Lists and ranges not read**: hexadecimal text wrapped in lines (`xxd -p`, `hexdump -C`),
  "`A` to `B`" and ranges with an en dash, the comma lists of `nmap`, an address with its
  netmask.
- **Accented names escaped** (`b%C3%BCcher-shop.example`, `b\u00fccher-shop.example`) are not
  found.
- **A protected private `/24` and ordinary numbers.** Small numbers and versions side by side
  can be taken for its addresses: with `10.0.0.0/24` protected,
  `{"cvss": 10.0, "kev": 0, "sessions": 14}` and `{"version": "10.0.0", "severity": 7}` lose
  their values.
- **Gzip bodies escaped twice** (JSON inside JSON) are not all found: of 400 bodies of 5 to
  80 words, 55 passed as `json.dumps(json.dumps(x, ensure_ascii=False), ensure_ascii=False)`
  writes them, 1 with `ensure_ascii` and 1 as `json.dumps(repr(bytes))`.
- **Long encoded text** with nothing protected in it is replaced whole once reading it passes
  the bounds of one string: base64 of prose was kept at 700 kB and replaced at 1 MB,
  hexadecimal text of it kept at 400 kB and replaced at 700 kB; of binary content both were
  kept at 150 kB and replaced at 250 kB.
- **Cost of the filter on ordinary documents** is far above that of plain string matching. On
  a loaded 4-core machine, optimised, one event with 16 browser headers took 8 ms of CPU and
  100 such requests (83 kB) 0.8 s, some 10 ms for each kB (`cargo test --release --test
  opsec_joins ordinary_requests_cost -- --nocapture` prints the figures). A document made to be
  costly takes about ten times as long, up to some 0.15 s of CPU for each kB (seen in review);
  the cost stays about linear in its size. `submit()` filters on the calling task, once for
  each destination: call it from a blocking thread for large documents.
- **Disclosure packages**: the reference and the actor are written to `manifest.json` and
  `custody.json` without the filter, so they must not hold a protected name or address.
- **Two more spellings not found**: an IPv6 address broken by a line, behind a digit, a full
  stop and a blank; and a name with a raw control character or a direction mark (U+0001,
  U+007F, U+202E) inside it.
- **Tests**: no fixed test covers a join of three or more values that gives out.
- **Engine time.** The engine waits on tokio time while lanes read `Env::monotonic`, because
  `rsh_base::Env` has no async sleep. Under a manual `TestEnv` clock, drive `Lane` directly.
