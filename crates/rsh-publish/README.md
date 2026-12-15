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
| `taxii` | TAXII 2.1 read-only server as a pure `handle(cfg, store, request) -> response` function, with an in-memory store |
| `escape`, `template` | Per-format escapers; a small safe template language (`{{ path \| filter }}`) |
| `sink::{webhook, intake, syslog, chat, paging, file}` | One `Sink` trait. HTTP goes through reqwest with rustls only; syslog uses RFC 5424 with octet counting over TCP or TLS, and optional CEF |
| `delivery` | Sans-IO `Lane` per destination (bounded queue, batching, backoff with jitter, `Retry-After`, circuit breaker, token bucket) plus the `DeliveryEngine` tokio driver: dead letters, audit log, drain |
| `destination`, `secret`, `opsec` | URL validation and redirect policy; secrets through `SecretResolver`, redacted everywhere; opsec filter and per-destination field allow-list |
| `package` | Evidence and disclosure packages: deterministic ustar archive, SHA-256 manifest, custody record, verifier |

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

// Delivery
let engine = DeliveryEngine::start(vec![DestinationSpec { sink, opsec, policy, min_severity, kinds }],
                                   env, delivery_log, dead_letters);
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
5. **`kind_not_accepted`**.
6. **`no_justification`**: no session reference.
7. **`invalid_evidence`**: malformed session id, or an observation further in the future than
   the clock skew allows.
8. **`source_class_excluded`**: own tooling is always excluded; research scanners are excluded
   from blocking feeds; plus operator exclusions.
9. **`below_confidence`**.
10. **`invalid_times`**: first sighting after the last, last sighting in the future, or expiry
    not after the first sighting.
11. **`missing_expiry`**: expiry is mandatory.
12. **`expired`**: `expires <= now`, with `now` from `Env`. Exactly-now is expired; now + 1 ms is
    accepted.
13. **`network_too_broad`**: shorter than `min_prefix_v4` / `min_prefix_v6`.
14. **`insufficient_evidence`**, blocking feeds only. The candidate needs `min_blocking_stage`
    (at least `trigger`, enforced by `validate`) or, when `honey_credential_qualifies`, a
    honey-credential use. Probes never qualify, however many there are.
15. **`cap_exceeded`**: per-kind caps, then the feed cap. Priority order:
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
- **Secrets** come through `SecretResolver`.
  - `SecretString` is zeroized on drop and prints `<redacted>`.
  - Secret header values are marked sensitive.
  - Error details are passed through a `Redactor`.
  - `ConfigUrl` and `DestinationUrl` print only `scheme://host:port/[redacted]`.
- **Opsec filter** (`OpsecPolicy`). It runs in `DeliveryEngine::submit` before anything is
  queued. It removes or replaces decoy internals (`strict_default`: `rshoney.decoy/response/
  capture/sensor`, `destination.*`, `observer`, `host`, `agent`), scrubs sensor addresses and
  operator-declared sensitive strings anywhere (values and keys), applies an optional
  per-destination field allow-list, and limits depth.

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
- **Shutdown.** `shutdown(grace)` flushes without lingering and dead-letters what remains at
  the deadline.
- **Determinism.** Lane timelines are deterministic under `TestEnv` (tested).

## Verified against a real system, and not

Verified against a local mock only:

- HTTP: axum on port 0;
- syslog: a TCP listener, and a TLS listener with an rcgen certificate;
- file sink: a temporary directory.

Nothing has been checked against a real product. In particular, these are **assumptions**:

- **MISP.** The default attribute map (address/network → `ip-src`, fingerprint → `text` with
  `to_ids=false`, hashes → `Payload delivery`) and the event layout are written from general
  knowledge.
- **Paging.** `PagingConfig::generic_body()` is a neutral example, not any vendor's schema.
- **Webhook signing.** `X-RSH-*` headers, HMAC-SHA256 over `"{timestamp}.{body}"`. This is
  RSHoney's own convention.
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

- **URL-embedded credentials.** Chat webhook URL paths often contain a credential. They are
  redacted when printed, but must sit in the configuration: there is no `SecretRef` form for
  URLs yet.
- **Syslog over TCP/TLS has no application acknowledgement.** Bytes accepted by the kernel just
  before the peer drops the connection can be lost, so syslog is not strictly at-least-once.
- **TLS provider.** rustls uses the `ring` provider, which has no post-quantum key exchange
  (its constructor is deprecated in rustls 0.23.48; used with `#[allow(deprecated)]`, as in
  sibling crates). Switching to `aws-lc-rs` would bring hybrid key exchange.
- **Domain policy.** No public-suffix list: `min_domain_labels` (default 2) is the only guard
  against publishing a registry-level domain.
- **TAXII.** Read-only (no POST, no status endpoint). Pagination uses an opaque keyset cursor
  (`next`). There are no authentication hooks: the HTTP layer must authenticate.
- **Packages.** Integrity only (SHA-256 manifest inside the archive). Sign the package
  externally for authenticity.
- **Persistence.** `DeadLetterStore` and `DeliveryLog` have in-memory implementations only. A
  durable implementation belongs to the integration crate.
- **Engine time.** The engine waits on tokio time while lanes read `Env::monotonic`, because
  `rsh_base::Env` has no async sleep. Under a manual `TestEnv` clock, drive `Lane` directly.
