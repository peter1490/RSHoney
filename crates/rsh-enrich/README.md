# rsh-enrich

Context for every source address (plan [06 §3](../../docs/06-data-pipeline-and-intelligence.md),
Enrich stage): network, geography, kind of infrastructure, and what is already known about
it — quickly, cheaply, and without leaking what the decoys see.

Standalone library. Input: an IP address and optionally a reverse-DNS name the caller
already has. Output: a serde-serialisable `SourceContext`.

## Public API sketch

```rust
let enricher = Enricher::builder(config, env)      // EnrichConfig (serde), Arc<dyn rsh_base::Env>
    .load_configured()?                             // open mmdb files, read list files, build HTTP providers
    .resolver(Arc::new(SystemResolver::with_nameservers(&[ns], timeout)?))  // optional
    .provider(Arc::new(my_provider), policy)        // optional, any `impl Provider`
    .cache_store(Arc::new(redis_store))             // optional `impl CacheStore`
    .build()?;

let ctx: SourceContext = enricher.enrich_fast(ip, rdns_hint);           // no I/O, never blocks
let ctx: SourceContext = enricher.enrich_full(ip, rdns_hint).await;     // + rDNS and providers, default deadline
let ctx = enricher.enrich_full_within(ip, rdns_hint, deadline).await;
enricher.prefetch(ip, rdns_hint);                    // warm caches in the background
enricher.provider_permission(ip)?;                   // would this address be sent to providers?
enricher.replace_lists(ListEngine::build(lists)?);   // after a list refresh
enricher.spawn_database_reloader();                  // hot reload of .mmdb files
enricher.provider_health();                          // breaker state, quota, counters

// Provider requests skipped by a rate limit or a quota are queued (provider_retry config).
enricher.spawn_provider_retry();                     // or retry_provider_requests().await
enricher.provider_retry_stats();  enricher.pending_provider_retries();

// Scheduled list refresh: the caller supplies the fetcher, the crate opens no connection.
impl ListFetcher for MyFetcher { fn fetch<'a>(&'a self, r: &'a FetchRequest)
    -> BoxFuture<'a, Result<FetchResponse, FetchError>> { … } }
enricher.spawn_list_refresher(Arc::new(MyFetcher));  // or refresh_lists(&fetcher).await -> Vec<RefreshReport>
let saved = enricher.list_refresh_states();  enricher.restore_list_refresh_states(saved);

// Allow-list ASN entries expanded through an ASN database.
let asns = AsnPrefixes::from_mmdb(&asn_db, None, asndb::DEFAULT_MAX_PREFIXES)?;  // or parse_table(text, ..)
let report = listfmt::overlaps_with_asns(&engine, &candidates, &block_exempt_classes(), 10, &asns);
```

Building blocks, usable on their own:

| Module | What |
|---|---|
| `prefix` | `PrefixTable<V>`: immutable longest-prefix match for IPv4 and IPv6 (sorted disjoint intervals + parent chain; binary search). `longest_match`, `matches`, `covering`, `within`. IPv4-mapped IPv6 folded into IPv4. |
| `lists` | `NetList` (name, source, class, freshness, label, reason; prefixes and ASNs), `ListEngine` (all lists an address or ASN is on, most specific prefix per list). |
| `listfmt` | `parse_list` (one entry per line: prefix, address, `a-b` range, `AS64500`; `#`, `;`, `//` comments; bounded; or `ListFormat::TorExitAddresses` / `ListFormat::Csv(CsvFormat { column, delimiter, header, bare_asn })`), `aggregate`/`merge` (dedupe, merge adjacent), `overlaps` (block candidates vs allow-list or every block-exempt class), `overlaps_with_asns` (ASN entries expanded through an `AsnPrefixes`), `load_list` (file, size-bounded, mtime as freshness). |
| `asndb` | `AsnPrefixes`: prefixes per ASN, from an ASN `.mmdb` (`MmdbDatabase::for_each_asn_network`), a prefix-to-AS text table (`pfx2as` tab layout or `prefix asn`), or pairs. |
| `refresh` | `ListFetcher` trait (caller-supplied), `RefreshSpec` (in `ListSource::refresh`), `ListRefresher` (schedule with `Env` jitter, validators, `min_entries` / `max_shrink_percent` acceptance, atomic persist), `RefreshReport`, `RefreshState`. |
| `retry` | `RetryConfig`, `RetryStats`: bounded queue of provider requests skipped by rate limit or quota. |
| `mmdb` | `MmdbDatabase`: MaxMind-format reader with field paths (`/country/iso_code`) for geography, ASN and class flags; `reload_if_changed`, `spawn_watcher`. |
| `rdns` | `Resolver` trait, `MockResolver`, `resolve` (PTR + forward confirmation, sanitised names), `NameRule`/`NameRuleSet` (regex rules over names, as data). |
| `rdns_system` | `SystemResolver` (hickory, pure Rust): system configuration or explicit name servers. Feature `system-resolver`. |
| `provider` | `Provider` trait, `ProviderFacts`, `ProviderPolicy` (off by default; rate, burst, daily quota, timeout, breaker, TTLs), `MockProvider`, `PrivacyConfig`. |
| `provider::http` | `HttpJsonProvider` driven by `HttpProviderConfig` + `FieldMapping` (JSON pointers). Feature `http-provider`. |
| `cache` | `TtlCache` (LRU + TTL on `Env` time), `CacheStore` trait, `MemoryCacheStore`, `Coalescer`. |
| `special` | IANA special-purpose (non-public) ranges. |

## SourceContext

`ip`, `enriched_at`, `depth` (`fast`/`full`), `geo` (country ISO and name, region ISO and
name, city, latitude, longitude, accuracy radius), `network` (ASN, organisation, database
prefix), `classes` (hosting, residential, mobile, vpn, proxy, tor, cdn, shared_egress,
research_scanner, own_network, own_tooling, internal) with `class_evidence` (source, age,
matched prefix/rule/tag), `reverse_dns` (name, forward_confirmed, other and rejected names,
status, from_hint), `provider_facts` (classification, tags, first/last seen, confidence,
reference, asserted classes — with provenance and age), `provider_status` (found, not found,
skipped and why, failed, pending, not fetched), `list_hits`, `allow_list` (list, reason,
source, freshness), and `provenance`: field path → {source kind and name, as_of, age_secs}.

`is_allow_listed()` and `is_block_exempt()` implement the blocking-feed guard rail of plan
06 §9 (allow-list, research scanner, CDN, shared egress, own network, own tooling, internal).

## Configuration reference (`EnrichConfig`, YAML or JSON)

```yaml
databases:
  - name: geo-city
    path: /var/lib/rshoney/city.mmdb
    geo: {}                       # GeoIP2 City layout by default; override any path, null disables
  - name: geo-asn
    path: /var/lib/rshoney/asn.mmdb
    asn: {}                       # GeoLite2 ASN layout by default
    classes:                      # optional: class flags from record fields
      - { path: /connection_type, equals: Cellular, class: mobile }
database_reload_secs: 300
lists:
  - name: tor-exits
    source: "https://…"
    class: tor
    path: /var/lib/rshoney/lists/tor.txt
    format: tor_exit_addresses    # `ExitAddress <ip> …` lines
    refresh:                      # optional; needs spawn_list_refresher with a ListFetcher
      location: "https://…"       # handed to the fetcher as is
      every_secs: 3600
      retry_secs: 300
      jitter_percent: 10
      min_entries: 100            # refuse a near-empty fetch
      max_shrink_percent: 50      # refuse a sudden collapse
      persist: true               # write accepted content back to `path`
  - name: hosting-csv
    source: "vendor export"
    class: hosting
    path: /var/lib/rshoney/lists/hosting.csv
    format: { csv: { column: 2, delimiter: ",", header: true, bare_asn: false } }
  - { name: allow-partners, source: "SOC", class: allow, reason: "partner monitoring", path: … }
  - { name: our-scanners, source: "ASM team", class: own_tooling, path: … }
list_limits: { max_line_len: 4096, max_entries: 20000000, max_issues: 100, max_prefixes_per_range: 256 }
name_rules:
  - { name: research-x, pattern: '^scan-\d+\.research\.example$', class: research_scanner }  # require_forward_confirmed: true by default
rdns: { enabled: true, query_timeout_ms: 2000, max_concurrent: 64, positive_ttl_secs: 21600, negative_ttl_secs: 3600, error_ttl_secs: 300, max_names: 4 }
providers:
  enabled: false                  # master switch
  never_send_classes: [own_network, own_tooling, internal]
  never_send: []                  # extra prefixes
  send_non_public: false
  deadline_ms: 1500
  http:
    - name: rep
      url_template: "https://rep.example/v1/ip/{ip}"
      method: GET                 # or POST with body_template containing {ip}
      auth: { header: Key, value_env: REP_API_KEY }
      not_found_status: [404]
      max_response_bytes: 1048576
      proxy: null                 # explicit egress proxy; the system proxy is never used
      mapping:
        found: /data
        classification: /data/verdict
        classification_values: { bad: malicious }
        tags: /data/tags
        first_seen: /data/first_seen
        last_seen: /data/last_seen
        confidence: /data/score
        confidence_scale: 100
        reference: /data/link
        tag_classes: { tor: tor, vpn: vpn }
        flag_classes: { /data/is_proxy: proxy }
      policy: { enabled: true, timeout_ms: 3000, rate_per_sec: 1, burst: 5, daily_quota: 1000,
                breaker_failures: 5, breaker_cooldown_secs: 300, ttl_secs: 86400, negative_ttl_secs: 21600 }
cache: { provider_capacity: 200000, rdns_capacity: 200000 }
provider_retry: { enabled: true, capacity: 10000, max_attempts: 5, min_delay_ms: 1000,
                  max_age_secs: 172800, batch: 100, interval_ms: 1000 }
privacy:
  forbidden_terms: ["<organisation name>", "<org domain>", "dcy_", "ses_"]
```

## Safety properties (and where they are tested)

- **Nothing but the address leaves.** `Provider::lookup` receives only an `IpAddr`. The HTTP
  provider sends the templated URL, `Host`, `Accept`, the auth header and (POST) a templated
  body; no `User-Agent`, cookies, referrer, redirects or implicit system proxy. Configured
  text that is sent is checked against `privacy.forbidden_terms` at construction.
  `tests/http_provider.rs::outgoing_request_contains_nothing_but_the_address` strips the
  fixed configuration from the captured raw request and asserts only the address remains.
- **Own ranges never sent.** Addresses on lists of `never_send_classes`, in `never_send`, or
  in non-public ranges are skipped before any provider or external-cache lookup
  (`tests/enricher.rs::own_ranges_and_non_public_addresses_never_reach_providers`).
- **Off by default.** Master switch and per-provider `enabled` both default to false.
- **Never blocks.** `enrich_fast` does no I/O. `enrich_full` waits at most its deadline;
  late lookups keep running in their own task and fill the cache (`Pending` status).
- **One lookup per burst.** Provider and rDNS lookups are coalesced per key.
- **Spoofed PTR names do not classify.** Name rules need forward confirmation by default.
- **Hostile input.** No `unwrap`/`expect` or unchecked arithmetic on input-derived values in
  library code; bounded names, tags, responses, list lines and entries; property tests feed
  arbitrary text and bytes to the list parser, name sanitiser, field-path parser and
  provider mapping, and check the prefix table against a naive model.

## Verified against a real system vs assumed

Nothing here has been checked against live data; all tests use generated databases, a mock
resolver, mock providers and a local HTTP server.

- MaxMind DB: tests build databases with a minimal writer written from the published format
  specification (`tests/common/mod.rs`) and read them with the `maxminddb` crate. The default
  field paths follow the documented GeoIP2/GeoLite2 City and ASN layouts but were not
  checked against a real GeoIP2 file. Vendor databases with other layouts need path overrides.
- `SystemResolver` (hickory) is compiled but not exercised by tests (no network in tests).
- The HTTP provider is tested over plain HTTP only; the TLS path (rustls + ring + platform
  verifier) is constructed in every test but no TLS handshake is exercised.
- No real reputation service mapping is shipped; mappings are configuration.
- The Tor exit list layout (`ExitAddress` keyword) and the RouteViews `pfx2as` layout are
  parsed as publicly documented, not from a captured file.

## Known gaps and follow-ups

- `prefetch`/`enrich_full` need a Tokio runtime (they spawn lookup tasks); so do the retry
  and list-refresh tasks.
- Reverse DNS sends a PTR query for the attacker's address through the configured
  resolver, which the attacker's DNS server sees. Point it at resolvers unrelated to the
  organisation (plan 07 §5.1) or disable it.
- The provider retry queue lives in memory: it does not survive a restart.
- `overlaps_with_asns` builds a prefix table of the listed ASNs at each call; an ASN unknown
  to the database is not reported (use `AsnPrefixes::missing`). `AsnPrefixes::from_mmdb`
  walks the whole file (blocking).
- A list refresh rebuilds the whole list snapshot from `ListEngine::to_lists`, which
  reports canonical, deduplicated prefixes (aggregation-equivalent to the source, not the
  original lines). CSV fields are read from one line: quoted fields spanning lines are not
  supported.
