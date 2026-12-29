# Stage `publish` (rsh-publish)

Decides what the platform may tell the outside world,
records each decision, and delivers accepted publications through rsh-publish's delivery engine.

**Destinations come only from configuration.** Nothing in an event, a sample or a record can name
or alter one. With no `stages.publish` section, or no destination, the stage passes items through
unchanged and records nothing. In that case one `warn` log is written at registration.

## Consumes and emits

| | |
|---|---|
| Needs | nothing (it reads whatever records exist) |
| Runs after | `malware` (so after `alert` and everything before it) |
| Partition | `Single`: one lane holds the cursor, observations and rate windows |
| Sees carriers | yes (malware findings and their indicators, session records closed on ticks) |
| Consumes | `Indicator` and `Alert` records; `Session` records (observations, and the source address of closed sessions when `policy.session_addresses`); `Finding` records of `malware`/`malware_analysis` (verdicts); every event (observations, see below) |
| Emits | `DerivedRecord::Publication(PublicationRecord)`, stored, one per decision (rsh-store: an indicator row in the destination's feed when delivered, and a `publication` document) |

Decision records (keys are content keys, so a replay writes the same keys):

| Decision | Key | Body |
|---|---|---|
| accepted | `publication:pub-<24 hex>` | `decision`, `publication_id`, `destination`, `item`, then for an indicator `indicator {kind, value}`, `basis`, `tlp`, `confidence`, `sessions`, `expires_ms`, `feed_id`; for an alert `rule`, `severity`, `tlp`, `sessions` |
| refused | `publication:<hash>:refused` | `decision`, `reason`, `destination` (or `*` before any destination), `item`, `subject_sha256` (the value itself is never copied) |
| delivered | `publication:pub-…:delivered` (carrier) | `decision`, `publication_id`, `destination` |
| abandoned | `publication:pub-…:abandoned` (carrier) | same |

How the ids are built:

- For an indicator, the publication id is a hash of (destination, canonical indicator key,
  expiry).
- For an alert, it is a hash of (destination, the alert's dedup key); for a destination with a
  console route, of (destination, the record's key), so each notification has its own.

The id is also the delivery item's id: the webhook body's `publication_id` or `alert_id`. It
serves as the downstream idempotency key.

## Policy

### Global screen

The global screen runs first and applies to every destination. The first reason that applies
is recorded.

1. **Type.** The type must be one of:
   - address (`ipv4`, `ipv6`, `ip`, `address`) or `network` / `cidr`;
   - `url`, `domain`;
   - `md5`, `sha1`, `sha256`, `sha512`;
   - `ja3`, `ja3s`, `ja4`, `ja4h`, `hassh`.

   Anything else gives `kind_not_publishable`; an unparsable value gives `invalid`.
2. **Own estate** (`own_estate`):
   - the configured `own.networks` and `own.domains` (subdomains included);
   - decoy-side addresses learned from the destination of inbound events
     (`own.learn_decoy_addresses`). The source of an outbound event is the client that asked
     for the connection, and is not learned;
   - URL hosts inside either set.
3. **Deny list** (`deny_listed`): networks, domains, exact values and substrings
   (case-insensitive).
4. **Honeytokens** (`honeytoken`): the honeytoken scanner trips on the value. The scanner comes
   from an `Arc<rsh_honeytoken::Scanner>` in `Services`, or from `honeytokens.keyring_file` plus
   `kinds_file`.
5. **Internal identifiers** (`internal_identifier`), found anywhere in the value:
   - `own.identifiers`;
   - learned decoy, sensor, persona and profile names (`own.learn_identifiers`; at least 4
     characters).
6. **Observation rule.** A value is published only if a session *observed* it. Values a sample
   or an attacker merely mentioned are refused (`not_observed` and similar):

   | Type | Basis required |
   |---|---|
   | address | `attacker_source`: the inbound source of a session, over a transport not listed in `spoofable_transports` (default `udp`) |
   | file hash | `received_sample`: a decoy received those bytes. Also a malware verdict of at least `hash_min_verdict`. Until the verdict arrives the candidate waits (`awaiting`, bounded by `max_awaiting`). A verdict below the threshold gives `verdict_below_threshold`. A failed analysis gives `verdict_unavailable`. |
   | URL | `hosted_on_attacker_source`, or `served_sample`: a decoy fetched a sample from it that meets the verdict threshold |
   | domain | the host of such a URL |
   | fingerprint | `fingerprint_seen` in a session |
   | network | never (`not_observed`) |

7. **Session checks**, in this order:
   - `exposure_not_allowed`: the justifying sessions must be on decoys whose exposure class is
     in `indicator_exposures`. `internal` and `lab` cannot be configured.
   - `own_tooling`: the sessions must not come from our own estate.
   - `below_confidence`: the value's confidence is under `min_confidence`.
   - `aged_out`: lane time minus last sighting exceeds `max_age_secs`.
   - `expired`: the expiry is `min(record expiry, last sighting + default_ttl_secs)`, and that
     time has passed.

### Per-destination checks

These run in order for each destination:

1. **Item class**: the destination receives this class of item.
2. **TLP** (`tlp_exceeds`): the item's TLP is at most the destination's `max_tlp`. TLP is the
   most restrictive exposure among the sessions (`policy.tlp`). An alert with no known session
   takes `tlp.unknown` (default red).
3. **Feed guard rails** (indicators only; `feed_<code>` / `feed_dropped`): rsh-publish's
   `FeedCompiler` runs with the destination's `feed` policy, after the stage adds own networks,
   own domains and `policy.allow` to it. The checks include:
   - protected ranges, including documentation and benchmarking ranges and reserved suffixes;
   - shared infrastructure;
   - blocking-feed evidence requirements;
   - TTL caps.
4. **Severity** (alerts only; `below_severity`): `min_severity`.
5. **Cursor** (`already_published`). For indicators, the same destination and value is
   refused while an earlier publication has not expired. For alerts, the same dedup key is
   refused, or the same record key on a destination with a console route. A record a route does
   not address to a destination is refused there first (`not_routed`).

With a store, the console's known scanners and allow-list are added to every destination's
allow-list, and its routes apply (crate README, "The console's configuration and lists").
6. **Rate cap** (`rate_capped`): at most `rate.max_items` per `rate.window_secs` of lane time.
7. **Outbox bound** (`outbox_full`): at most `limits.max_outbox` pending publications.

### Before queueing

Alerts are scrubbed before they are queued:

- rule, title and reasons have own identifiers, learned names and deny-list substrings replaced
  (case-insensitive);
- any text a honeytoken trips on becomes `[redacted]`;
- the triggering event is attached only with `policy.alert_events`.

Every item then passes the destination's rsh-publish `OpsecPolicy`. Its `sensor_networks` and
`sensitive_strings` are extended with the own estate.

## Delivery: committed first, never blocking

```
accepted ─▶ staged ─(checkpoint holding the decision committed)─▶ committed ─▶ submit ─▶ in flight
                                                                                    │
                                    delivered ◀─ DeliveryLog ─┬─ Delivered          │
                     dead letter ─(resubmit_after_ms, ≤ max_resubmits)─▶ committed   │
                                    abandoned ◀─ beyond max_resubmits ──────────────┘
```

**Commit before send.** A publication is handed to rsh-publish only after a checkpoint that
contains the decision has committed. A crash before that commit replays the decision and does not
send twice.

**Never blocking.** `DeliveryEngine::submit` only enqueues into bounded lanes, with one engine
per destination. Engines are created lazily inside the runtime. While a destination is down,
publications move between the dead letters and the outbox. Both are bounded. `process` never
waits.

**Snapshot.** The snapshot is versioned and holds:

- the outbox (staged, committed and in flight);
- the cursor (`destination|value` → expiry);
- delivered ids and rate windows;
- the observation tables;
- candidates waiting for a verdict.

On restore, in-flight entries are submitted again unless the delivery ledger shows them
delivered. Two ledgers exist, both found in `Services`:

- `Arc<dyn DeliveryLedger>`: durable. The binary inserts a `StoreDeliveryLedger`, which writes
  one keyed document per delivered publication id in rsh-store (namespace
  `rsh-workers/delivery_ledger/…`, kept 30 days). A background writer takes the ids from the
  delivery outcomes; on restore the stage looks the restored in-flight ids up (at most
  100 000) and drops those already delivered before anything is sent. While the ledger cannot
  be read, nothing restored is sent (no repeat, no loss: it retries on the next item or tick).
- `Arc<MemoryDeliveryLog>`: rsh-publish's in-memory log, for tests and single-process runs.

Delivery is at-least-once, never at-most-once:

- With a ledger that survives the restart, a send completed after the last checkpoint is not
  repeated (`tests/it/stage_publish.rs`, `a_restart_neither_loses_nor_repeats_a_publication`).
- Without one, a send in flight at a crash is repeated once, with the same publication id
  (`…::without_a_ledger_a_send_in_flight_at_a_crash_is_repeated_with_the_same_id`).
- At shutdown, queues get up to `drain_grace_ms` to drain, after the final checkpoint commits.
- A stage instance dropped while it runs (pipeline killed, or a drain that timed out while the
  queues were draining) stops its engines from sending: each destination's sink is wrapped in
  a gate closed on drop, so the engine's workers dead-letter what they still hold (class
  `Dropped`, not sent) and the next run sends it from its restored outbox. Only a send already
  under way completes: at most one batch per destination is repeated per crash
  (`…::redelivery_after_kills_gives_the_same_decisions_and_no_lost_publication`). The gate is
  needed because rsh-publish's `DeliveryEngine::shutdown` takes its workers out of the engine
  before waiting for them, so dropping that future detaches them instead of aborting them.

## Configuration: `stages.publish`

Unknown keys are rejected at every level, except inside rsh-publish's own sink, feed, lane and
opsec types, which follow rsh-publish's rules. Everything is validated at registration, and
building a sink validates its URL policy and templates without connecting. `--check` builds no
engine and opens nothing.

| Key | Default | Meaning |
|---|---|---|
| `destinations[].sink` | (required) | `webhook`, `intake`, `syslog`, `file`, `chat` or `paging`, in rsh-publish's sink configuration. Its `name` (`[a-z0-9_-]{1,64}`, unique) names the destination. |
| `destinations[].items` | (required) | `[indicators]`, `[alerts]` or both. Must not be empty. |
| `destinations[].max_tlp` | (required) | `clear`, `green`, `amber`, `amber_strict` or `red`. |
| `destinations[].feed` | none | rsh-publish `FeedPolicy`. Required with `indicators`. |
| `destinations[].opsec` | rsh-publish default | rsh-publish `OpsecPolicy`. |
| `destinations[].lane` | rsh-publish default | rsh-publish `LanePolicy`: queue, batching, retries, breaker, rate. |
| `destinations[].min_severity` | none | Alerts below this are not sent. |
| `destinations[].rate.max_items` / `window_secs` | 1000 / 3600 | Publication cap per window of lane time. Both must be > 0. |
| `policy.indicator_exposures` | external_unattributed, external_branded | `internal` and `lab` are refused. |
| `policy.tlp.{lab,internal,external_branded,external_unattributed,unknown}` | red, red, amber, green, red | |
| `policy.min_confidence` | 0.0 | Range [0, 1]. |
| `policy.max_age_secs` / `default_ttl_secs` | 7 days / 7 days | Must be > 0. |
| `policy.hash_min_verdict` | malicious | `suspicious` or `malicious`. |
| `policy.spoofable_transports` | [udp] | |
| `policy.deny.{networks,domains,values,substrings}` | [] | Substrings must have at least 4 characters. Domains must be valid. |
| `policy.allow` | [] | rsh-publish `AllowEntry`, added to every feed. |
| `policy.session_addresses` / `session_address_confidence` | true / 0.7 | |
| `policy.record_refusals` | true | Accepted decisions are always recorded. |
| `policy.alert_events` | false | Attach the triggering event to alerts. |
| `own.networks` / `domains` / `identifiers` | [] | Identifiers must have at least 4 characters. |
| `own.learn_decoy_addresses` / `learn_identifiers` | true / true | |
| `limits.max_sessions` / `max_learned` / `max_verdicts` / `max_awaiting` | 2048 / 1024 / 4096 / 512 | All must be > 0. |
| `limits.max_published` / `max_outbox` / `max_delivered` | 16384 / 4096 / 8192 | All must be > 0. |
| `delivery.drain_grace_ms` / `resubmit_after_ms` / `max_resubmits` | 5000 / 60000 / 3 | |
| `delivery.dead_letter_capacity` / `log_capacity` | 1024 / 4096 | |
| `honeytokens.keyring_file` + `kinds_file` | none | Must be given together. A `Scanner` in `Services` takes precedence. |
| `secret_env_prefix` | none | Sink secrets are read from `<prefix><NAME>`. The prefix matches `[A-Z0-9_]{4,}`. A `SecretResolver` in `Services` takes precedence. Without either, no secret resolves. |
| `destinations[].package` | false | `file` sinks only: also write a signed evidence package per export file. Needs `packages`. |
| `delivery.state_dir` / `sync` / `log_file_bytes` / `log_files` | none / false / 64 MiB / 8 | Directory of the durable delivery log and dead-letter journal. |
| `public_suffix` | none | rsh-publish `PublicSuffixPolicy` (`file`, `sha256`, `include_private`, `max_bytes`), used by feeds without their own. |
| `packages.signing_key_file` / `key_id` / `created_by` / `max_file_bytes` | none / (required) / rsh-workers / 64 MiB | Ed25519 seed file (at most 4 KiB) and key identifier of the packages. |

Example: `tests/fixtures/stage-publish/illustrative-publish-stage.yaml` (illustrative and
unverified; `.zz` and documentation-range placeholders).

## Metrics

All metrics are counted under the stage:

- counters `accepted`, `refused_<reason>`, `awaiting_verdict`, `delivered` and `abandoned`;
- gauges `outbox` and `awaiting`.

## Verified and assumed

**Verified by tests in this crate.** `tests/it/stage_publish.rs` (run with `cargo test --test it stage_publish::`) runs against a local axum
receiver on port 0 and covers:

- the default configuration as a pass-through;
- an observed address published once;
- a mentioned value never published;
- own estate, learned identifiers, deny list, honeytokens and credentials never published;
- exposure, TLP, confidence, age and feed guard rails;
- the rate cap;
- alert scrubbing, routing and deduplication;
- digests and download URLs waiting for a malware verdict;
- a destination down and then back;
- restart with and without a ledger;
- bus redelivery after kills giving the same decision keys;
- registration errors;
- `--check` connecting to nothing;
- delivery state under `delivery.state_dir` after a crash (dead letters kept, nothing
  delivered sent again);
- a packaged `file` destination writing a signed export that verifies.

`package/tests.rs` covers signing and verification, a wrong key and tampering, a retried batch,
a crash between export and package, size limits and the key file.

Policy evaluation of arbitrary values is covered by a proptest in `policy.rs`.

**Assumed:**

- The TLP mapping and default thresholds are a judgement, not an organisational standard.
- The `hash_min_verdict: malicious` default follows from rsh-malware's heuristic starter rules,
  which call a benign file `suspicious` on a name mismatch alone.
- Sinks were exercised only through the webhook sink against the local receiver. No real SIEM,
  feed partner or paging service was contacted.
- Tests use `LanePolicy` with `batch_linger_ms: 0`, because rsh-publish's linger timer runs on
  `Env` monotonic time, which `TestEnv` freezes.

## Gaps

- **Decision order.** Decisions are deterministic for a given input order, and each decision
  uses the item's own time. Some outcomes still depend on which session arrives first: the first
  acceptance for a value seen in several sessions, rate windows, and multi-session evidence. A
  bus redelivery in another order can attribute them differently.
- **Ledger write window.** The store ledger is written asynchronously after each delivery
  (bounded queue, drops counted in `LedgerStats::dropped`). A crash between a delivery and its
  ledger write repeats that one delivery, with the same publication id.
- **Bounded memory.** Memory is bounded everywhere, but `max_published` evicts the oldest cursor
  entries first. An evicted value may be published again before its expiry.
- **Reputation feedback.** Nothing comes back from destinations. There is no false-positive
  report or revocation.
- **Durable delivery state.** With `delivery.state_dir`, the delivery log (`delivery.jsonl`,
  rotated) and the dead letters (journal, replayed at start) are rsh-publish's file stores;
  a test-provided `MemoryDeliveryLog` still takes precedence. Dead letters are kept for
  operators: the stage's own resubmission works from its outbox, so the journal is not
  drained by it.
- **Public suffixes.** `public_suffix` (an operator file) is loaded once and given to every
  feed whose own policy names none; a feed's own `public_suffix` wins.
- **Signed packages.** `file` destinations with `package: true` also write
  `{prefix}-{batch}.package.tar`, signed with the key of `packages.signing_key_file` (seed
  in hex or base64; the public key is logged at start). The package is built from the
  export file read back after it is written; a crash between the two leaves an export
  without its package until that batch is retried. Key rotation and the distribution of
  public keys are the operator's. An export larger than `packages.max_file_bytes` is
  written in parts, `{prefix}-{batch}-{k}of{n}`, each with its package; number and total are
  signed. An item alone over the limit fails the delivery.

  **Checking that an export is complete** (receiving side). Verify every package with
  `rsh_publish::package::verify_signed_package` and the stage's public key, and take the
  name from the signed manifest (`case_id`), not from the file name. A name without a
  `-{k}of{n}` suffix is a whole export. Otherwise group by what precedes the suffix: the
  export is complete when the group holds every `k` from 1 to `n`. A delivery that stopped
  half way leaves a group incomplete for good, since its items go out again in a later batch.
  Nothing links batches to each other, so an export whose packages are all missing cannot be
  noticed from the packages alone.
