# rsh-credintel — credential intelligence

Every login attempt against a decoy is evidence: of which accounts an attacker believes
exist, which passwords are in circulation, which leaked or planted credentials are being
used. This crate turns the stream of `rsh_base::CapturedCredential`s into that intelligence,
while treating attempted passwords as the most sensitive data in the platform: an attempted
password may be a real employee's real password (docs/05 §2.6 and §4, docs/06 §8,
docs/07 §6, decision D7).

Standalone library: depends only on `rsh-base` and external crates. Keys, storage, the
directory, the audit log, role checks and the validity checker all come in through traits
defined here.

## Modules

| Module | Purpose |
|---|---|
| `secret` | `SecretBytes`, `KeyMaterial`: zeroised on drop, redacted `Debug`/`Display`, never `Serialize` |
| `keys` | `KeyProvider` trait (encryption keys and peppers, with key ids), `InMemoryKeyProvider`, `KeyedHash` |
| `seal` | XChaCha20-Poly1305 sealing, record id bound in the associated data, `reencrypt` for rotation |
| `observation` | `Observation` (input, holds the clear secret), `CredentialRecord` (stored, holds none), `RawText` |
| `intake` | `Protector`: hash, shape, seal, zeroise, in one pass |
| `shape` | Shape features of passwords (classes, structure, keyboard walk, year, season, user name, organisation terms) |
| `reveal` | `Revealer`: policy → audit → decrypt; crackable export through the same gate |
| `audit` | `AuditRecord`, `AuditSink` trait, `MemoryAuditSink` |
| `names` | User-name normalisation and UTS #39 confusable skeletons |
| `directory` | `DirectorySnapshot` (names only), `DirectoryMatcher` (atomic, versioned swaps) |
| `honey` | `HoneyRegistry`: planted credentials, full and partial matches, watch list |
| `detect` | Brute force, spraying, stuffing (burst / low-and-slow / distributed) of passwords and of offered public keys, default credentials, reuse, shared word lists |
| `validity` | D7 gate: `ValidityChecker` trait, approval, per-account caps, global rate limit, audit; `MockValidityChecker` |
| `store` | `CredStore` trait, `InMemoryCredStore` (Space-Saving top-k, bounded buckets) |
| `finding` | `Finding` envelope, `SeverityPolicy` |
| `engine` | `CredIntel` facade |

## Public API sketch

```rust
// Wiring
let keys: Arc<dyn KeyProvider> = Arc::new(InMemoryKeyProvider::generate(&env)); // or your KMS
let store: Arc<dyn CredStore> = Arc::new(InMemoryCredStore::new(StoreLimits::default()));
let intel = CredIntel::new(CredIntelConfig::default(), keys.clone(), store);
intel.directory().install(&snapshot)?;                 // DirectorySnapshot, names only
intel.honey().register(HoneyCredentialSpec { .. }, keys.as_ref())?;
intel.set_default_credentials(serde_yaml_ng::from_str(list_yaml)?);

// Per attempt (from an engine's CapturedCredential)
let obs = Observation::new(captured, ObservationContext::from_conn(&conn, "ssh", Some(profile), Timestamp::now(&env)))
    .with_raw_username(wire_bytes);                     // optional, when the name was not UTF-8
let Outcome { record, name, directory, honey, findings } = intel.observe(obs, &env)?;
// store `record` (no clear secret); route `findings` to the alert engine
let more: Vec<Finding> = intel.sweep(&env);             // periodic: shared word lists
let links: Vec<SimilarityLink> = intel.similarity_links(); // for actor clustering

// Reveal (restricted role, audited)
let revealer = Revealer::new(keys.clone(), Arc::new(policy), Arc::new(audit_sink));
let revealed: Revealed = revealer.reveal(&record, &requester, &reason, &env).await?;
let export: CrackableExport = revealer.export_crackable(&records, &requester, &reason, &env).await?;

// Key rotation
let new_sealed: Option<SealedSecret> = reencrypt(keys.as_ref(), &env, &record.record_id, &sealed)?;

// Validity check (off by default; decision D7)
let gate = ValidityGate::new(validity_config, checker, audit_sink, keys)?;
let result: ValidityResult = gate.check(&record, &initiator, &env).await?;
let finding: Option<Finding> = intel.validity_finding(&record, &result, &env);
```

Traits implemented by the deployment:

```rust
trait KeyProvider     { current_encryption_key_id, encryption_key(id), current_pepper_id, pepper(id), pepper_ids }
trait RevealPolicy    { fn authorize(&self, &Requester, RevealAction, &[&CredentialRecord]) -> Result<Authorization, Denial> }
trait AuditSink       { fn append(&self, &AuditRecord) -> BoxFuture<Result<(), AuditError>> }
trait CredStore       { ingest, query(dimension, from, to, n), buckets, purge_before, stats }
trait ValidityChecker { fn check(&self, &NormalizedName, &SecretBytes) -> BoxFuture<Result<bool, CheckerError>> }
```

`RoleGrantPolicy` is a stock `RevealPolicy`: a role from a set (docs/05 §4: `intel`,
`admin`) plus, optionally, a non-empty named grant.

## Protection model

* **Intake, one pass** (`Protector::protect`): keyed hash of the full secret
  (HMAC-SHA-256, pepper from `KeyProvider`, domain-separated and length-prefixed inputs);
  keyed hashes of the canonical user name and of the (user, secret) pair; shape features;
  AEAD sealing of the clear material (XChaCha20-Poly1305, 24-byte nonce from `Env`,
  key id stored beside the ciphertext, associated data = label ‖ record id ‖ key id). The
  observation's secret is moved into a guard and zeroised on every path; working copies
  live in `Zeroizing` buffers sized up front so they never reallocate.
* **What is sealed**: clear passwords (UTF-8 or not), hashes sent as such, and
  challenge–response exchanges (scheme, challenge, response, crackable line). Public keys
  are not secret: only their fingerprint and keyed hashes (key, and user name with key) are
  kept.
* **No clear secret** in `Debug`, `Display`, logs, errors, records, findings, audit records
  or exports' `Debug`. Enforced by types (`SecretBytes`, redacted `Observation`/`Revealed`
  `Debug`, no `Serialize`) and tested by searching every rendering for the secrets
  (`tests/no_leak.rs`).
* **Reveal**: reason required → `RevealPolicy` → audit record appended → decrypt. Denials
  are audited best-effort. Audit failure = reveal failure, nothing decrypted.
* **Shape features are themselves revealing** (`Winter2026!` gives length 11, structure
  `ADS`, season `winter`, year `2026`). They are what the specification asks for so that
  analysis needs no decryption, but the console should show them to the same audience as
  keyed hashes, not to everyone.

## Configuration reference (`CredIntelConfig`, serde, every field defaulted)

| Path | Default | Meaning |
|---|---|---|
| `intake.max_name_bytes` | 512 | User name, domain, workstation kept (raw, lossless prefix) |
| `intake.max_secret_bytes` | 4096 | Sealed copy of a secret (hash always covers the full value) |
| `intake.max_label_bytes` | 64 | Mechanism, scheme, algorithm |
| `intake.max_context_bytes` | 256 | Decoy, product, service, session strings |
| `intake.max_exchange_bytes` | 4096 | Challenge and response, each |
| `shape.max_analysed_bytes` | 256 | Prefix analysed (bounded time) |
| `shape.org_terms` | `[]` | Operator-supplied organisation terms |
| `shape.season_terms` | EN + FR seasons and months | `{token, label}`; tokens ≤ 4 chars match only between non-letters |
| `shape.keyboard_layouts` | `qwerty`, `azerty` rows | Walk detection on a staggered grid |
| `shape.min_keyboard_walk` | 4 | |
| `shape.year_min` / `year_max` | 1950 / 2049 | Four-digit runs in range are years |
| `shape.substitutions` | `@→a 4→a 3→e 1→i !→i 0→o $→s 5→s 7→t` | Folded before term matching |
| `shape.min_username_len` | 3 | |
| `detection.short_window_secs` | 3600 | Burst window |
| `detection.long_window_secs` | 604800 | Low-and-slow window |
| `detection.max_events_short` / `max_events_long` | 2048 / 4096 | Per source |
| `detection.max_scopes` | 4096 | Sources tracked (LRU eviction) |
| `detection.max_total_events` | 262144 | Budget across sources (LRU eviction) |
| `detection.realert_after_secs` | 3600 | Same (kind, subject) burst repeated at most this often |
| `detection.short.*` | bf 20, spray 10 users & ratio 3.0, stuffing 20 pairs, ≤ 2 tries, 0.9 / 0.8 / 0.5 | `Thresholds` |
| `detection.long.*` | bf 30, spray 15, stuffing 30, rest as short | `Thresholds`; a partial override keeps the long-window defaults |
| `detection.attempts.*` | enabled; `challenge_response` and `hash`; 3600 s; 2048 events; 20 attempts per user (30 across sources); spraying 15 users (25 across sources) with ≤ 3 attempts each | see below |
| `detection.low_and_slow` | true | |
| `detection.distributed` | enabled, `min_sources` 3, `max_events` 65536 | All-sources window |
| `detection.public_keys` | enabled; `short` and `long` thresholds with the password defaults (a partial `long` keeps the long ones) | Offered public keys through the volume detectors, see below |
| `detection.reuse` | enabled, 2 decoys or 2 products, 30 days, 100000 pairs (FIFO), 16 values per pair | |
| `detection.wordlist` | enabled, 128 hashes, 32 bands, ≥ 20 distinct secrets, similarity ≥ 0.5, 4096 sources (LRU), 4096 counted per source | |
| `detection.per_subject_realert_secs` | 86400 | Directory, default-credential, partial-honey de-duplication |
| `detection.max_dedup_entries` | 65536 | |
| `detection.max_evidence` | 8 | Evidence references per pattern finding |
| `severity.base` | see below | Per kind; an override gives the kinds it changes |
| `severity.real_accounts_floor` / `privileged_floor` | medium / high | Pattern findings that targeted real / privileged or executive accounts in the window |
| `severity.directory` | no_match info, plausible low, disabled_or_former medium, real_account medium, real_executive high, real_privileged high | |
| `severity.confusable_cap` | low | Look-alike matches capped |
| `severity.internal_decoy_floor` | critical | docs/05 §6 |
| `directory.max_accounts` / `max_patterns` / `pattern_size_limit` | 2000000 / 32 / 64 KiB | |

`ValidityConfig` (separate, for `ValidityGate`): `enabled` false, `approval` none,
`max_checks_per_account` 1, `account_window_secs` 86400, `global_max_checks` 30,
`global_window_secs` 3600, `max_tracked_accounts` 100000.

`StoreLimits`: `bucket_secs` 3600, `max_buckets` 336, `max_aggregates` 20000,
`max_values_per_bucket` 1024, `top_k_capacity` 32, `max_key_bytes` 128, `max_hash_links`
100000.

`severity.directory` is overridden the same way as `severity.base`: class by class.

### Challenge–response and hash attempts

The keyed hash of a challenge–response exchange is different at every attempt, so these
attempts (and, by default, hashes sent as such) cannot enter the distinct-secret detectors:
nothing says whether two of them used one password. They are counted instead
(`detection.attempts`):

* `brute_force`: one user name tried `min_attempts_per_user` times;
* `password_spraying`: `min_users` user names tried from one source with at most
  `max_attempts_per_user` attempts for each on average, which is how a sprayer stays under
  lock-out limits (`distributed_min_users` across sources). The finding lists no secret
  hash and has `detail.secret_kind` = `challenge_response` or `hash`: it says many accounts
  were tried, not that one password was. A credential-stuffing run over such a protocol
  looks the same. `min_users: 0` turns it off.

### Public keys

A key is the same secret at every offer, so `CapturedSecret::PublicKey` attempts go through
the detectors like passwords: many keys against one name (`brute_force`), one key against
many names (`password_spraying`), many (name, key) pairs (`credential_stuffing`), reuse of a
pair across decoys (`credential_reuse`) and sources that try the same set of keys
(`shared_wordlist`). The default-credential list and directory passwords do not apply.

* The volume windows of keys are **separate** from those of passwords. A client that offers
  its keys before each password therefore does not lower the ratios of password patterns,
  and the two alert independently. Window lengths, event caps, `low_and_slow` and
  `distributed` are shared settings; thresholds are `detection.public_keys.short`/`long`.
* A pattern finding of keys has `detail.secret_kind: "public_key"` (absent otherwise) and
  `entities.public_key_fingerprints`: the sprayed key, or the keys of the evidence (at most
  `max_evidence`).
* An offer and the signed request that follows it are two attempts with one secret; with the
  default `stuffing_max_attempts_per_pair` of 2 the pair still counts as tried once.
* If `public_key` is listed in `detection.attempts.kinds`, offers are only counted by the
  attempt-count detector, not by distinct key.
* Records stored before key records carried a pair hash are not counted when replayed.

### Directory snapshot (`DirectorySnapshot`)

```yaml
version: 42                      # must increase; older or equal versions are refused
taken_at: 2026-12-14T03:00:00Z
source: ad-export
organisation:
  netbios_domains: [CORP]
  upn_suffixes: [corp.example]
  email_domains: [example.com]
  naming_patterns: ['^[a-z]+\.[a-z]+$']   # over the normalised local part
accounts:
  - id: 8b1f…                    # stable id; no passwords, no hashes
    sam_account_name: jdoe
    user_principal_name: jdoe@corp.example
    email: john.doe@example.com
    aliases: [jd@example.com]
    flags: { privileged: false, executive: false, service: false, disabled: false, former: false }
```

Match classes: `no_match`, `plausible` (naming pattern, own or no domain), `disabled_or_former`,
`real_account`, `real_executive`, `real_privileged`. Strengths: `exact` (after trim, NFC, case,
form), `local_part_only` (right local part, foreign domain), `confusable` (UTS #39 skeleton
only), `pattern`.

### Default-credential descriptor list

```yaml
descriptors:
  - id: vendor-product-admin     # cited in findings
    product: vendor-product      # prefix of the decoy's product id; optional
    username: admin
    password: "…"                # held as SecretBytes, compared by keyed hash
    source: "vendor guide, section …"
```

The crate ships **no** list of real product defaults (rule R1). Tests use
`tests/fixtures/illustrative-default-credentials.yaml` (invented values, marked UNVERIFIED).

## Findings (JSON shape for the alert rule engine)

Every finding has the same envelope. Example (real output, spraying that hit a privileged
account):

```json
{
  "finding_id": "fnd_e6fd00c1918aee5ada36275133cfde5e",
  "kind": "password_spraying",
  "variant": "burst",
  "severity": "high",
  "detected_at": "2026-12-14T00:03:00Z",
  "window": { "start": "2026-12-14T00:00:00Z", "end": "2026-12-14T00:03:00Z" },
  "entities": {
    "source_ips": ["203.0.113.57"],
    "usernames": ["user2", "user3", "…"],
    "secret_hashes": [{ "key_id": "pep-1", "value": "d7c203e6…7f02" }],
    "decoys": ["dcy_a"], "products": ["openssh@9.6"], "services": ["ssh"],
    "sessions": ["ses_1797206440", "…"]
  },
  "counts": { "attempts": 10, "distinct_secrets": 1, "distinct_users": 10, "users_for_secret": 10 },
  "evidence": [{ "record_id": "cred_2fbc…", "session_id": "ses_1797206440", "observed_at": "2026-12-14T00:00:40Z" }],
  "detail": {
    "type": "pattern",
    "thresholds": { "spraying_min_user_secret_ratio": 3.0, "spraying_min_users_per_secret": 10.0 },
    "real_accounts_targeted": true,
    "privileged_targeted": true
  }
}
```

| Field | Type | Meaning |
|---|---|---|
| `finding_id` | string | `fnd_` + 32 hex, random from `Env` |
| `kind` | enum | `password_spraying`, `brute_force`, `credential_stuffing`, `default_credentials`, `credential_reuse`, `shared_wordlist`, `directory_match`, `honey_credential_used`, `honey_credential_partial`, `valid_credential` |
| `variant` | enum, optional | Pattern kinds only: `burst` (one source, short window), `low_and_slow` (one source, long window, short window never fired for the same subject), `distributed` (all sources, ≥ `min_sources` contributed, no single source fired) |
| `severity` | enum | `informational` < `low` < `medium` < `high` < `critical`, from `SeverityPolicy` |
| `detected_at` | RFC 3339 | Time of the triggering observation (sweep time for `shared_wordlist`) |
| `window` | `{start,end}`, optional | Span of the contributing observations |
| `entities.source_ips` | [ip] | Sources involved (bounded by `max_evidence`) |
| `entities.usernames` | [string] | Attempted names, display form, ≤ 128 bytes each |
| `entities.secret_hashes` | [`{key_id, value}`] | Keyed hashes (HMAC-SHA-256 hex) — never clear text |
| `entities.decoys` / `products` / `services` / `sessions` | [string] | Context of the evidence |
| `entities.accounts` | [string] | Directory account ids (directory matches) |
| `entities.honey_credentials` | [string] | Honey credential ids |
| `entities.public_key_fingerprints` | [string] | Fingerprints of offered public keys |
| `counts` | map string → integer | Kind-specific: `attempts`, `distinct_users`, `distinct_secrets`, `distinct_pairs`, `users_for_secret`, `distinct_secrets_for_user`, `attempts_for_user`, `pairs_tried_at_most_limit`, `email_shaped_users`, `sources_for_user`, `sources_for_secret`, `distinct_sources`, `distinct_decoys`, `distinct_products`, `a_distinct_secrets`, `b_distinct_secrets` |
| `evidence` | [`{record_id, session_id, observed_at}`] | Records to open in the console; most recent last |
| `detail.type` | enum | `none`, `pattern`, `directory`, `honey`, `default_credential`, `wordlist`, `validity` |
| `detail` (`pattern`) | | `thresholds` applied; `real_accounts_targeted`, `privileged_targeted` within the window; `secret_kind` (`public_key` for patterns of keys; `challenge_response` or `hash` for spraying found by account count; else absent) |
| `detail` (`directory`) | | `class`, `strength`, `flags`, `snapshot_version` |
| `detail` (`honey`) | | `matched` (`full`, `name_only`, `secret_only`), `planted_at`, `planted_on`, `campaign`, `secret_presented` |
| `detail` (`default_credential`) | | `descriptor_id`, `descriptor_product`, `product_matched` |
| `detail` (`wordlist`) | | `similarity` (MinHash Jaccard estimate), `a_distinct`, `b_distinct` |
| `detail` (`validity`) | | `valid` (always true in a finding), `audit_id` |

Base severities: spraying, brute force, stuffing, default credentials, reuse → low;
shared word list → informational; directory match → per class; honey used → high; honey
partial → medium; valid credential → critical. Any finding on an internal decoy → critical.

De-duplication: bursts once per (kind, subject) per `realert_after_secs`; low-and-slow once
per long window; directory, default-credential and partial-honey findings once per
(source, subject) per `per_subject_realert_secs`; full honey matches and valid credentials
every time.

## What counts as one source

The volume detectors, the distributed window's `min_sources`, the word lists and the
per-source de-duplication count an IPv4 address (or an IPv4-mapped one) as itself and an
IPv6 address by its /64, which one host is commonly given whole. Entities of pattern, reuse
and single-record findings name the addresses actually used; `shared_wordlist` findings and
`similarity_links()` name the /64 by its first address. State restored from a snapshot
written before this grouping is merged by /64 (events already in a window keep the whole
address until they leave it).

`detector_stats()` reports `evicted_sources` and `evicted_wordlist_sources`: sources
forgotten since the process started to stay within the caps below. They are for the caller
to export; this crate logs nothing when a cap bites.

## Memory bounds

| Structure | Bound | Eviction |
|---|---|---|
| Per-source windows | `max_events_short` + `max_events_long` per source for passwords, the same again for public keys, `max_total_events` overall, `max_scopes` sources | Oldest event; least recently seen source (lowest address on a tie); counted in `DetectorStats::evicted_sources` |
| All-sources window | `distributed.max_events` for passwords, the same again for public keys | Oldest event |
| Fired / de-dup maps | 512 per scope; `max_dedup_entries` | Expired first, then oldest (or emit without remembering) |
| Reuse | `reuse.max_pairs` × `max_values_per_pair` | FIFO by first sight; idle pairs expire |
| Word lists | `max_sources` × (`num_hashes` u64 + `max_counted_per_source` u64) | Least recently seen source; counted in `DetectorStats::evicted_wordlist_sources` |
| Store | `max_aggregates` × 2 × `top_k_capacity` | Oldest bucket; `(other)` overflow per type; late records older than every bucket dropped |
| Validity budget | `max_tracked_accounts` × `max_checks_per_account` | Expired only; full ⇒ refuse (fail closed) |

## Verified vs assumed

Verified by tests in this crate: AEAD round trip and binding, tamper and wrong-key failure,
rotation, keyed-hash grouping, absence of clear secrets in every rendering and in captured
logs, reveal gate and audit-failure behaviour, every detector (positive, negative, just under
threshold), public keys through the volume detectors, reuse, word lists, a pepper rotation
and checkpoints (`tests/public_keys.rs`, with a property test that a restored engine behaves
like one that never stopped), normalisation table, directory classes, honey matches, validity caps under any
interleaving (proptest) and under concurrency, store caps under a flood, arbitrary-byte
property tests (invalid UTF-8, 70 KB values), grouping of sources by IPv6 /64, the eviction
counters, key and password firings kept apart (`tests/caps.rs`), and that ties in eviction
and in forgotten firings do not depend on map order (unit tests in `src/detect/mod.rs`).

Assumed, not verified against a real system:

* Default thresholds are judgement, not calibrated on real traffic. Tune on the first weeks
  of data.
* Directory semantics: case-insensitive names, `DOMAIN\user` and `user@suffix` equivalence,
  first DNS label of a UPN suffix equal to the NetBIOS name. Real directories have
  exceptions (renamed domains, disjoint namespaces).
* The crackable line format is whatever the protocol engine put in
  `CapturedSecret::ChallengeResponse::crackable`; this crate only groups lines by scheme and
  never builds them.
* Keyboard layouts and season/month lists are configuration defaults for English and French
  users, not data captured from the organisation.
* The account-count thresholds of spraying (15 users, 25 across sources, 3 attempts each)
  are judgement, like the other thresholds.

Also tested (`tests/followups.rs`): spraying over challenge–response and hashes (positive,
just under, many attempts per account, distributed, checkpoint), one entry per secret in
the store lists across a pepper rotation and a restart, the bound on the links, partial
overrides, and other spellings of a person's name under operator rules (with property tests
over arbitrary rules and names).

## Known gaps and follow-ups

* Challenge–response and hash attempts are counted, not compared (see above): spraying and
  stuffing over them cannot be told apart, and reuse and shared word lists do not see them.
* Pepper rotation is dual-hash (`PepperRotation`: `next` before the switch, `previous` for a
  grace period after): records carry `alt_hashes`, honey matching and the detectors follow
  both, detector state is re-keyed when records under the new pepper arrive, and the store
  lists each secret once, under the pepper of the newest record. A secret that was not
  attempted during the dual-hash period keeps its old hash in the lists until its buckets
  age out: the store never holds the clear value to hash it again.
* Detector and store state survive restarts through `CredIntel::snapshot`/`restore`
  (`CredIntelSnapshot`, serde, versioned); the caller decides where it is persisted. A
  wordlist sketch is dropped on restore when its seed or hash count changed.
* Out-of-order observations are windowed by the latest time seen (an approximation).
* "Real person, wrong format" matches (`MatchStrength::FormatVariant`) need operator rules
  (`OrgNaming.name_variants`: a parse regex and target formats); none ship, so the check is
  off by default. Severity of such findings is capped by `SeverityPolicy.format_variant_cap`.
  The rules have only been tried on the invented names of the tests.
* Retention (docs/06 §8: passwords deleted after 90 days, user names kept in aggregate) is
  the storage layer's job: records are deletable units and the store has `purge_before`.
* Zeroisation covers buffers this crate owns (including `RevealedSecret::to_json`); copies
  made by the caller before intake (for example a cloned `CapturedCredential`) or after
  reveal are out of its reach.
* `Revealer::reveal_stored` asks the reveal policy with an empty record list (the record
  itself is not at hand); `SealOpener` trusts the caller's `ExternalAuthorization`.
