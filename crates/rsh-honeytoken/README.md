# rsh-honeytoken

Mints honeytokens that look like real secrets, keeps no state it doesn't need, and finds
them wherever they turn up later: in a captured session, a log line, a credential attempt,
or a hit on a canary URL or DNS name. The crate is synchronous and standalone; it depends
only on `rsh-base` and external crates.

## How it works

Every token describes itself. Its value is an **encode-then-encipher** envelope over the set
of strings its format allows:

```
payload = placement id ‖ discriminator code ‖ issue-week bucket      (field widths set by the tier)
tag     = HMAC-SHA256(K_tag, "tag" ‖ kind ‖ role ‖ n ‖ tier ‖ payload), truncated
x       = payload ‖ tag                                            (x < 2^capacity ≤ n)
value   = format.render( PRP_K_prp(x) )                            (PRP over [0, n))
```

`n` is the exact number of strings the format accepts, and `capacity = floor(log2 n)`. The PRP
is a 10-round Feistel network over `[0, 2^b)` with HMAC-SHA256 round functions and cycle walking
down to `[0, n)`. So minted values are spread uniformly over the format and can't be told
apart from random values of that shape. To verify a value, the scanner parses it, inverts the
PRP, and recomputes the tag. No database lookup is needed. Without the key nobody can mint a
valid token or list the valid ones: the chance of a random forgery is `2^-tag_bits`.

**Tiers.** The engine picks the largest tier that still leaves `min_tag_bits` of tag (default 20):

| tier     | placement | discriminator | week | min tag | capacity needed |
|----------|-----------|---------------|------|---------|-----------------|
| full     | 32        | 32            | 16   | 64      | 144             |
| standard | 24        | 16            | 8    | 48      | 96              |
| compact  | 16        | 12            | 4    | 32      | 64              |
| small    | 12        | 6             | 0    | 24      | 42              |
| micro    | 10        | 0             | 0    | 20      | 30              |

All capacity beyond the payload goes to the tag. For example, a 32-char hex session id
(128 bits) is `standard` with an 80-bit tag, and a 26-char base36 id (134 bits) is
`standard` with an 86-bit tag.

**Passwords: entropy against forgery.** A password policy offers little capacity. Three
capitalised words from a 64-word list, plus 4 digits and 1 of 6 symbols, is about 2^34.
That fits `micro`: 10 bits of placement (1,024 placements), no discriminator, no week, and a
20–24-bit tag. At most one random guess in a million then verifies, and a guesser can't
tell which strings are valid. Per-actor password variation needs `small`, which means ≥ 42
bits: use bigger word lists or more words. The `min_tag_bits` you choose is the
false-positive and forgery budget, so state it in the placement plan. The descriptor's
`tier` field forces a tier when a password field must carry less.

**Keys.** A `Keyring` holds up to 16 `KeyEntry`s (`KeyId(u16)`, 32-byte secret, state
`active | verify_only | revoked`, `not_before`, `mint_until`). Sub-keys for PRP, tag,
discriminator, filler and signing are derived from each entry with HMAC. The key id is
**not** in the token: verification tries every key that isn't revoked. Each trip reports
`key_standing` as `current` (active or verify-only), `expired` (past `mint_until`) or `revoked`.
A revoked key still identifies a token, but the trip says so. Secrets are `Zeroizing`,
their `Debug` output is redacted, and they serialise as hex.

**Discriminators** (per actor or session) are a keyed 64-bit hash of a label, reduced into
the tier's field. Code 0 means "none". Use `Scanner::discriminator_matches(trip, label)` to
confirm a suspected actor. Small fields collide by design: 6 bits gives 63 codes.

**Issue week** is counted from 2024-01-01 (UTC, Monday) modulo `2^week_bits`. The scanner
reconstructs it from the time of the scan.

## Public API sketch

```rust
// Keys and minter
let ring = Keyring::new(vec![KeyEntry::generate(KeyId(1), env.as_ref())])?;
let minter = Minter::from_specs(ring, &specs, MinterConfig::default())?;   // or Minter::new(ring, Vec<Arc<dyn TokenKind>>, cfg)
let p: Placement = minter.new_placement(PlacementId(42), env.as_ref())?;  // pins key id and issue week, so re-minting is deterministic
let t: Token = minter.mint("session-hex32", &p, &Discriminator::from("actor-7"), env.as_ref())?;
let rec: RegistryRecord = t.record();                                      // what to store, if anything (rec.without_values())

// Detection
let scanner = minter.scanner(env.clone())                                  // Arc<dyn Env>
    .with_active_set(ActiveSet::new(records)?)                             // optional Aho-Corasick fast path
    .with_limits(ScanLimits::default())
    .restricted_to(&[KindClass::SessionId]);                               // optional
let report: ScanReport = scanner.scan(bytes);                              // trips + ScanStats
let mut s: ScanStream = scanner.stream(); s.feed(chunk); s.finish();       // bounded streaming
scanner.check_credential(&captured_credential) -> Vec<TokenTrip>;          // rsh_base::CapturedCredential
scanner.decode_canary_hit("x4f…q.cdn-telemetry.example") -> Vec<TokenTrip>;
scanner.verify_candidate(kind, role, bytes) -> Option<TokenTrip>;

// SIEM export (no key needed by the SIEM)
let bundle: DetectionExport = export(&tokens, &[(&user, &pass)], &ExportOptions::default(), env.as_ref());
bundle.matches(observed, now); bundle.prune_expired(now); bundle.withdrawn_since(&old); bundle.to_csv();

// Helpers for the decoy application
minter.kind_secret(kind, key_id, "jwt-signing", 32)?;   // HS* key the decoy app needs to accept its JWTs
minter.decoy_key_pair(kind, key_id)?;                   // RS*/ES* JWT kinds: DecoyKeyPair { algorithm, private_pem, public_pem, jwk }
minter.layout(kind, role) / minter.max_placement(kind) / minter.discriminator_code(key, label, bits)

// Registry storage (RegistryRecord persistence)
let reg = FileRegistry::open(path)?;                    // or open_with(path, FileRegistryLimits), MemoryRegistry::new()
reg.put(rec)?; reg.get(&token_id)?; reg.remove(&token_id)?; reg.records()?; reg.active_set(now)?;
reg.prune_expired(now)?; reg.by_placement(kind, placement)?; reg.compact()?;  // trait RegistryStore (compact: FileRegistry)
scanner.with_challenge_budget(4096);                    // candidates tried per challenge-response credential
```

`FileRegistry` is a JSON-lines journal (`{"op":"put","record":…}` / `{"op":"remove",…}`),
mode 0600, fsync per append, a torn last line ignored on open, compacted (temporary file then
rename) when the journal exceeds `compact_ratio` times the live records; bounded by
`max_file_bytes` (1 GiB), `max_line_bytes` (1 MiB) and `max_records` (1 000 000).

`TokenTrip { kind, class, role, placement, discriminator, key_id, key_standing, tier,
issued_week, location { offset, length, exact }, transformations, context, method (mac |
active_set), token_id, field }`. `context` is redacted: `prefix«redacted kind/role»suffix`,
with non-printable bytes escaped. `transformations` lists the layers peeled off, outermost
first: `base64`, `base64_url`, `basic_auth`, `hex`, `url_encoded`, `json_escaped`,
`case_changed`, `pem_armor`, `der`, `ssh_wire`, `challenge_response`.

`check_credential` covers plaintext passwords, user names and hashes, public keys (the SSH
blob, its base64 and its fingerprint are scanned for key carriers) and challenge–response
captures: `cram-md5`, `apop`, `ntlmv2`/`netntlmv2`, `mysql_native_password`,
`caching_sha2_password` and `postgres-md5`. A response is verified against candidate honey
passwords: those re-sealed from the sibling carriers of a user name that verified by MAC, then
the active set's passwords (unexpired), within `challenge_budget` candidates, in constant
time.

Custom kinds implement `TokenKind` (`id`, `class`, `carriers`, `assemble`, and optionally
`value_case_insensitive` and `extract` for kinds whose carriers aren't free text).

## Descriptor reference (serde; YAML shown)

Formats are data (rule R1). Nothing about a product's token shape is hard-coded. A **format**
is a union of templates, and each template is a sequence of segments:

```yaml
format:
  case: sensitive | lower | upper          # lower/upper: scanner folds case, so tokens survive case changes
  word_lists: { nouns: [anchor, badger, …] }
  templates:
    - - literal: "rshk_"
      - { chars: base62, len: 30 }                   # named alphabet or { set: "…" }
      - { word: nouns, cases: [capitalized, lower] } # as_listed | lower | upper | capitalized
      - { checksum: crc32, alphabet: base62, len: 6, skip_prefix: true }   # crc32 | luhn
```

Named alphabets: `hex_lower hex_upper digits lower upper letters alnum_lower alnum_upper
base62 base64 base64_url base32 base32_lower crypt64 bcrypt64`.

Kinds (`type` tag):

* `template`: `id`, `class`, `carriers: [{ role, format, rules?, tier? }]`, `render?`
  (`"{role}"` placeholders, e.g. `"postgresql://svc:{password}@10.0.12.5:5432/erp"` or
  `"{label}.cdn.example"`). `rules` is a `PolicyRules` (`min_length`, `max_length`,
  `require_lower/upper/digit/symbol`) checked against the format at build time.
* `jwt`: `jti` (format), `jti_tier?`, `algorithm: HS256|HS384|HS512|RS256|RS384|RS512|
  ES256|ES384`, `header`, `claims` (`{ name, value }` or `{ name, from: jti|issued_at|
  not_before|expiry }`, in that order), `lifetime_secs`, `signing_secret?` (HS* only: its
  UTF-8 bytes are the HMAC key; otherwise derived from the platform key, see
  `Minter::kind_secret`), `rsa_bits?` (RS* only: 2048, 3072, 4096). RS*/ES* keys are derived
  per platform key; `Minter::decoy_key_pair` hands the decoy application its key pair.
* `private_key`: `algorithm: ed25519_pkcs8 | ed25519_openssh | rsa_pkcs1 | rsa_pkcs8 |
  rsa_openssh | ecdsa_p256_sec1 | ecdsa_p256_pkcs8 | ecdsa_p256_openssh`, `bits?` (RSA: 2048,
  3072, 4096), `comment?` (OpenSSH), `line_width?` (64; 70 for OpenSSH). The carrier is the
  Ed25519 seed, the P-256 scalar (d − 1) or, for RSA, the top 258 bits of the modulus
  (`0b11 ‖ carrier`, primes drawn so that n starts with them), so the **public key alone**
  identifies the token. Each key also yields an exact `public_key` value (base64 of the SSH
  public blob) for `authorized_keys`. The PEM parses but the key belongs to nobody.
* `password_hash`: `hash: { scheme: sha512_crypt{rounds?, salt_len} | sha256_crypt{rounds?,
  salt_len} | md5_crypt | bcrypt{cost, variant: 2a|2b|2y} | pbkdf2_sha256{iterations,
  salt_len} | yescrypt{n_log2, r, p, salt_bytes} | argon2{variant: argon2id|argon2i|argon2d,
  m_cost, t_cost, p_cost, salt_bytes, output_len} | ntlm | mysql_native | md5_hex | sha1_hex |
  sha256_hex }`, `password` (format), `rules?`, `password_tier?`. Memory-hard parameters are
  capped at 256 MiB. Salted schemes carry the token in the **salt**, so a stolen hash
  identifies itself without being cracked. The password is a honey password, also
  self-describing, so it is detected when the attacker uses it.

Classes: `password username email session_id api_key cloud_access_key jwt private_key
connection_string canary_url canary_dns password_hash pre_shared_key community_string
custom`. `tests/fixtures/illustrative-kinds.yaml` shows one example of each descriptor type
(it is UNVERIFIED, see below). `tests/common/mod.rs` holds the 22 kinds the tests use.

**The kind id, role and format are part of the MAC domain and the PRP tweak.** Editing a
format orphans the tokens already planted. Version the kind id instead (`api-key-v2`) and
keep the old descriptor for detection.

## Scanner

The scanner works per window and per layer. It groups free-text carriers by alphabet, finds
runs, and tries candidate windows that start and end on a boundary (a non-alphanumeric byte
or the window edge). It parses candidates against the format and runs MAC verification on
those that parse. Kind extractors cover what isn't free text: PEM armor and DER prefixes for
keys (PKCS#1, PKCS#8, SEC1, SPKI, OpenSSH private and public blobs, certificates' SPKI,
bare key-sized layers), and anchored `$6$…$`, `$5$…$`, `$1$…$`, `$2b$NN$…`, `$y$…$`,
`$argon2id$…$`, `pbkdf2_sha256$N$…$` for hash salts. The
active set adds an Aho-Corasick pass, case-sensitive and ASCII-case-insensitive, with alnum
boundaries. Each window is then decoded (base64/base64url/Basic, hex, percent, JSON escapes)
to `max_depth` 3, with a decoded-byte budget, and every decoded layer is scanned again. Trip
offsets map back into the original bytes (`exact: false` when a layer only maps to a
region). Overlapping trips of the same token are de-duplicated, and a MAC trip wins over an
active-set trip.

**Bounded by `ScanLimits`** (defaults): `max_depth 3`, `min_wrapped_len 16`,
`max_decoded_bytes 4 MiB`, `max_candidates 2M`, `max_windows_per_run 256`,
`max_boundaries_per_run 4096`, `max_slide 0`, `max_trips 10 000`, `context_bytes 24`,
`window_size 1 MiB`, `overlap 64 KiB`. When a budget runs out, the scan sets
`stats.truncated` and logs at `debug`. `ScanStream` buffers at most `window_size + overlap`.

## SIEM export

`ExportMode::Exact` exports the literal strings. `ExportMode::SaltedSha256` (the default)
exports `lowercase_hex(SHA-256(salt ‖ v))`, where `salt` is the bundle's hex salt used as
text and `v` is the candidate. If an entry has `normalisation: ascii_lowercase`, lower-case
`v` first. The bundle includes this procedure in words (`procedure`). Each entry has a
variant (`raw`, `url_encoded`, `basic_auth` for user/password pairs, or `line`, one per PEM
body line of ≥ 16 chars), a `not_after` (TTL, default 90 days, capped by token expiry), and
the placement and token id. `prune_expired` and `withdrawn_since` produce the deletions to
push. `to_csv` neutralises formula injection.
**Caveat:** a salted hash hides high-entropy tokens. It only slows an attacker who
enumerates a low-entropy password or user-name policy offline. Export those as `exact`
only to a SIEM you trust, or don't export them at all.

## Verified against a real system, and what isn't

Verified:
* `sha512_crypt` and `md5_crypt` output equals OpenSSL 3.6.3 `openssl passwd -6/-1` for the
  same salt and password (`tests/hashes.rs`; skipped when `openssl` is missing).
* Minted Ed25519 PEM keys parse with `openssl pkey` ("ED25519 Private-Key").
* Minted bcrypt hashes verify with the `bcrypt` crate.
* NTLM, MySQL 4.1 and PBKDF2-HMAC-SHA256 (RFC 7914) match their published vectors.
* CRC-32 matches its check value, and Luhn its textbook example.

**Not verified this round** (implemented, compiled, not yet run against a reference tool):
RSA, P-256 and OpenSSH keys (`openssl pkey`, `ssh-keygen -y`), `sha256_crypt` (`openssl
passwd -5`), yescrypt and argon2 strings (libxcrypt, `argon2` CLI), RS*/ES* JWT signatures,
and the challenge–response verifiers against captured exchanges.

**Not verified:** every product token shape. The test kinds (`rshk_` API keys, `XKID` access
keys, session-id lengths, connection strings, canary domains) are synthetic, and
`tests/fixtures/illustrative-kinds.yaml` is written from memory and marked UNVERIFIED. Before
planting a token that imitates a real product, capture that product's format from a
reference system. The JWT claim set, `iat` placement inside the issue week, PEM line width
and bcrypt salt-tail convention are reasonable defaults, not observed ones.

## Measured false-positive rate

From `tests/false_positive.rs`, measured on one run:
* 286,000 candidates that parse in their format but aren't tokens, 0 false trips. The
  per-carrier tag bounds sum to at most 0.023 expected.
* 4 MiB of random bytes: 0 candidates, 0 trips.
* 4 MiB of word, hex, base64 and key=value noise: 784,168 candidates, 348,869 MAC
  verifications, 0 trips.

## Known gaps

* The additions of this round (RSA/P-256/OpenSSH keys, `sha256_crypt`, yescrypt, argon2,
  RS*/ES* JWTs, challenge–response and public-key checks, `FileRegistry`) compile but have no
  tests yet and have not been run.
* RSA key components are `num-bigint` values, which have no zeroize support: the private
  exponent and primes of decoy RSA keys stay in memory until freed (they protect nothing
  real, but the derivation secret is the platform key's). HMAC states, derived keys and
  HS* signing keys are zeroised.
* No ES512, EdDSA JWTs, encrypted OpenSSH keys, or P-384/P-521 private keys.
* Challenge–response: no SCRAM, NTLMv1/LM, Kerberos pre-auth or HTTP Digest. A response is
  only matched against known candidate passwords, so a honey password of a placement whose
  user name was not seen and that is absent from the active set is not found.
* `FileRegistry` takes no lock: one process per file.
* `max_slide` defaults to 0, so a token glued to more characters of its own alphabet
  (`abc<token>`) isn't found by MAC unless it is in the active set. Raising `max_slide` costs
  one verification per offset.
* Placement ids must fit the tier (`max_placement`). `micro` kinds hold 1,024 placements and
  no per-actor variation.
* Case-insensitive detection applies only to formats declared `lower`/`upper`. A case change
  to a case-sensitive token doesn't verify, by design.
