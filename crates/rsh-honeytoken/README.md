# rsh-honeytoken

Mints honeytokens that look like real secrets, keeps no state it doesn't need, and finds
them wherever they turn up later: in a captured session, a log line, a credential attempt,
or a hit on a canary URL or DNS name. The crate is standalone (it depends only on `rsh-base`
and external crates) and synchronous, but for one asynchronous entry point that runs a
credential check on Tokio's blocking pool.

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
scanner.check_credential_report(&captured_credential) -> CredentialReport;  // { trips, not_all_tried, not_tried }
scanner.check_credential_async(captured_credential).await -> CredentialReport; // spawn_blocking
scanner.decode_canary_hit("x4f…q.cdn-telemetry.example") -> Vec<TokenTrip>;
scanner.verify_candidate(kind, role, bytes) -> Option<TokenTrip>;

// SIEM export (no key needed by the SIEM)
let bundle: DetectionExport = export(&tokens, &[(&user, &pass)], &ExportOptions::default(), env.as_ref());
bundle.matches(observed, now); bundle.prune_expired(now); bundle.withdrawn_since(&old); bundle.to_csv();

// Helpers for the decoy application
minter.kind_secret(kind, key_id, "jwt-signing", 32)?;   // HS* key the decoy app needs to accept its JWTs
minter.decoy_key_pair(kind, key_id)?;                   // RS*/ES*/EdDSA JWT kinds: DecoyKeyPair { algorithm, private_pem, public_pem, jwk }
minter.layout(kind, role) / minter.max_placement(kind) / minter.discriminator_code(key, label, bits)

// Registry storage (RegistryRecord persistence)
let reg = FileRegistry::open(path)?;                    // or open_with(path, FileRegistryLimits), MemoryRegistry::new()
reg.put(rec)?; reg.get(&token_id)?; reg.remove(&token_id)?; reg.records()?; reg.active_set(now)?;
reg.prune_expired(now)?; reg.by_placement(kind, placement)?; reg.compact()?;  // trait RegistryStore (compact: FileRegistry)
scanner.with_challenge_budget(4096)                     // candidates tried per challenge-response credential
    .with_sealed_key_budget(1536, 48)                   // bcrypt rounds for encrypted keys: burst, per second
    .with_kerberos_iterations(vec![10_000])             // counts the decoy KDCs announce, besides the defaults
    .with_derivation_budget(2_000_000)                  // key-derivation rounds one exchange may cost
    .with_shared_derivation_budget(20_000_000, 2_000_000); // rounds of all exchanges: burst, per second
```

`FileRegistry` is a JSON-lines journal (`{"op":"put","record":…}` / `{"op":"remove",…}`),
mode 0600, fsync per append. A torn last line (a crash mid-append) is cut off at open; any
other malformed line is an error and the file is left alone. It is compacted (temporary file
then rename) when it exceeds `compact_ratio` times the live records, or would pass the size
limit; bounded by `max_file_bytes` (1 GiB, read and written), `max_line_bytes` (1 MiB, without
the newline) and `max_records` (1 000 000).

**One owner per journal.** `open` takes an exclusive advisory lock on `<journal>.lock` and,
on Unix, on the journal itself, and holds both until the registry is dropped (which unlocks
them explicitly: a child process being started holds duplicates of the descriptors). A second
`open`, in the same process or another, fails with "… is in use", also when the lock file has
been removed. `put`, `remove` and `compact` are refused once the journal or the lock file is
no longer the file that was locked; open the registry again. The empty lock file stays.

**What `open` accepts (Unix).** Journal and lock file must be regular files of the process's
effective user, and the lock file must not be a symbolic link (the journal may be: it is
resolved first). The directory that holds the journal (after links are resolved) must belong
to the process's effective user or to root, and must not be writable by everybody unless it
has the sticky bit; a directory its group can write to is logged and used. A journal that does
not exist yet is not created in a directory that is refused. Access that group
or others have to a file is removed at once, and a leftover
`<journal>.compact.tmp` is deleted. Files are opened without blocking, so a FIFO or a device
planted there fails the open instead of hanging it. If an append fails and removing the
partial line fails too, the next change rewrites the journal instead of appending to it.
After a cut, the descriptor is moved to the new end: macOS holds a write against the file
size limit from the descriptor's position, and would refuse later lines that fit.

`TokenTrip { kind, class, role, placement, discriminator, key_id, key_standing, tier,
issued_week, location { offset, length, exact }, transformations, context, method (mac |
active_set), token_id, field }`. `context` is redacted: `prefix«redacted kind/role»suffix`,
with non-printable bytes escaped. `transformations` lists the layers peeled off, outermost
first: `base64`, `base64_url`, `basic_auth`, `hex`, `url_encoded`, `json_escaped`,
`case_changed`, `pem_armor`, `der`, `ssh_wire`, `challenge_response`.

`check_credential` covers plaintext passwords, user names and hashes, public keys (the SSH
blob, its base64 and its fingerprint are scanned for key carriers) and challenge–response
captures: `cram-md5`, `apop`, `ntlmv2`/`netntlmv2`, `ntlmv1`, `ntlmv1-ess`, `lm`,
`mysql_native_password`, `caching_sha2_password`, `postgres-md5`, `scram-sha-1|256|512[-plus]`,
`http-digest-<algorithm>` and `kerberos-pa-enc-timestamp-<etype>` (rc4-hmac, aes128/256 with
SHA-1 and with SHA-2); the module documentation of `challenge` gives the shape of each. SCRAM
passwords are tried as they are and, where SASLprep changes them, prepared. LM is computed for
ASCII passwords, cut at 14 characters as the clients that send a response for longer ones do. A response is
verified against candidate honey passwords: those re-sealed from the sibling carriers of a
user name that verified by MAC, then the active set's passwords (unexpired, those of records
naming the offered user first), within `challenge_budget` candidates and `derivation_budget`
key-derivation rounds, compared in constant time.

**"No match" or "not tried".** `CredentialReport::not_all_tried` is set when something that
could have matched was not tried, and `not_tried` (`NotTried`, serialised in snake case) says
why: `budget`, `unknown_scheme`, `oversized` (challenge or response over 64 KiB),
`digest_body_not_captured` (HTTP Digest `qop=auth-int`: the response covers the request body,
which the capture does not carry), `capture` (a Digest capture that does not split into its
fields, or splits in more than 64 ways, of which the first 64 are tried), `scram_server_first`
(no server-first message, or what reads as two: a client naming its extensions `r`, `s`, `i`),
`scram_iterations` (zero or more than 1,000,000), `lm_password` (a candidate with characters
that depend on the client's code page), `scan_truncated` and `failed`. Without the flag, an
empty result means that no candidate the scanner knows made the response; with it, it means
only that none of those tried did. `check_credential` returns the trips without the flag.

**Cost.** A candidate costs the SCRAM iteration count (twice where SASLprep changes the
password), for Kerberos AES the sum of the counts tried (4096 for SHA-1, 32768 for SHA-2, and
those added with `with_kerberos_iterations`, at most four), one round per way of splitting a
Digest capture, and one otherwise. With the default derivation budget that is 488 candidates
for Kerberos SHA-1 and 61 for SHA-2. Candidates that cost more than one round
also draw on a token bucket that the scanner and its clones share (20,000,000 rounds at once,
refilled at 2,000,000 per second of `Env::monotonic`), so that many requests together cannot
take more than that; single-round schemes are not affected by it.

NTLMv2 upper-cases the user name one character for one (`ß` stays), and also tries the full
case mapping (`SS`), which impacket uses (`user.upper()` in its `NTOWFv2`). MS-NLMP 3.3.2
writes `Uppercase(User)` there.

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
  ES256|ES384|ES512|EdDSA`, `header`, `claims` (`{ name, value }` or `{ name, from: jti|issued_at|
  not_before|expiry }`, in that order), `lifetime_secs`, `signing_secret?` (HS* only: its
  UTF-8 bytes are the HMAC key; otherwise derived from the platform key, see
  `Minter::kind_secret`), `rsa_bits?` (RS* only: 2048, 3072, 4096). RS*/ES*/EdDSA keys are derived
  per platform key; `Minter::decoy_key_pair` hands the decoy application its key pair.
* `private_key`: `algorithm: ed25519_pkcs8 | ed25519_openssh | rsa_pkcs1 | rsa_pkcs8 |
  rsa_openssh | ecdsa_p256_sec1 | ecdsa_p256_pkcs8 | ecdsa_p256_openssh` and the same three
  forms for `p384` and `p521`, `bits?` (RSA: 2048, 3072, 4096), `comment?` (OpenSSH),
  `line_width?` (64; 70 for OpenSSH), `passphrase?` and `kdf_rounds?` (OpenSSH only:
  the key is written encrypted as `ssh-keygen` writes it, `aes256-ctr` with `bcrypt`, 24 rounds
  unless set, 1 to 64; the passphrase is a secret of the deployment). The carrier is the
  Ed25519 seed, the EC scalar (d − 1) or, for RSA, the top 258 bits of the modulus
  (`0b11 ‖ carrier`, primes drawn so that n starts with them), so the **public key alone**
  identifies the token. Each key also yields an exact `public_key` value (base64 of the SSH
  public blob) for `authorized_keys`. The PEM parses but the key belongs to nobody.
  The scanner opens an encrypted key with the descriptor's passphrase when its rounds are the
  descriptor's or what `ssh-keygen` writes by itself (16 up to OpenSSH 9.2, 24 in 9.6 and
  10.0); derivations are bounded (see Scanner). One re-encrypted under another passphrase,
  or with other rounds (`ssh-keygen -a`), is recognised only through its public half (RSA by its modulus, the others
  through the active set).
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
`window_size 1 MiB`, `overlap 64 KiB`, `max_key_derivations 4`. When a budget runs out, the
scan sets `stats.truncated` and logs at `debug`. `ScanStream` buffers at most
`window_size + overlap`.

**Encrypted keys** cost a bcrypt derivation each (tens of milliseconds), and the input
chooses how many there are. A window makes at most `max_key_derivations`, all layers and
kinds together, and all scans of a scanner and its clones draw on a bucket of bcrypt rounds
(1,536 at once and 48 a second, `with_sealed_key_budget`). `ScanStats.key_derivations` counts
those made, `keys_not_tried` the keys left closed, with `truncated` set; a credential check
then says `NotTried::Budget`. Someone who floods the scanner with sealed blobs can therefore
delay the recognition of a sealed key: the public half and the active set do not depend on
the budget.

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

Checked against independent implementations:

* **Challenge–response** (`tests/credentials.rs`, `tests/fixtures/vectors.json`, 108
  exchanges, and `vectors-extra.json`, 30): smtplib (CRAM-MD5), poplib (APOP), impacket
  (NTLMv1, NTLMv1-ESS, LM including passwords over 14 characters, NTLMv2, Kerberos RC4 and
  AES), PyMySQL (both MySQL plugins), passlib (PostgreSQL md5), scramp 1.4.5 (SCRAM, both
  capture shapes, and SASLprep of a soft hyphen, a no-break space and a Roman numeral),
  requests (HTTP Digest), MIT libkrb5 1.20.1 (Debian `1.20.1-2+deb12u5`, the four AES types,
  default and another iteration count). The exchanges without SASLprep of a password it
  changes are the RFC 5802 formula computed with hashlib.
* **The registry's lock and file checks** (`tests/store.rs`, Linux and macOS): reopening
  while other processes are started, a removed lock file, planted FIFOs, links and a device,
  an append cut short by a file size limit, and a torn line that reaches past the limit.
  The FIFOs are made with the POSIX `mkfifo` utility. The whole crate was run on macOS
  (arm64); only this test file was also run on Linux, as a static build in a Debian 13
  container with dash and an unprivileged user. The SHA-512-256 Digest exchanges have
  no library: they are the RFC 7616 formula computed with Python's hashlib.
* **Password hashes** (a unit test in `kinds/hash.rs`, 123 values): libxcrypt
  (sha512/sha256/md5 crypt, yescrypt), argon2-cffi (all three variants), python-bcrypt,
  passlib (PBKDF2-SHA256 Django format, MySQL 4.1), impacket (NTLM). `tests/hashes.rs` also
  compares with `openssl passwd`.
* **Private keys** (`tests/keys.rs`, OpenSSL 3.0.13 and `ssh-keygen` of OpenSSH 9.6p1): all
  fourteen algorithms parse, and the public key derived by the tool is the one the token is
  recognised by; RSA 2048 and 3072. Encrypted OpenSSH keys of Ed25519, RSA and the three EC
  curves open with `ssh-keygen -y -P` and not with a wrong passphrase, and are still
  recognised after `ssh-keygen -p` has written them again under its own salt.
* **JWT signatures** (`tests/keys.rs`): HS256/384/512, RS256/384/512, ES256/384/512 and EdDSA
  verify with `openssl`, and the decoy's key pair and JWK match each other.
* CRC-32, Luhn and PBKDF2-HMAC-SHA256 (RFC 7914) match published values.

`tests/keys.rs` and `tests/hashes.rs` skip what needs a tool that isn't installed. The
vectors are regenerated in a container, with the command at the top of
`tests/fixtures/make_vectors.py`.

**Not verified:**

* Every exchange above comes from a client library, not from a capture of a real client
  against a real server, and the capture shapes are those of this workspace's engines.
* Every product token shape. The test kinds (`rshk_` API keys, `XKID` access keys,
  session-id lengths, connection strings, canary domains) are synthetic, and
  `tests/fixtures/illustrative-kinds.yaml` is written from memory and marked UNVERIFIED.
  Before planting a token that imitates a real product, capture that product's format from a
  reference system. The JWT claim set, `iat` placement inside the issue week, PEM line width
  and bcrypt salt-tail convention are reasonable defaults, not observed ones.
* No server has been configured with a minted key or hash and logged into (sshd, a shadow
  file).
* The `ß` case against a Windows client; the two forms are computed by the test itself.
* Refusing a registry file of another user is tested on the comparison only (creating such a
  file needs root).

## Measured false-positive rate

From `tests/false_positive.rs`, measured on one run:
* 286,000 candidates that parse in their format but aren't tokens, 0 false trips. The
  per-carrier tag bounds sum to at most 0.023 expected.
* 4 MiB of random bytes: 0 candidates, 0 trips.
* 4 MiB of word, hex, base64 and key=value noise: 784,168 candidates, 348,869 MAC
  verifications, 0 trips.

## Known gaps

* RSA key components are `num-bigint` values, which have no zeroize support: the private
  exponent and primes of decoy RSA keys stay in memory until freed (they protect nothing
  real, but the derivation secret is the platform key's). HMAC states, derived keys and
  HS* signing keys are zeroised.
* Challenge–response: a response is only matched against known candidate passwords, so a
  honey password of a placement whose user name was not seen and that is absent from the
  active set is not found. The Kerberos capture holds the salt but not the string-to-key
  parameters: a count other than the default has to be configured
  (`with_kerberos_iterations`), and the report does not say when a count is unknown. The FAST
  encrypted challenge is not supported, and HTTP Digest `qop=auth-int` cannot be checked. LM
  is not computed for non-ASCII passwords.
* Encrypted keys are OpenSSH `aes256-ctr`/`bcrypt` only; encrypted PKCS#8 and legacy
  `DEK-Info` PEM are neither written nor opened. A key sealed again with rounds other than
  the descriptor's, 16 or 24 is not opened.
* The registry lock is advisory: it stops another `FileRegistry`, not other programs, and
  is only as good as the file system's locking. Outside Unix there are no owner, mode or
  file-type checks and the journal itself is not locked. The check that a file was not
  replaced is made before each change, not atomically with it. Only the journal's own
  directory is checked, not those above it, and only its owner and mode (no ACL).
* Records stored `without_values` cannot be candidates for a challenge–response, and do not
  set `not_all_tried`.
* `max_slide` defaults to 0, so a token glued to more characters of its own alphabet
  (`abc<token>`) isn't found by MAC unless it is in the active set. Raising `max_slide` costs
  one verification per offset.
* Placement ids must fit the tier (`max_placement`). `micro` kinds hold 1,024 placements and
  no per-actor variation.
* Case-insensitive detection applies only to formats declared `lower`/`upper`. A case change
  to a case-sensitive token doesn't verify, by design.
