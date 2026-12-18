# rsh-tls

A TLS **server** whose wire behaviour comes entirely from data. A decoy's TLS
fingerprint (JARM-style active probing, JA3S/JA4S, record framing, alerts, certificate
shape) is meant to equal a real product's, and every observable choice is read from a
serde `TlsPersona`. Nothing fingerprintable is hard-coded in the engine.

This is a purpose-built handshake and record layer built on audited pure-Rust RustCrypto
primitives (AES, AES-GCM, ChaCha20-Poly1305, 3DES, SHA-1/2, MD5, HMAC, X25519, P-256,
P-384, RSA, ML-KEM through `ml-kem`, finite-field DH through `crypto-bigint`). It uses no
OpenSSL, no ring and no aws-lc. rustls appears only as a
test-time client.

Spike **S1** (docs/08-roadmap.md §3) uses this crate. See "S1 assessment" below.

## Public API

```rust
// Server handshake on any rsh_base::Io. The crate never binds or listens.
pub async fn accept<S: rsh_base::Io>(io: S, persona: &TlsPersona, identity: &ServerIdentity,
    env: &dyn Env) -> Result<(TlsStream<S>, HandshakeInfo), TlsError>;
// Same, with a TLS 1.2 session cache and a post-handshake observer.
pub async fn accept_with<S>(io, &TlsPersona, &ServerIdentity, &dyn Env, &AcceptOptions) -> …;
// Same on shared values (a later renegotiation reuses them instead of copies).
pub async fn accept_shared<S>(io, Arc<TlsPersona>, Arc<ServerIdentity>, Arc<dyn Env>,
    &AcceptOptions) -> …;
AcceptOptions::new().with_session_cache(Arc<SessionCache>).with_observer(Arc<dyn TlsObserver>, ConnInfo);
SessionCache::new(capacity);   // shared, FIFO-evicted store of TLS ≤ 1.2 sessions (ID and ticket)

// TlsStream<S>: AsyncRead + AsyncWrite. Also summary(), get_ref(), get_mut(),
//   renegotiations() -> &[RenegotiationEvent] (raw and parsed ClientHello, outcome),
//   renegotiation_count().
// HandshakeInfo (Serialize): client_hello_raw, client_hello: ClientHelloInfo (every field in
//   wire order: versions, suites, extensions, groups, sig algs, SNI, ALPN, key shares,
//   anomalies), initial_client_hello_raw (after HRR), server_hello_raw, hello_retry, version,
//   cipher_suite, group, signature_scheme, alpn, sni, sni_matched, extended_master_secret,
//   resumed, secure_renegotiation, summary: rsh_base::TlsSummary,
//   keylog: Vec<String> (NSS SSLKEYLOGFILE lines).
// TlsError (Serialize): kind, client_bytes (everything received, bounded), client_hello,
//   client_hello_raw, alert_sent. The persona's reaction has already been carried out.

// In-band upgrade (STARTTLS, RDP, …) behind the shared trait.
pub struct PersonaUpgrader; // impl rsh_base::TlsUpgrader
PersonaUpgrader::new(Arc<TlsPersona>, Arc<ServerIdentity>, Arc<dyn Env>)
    .with_observer(Arc<dyn TlsObserver>)    // handshake_completed / handshake_failed /
                                            // renegotiation (default no-op)
    .with_session_cache(Arc<SessionCache>); // TLS 1.2 resumption across connections

// Identity: chains and keys selected by SNI (exact or *.wildcard), then by suite.
ServerIdentity::single(chain, key) / ServerIdentity::multi(vec![rsa_key, ecdsa_key]);
PrivateKey::{generate_rsa, generate_p256, generate_p384, from_pkcs8_der, to_pkcs8_der};

// Certificate factory.
cert::generate(&ChainTemplate, &dyn Env) -> Result<GeneratedChain, CertError>;
cert::self_signed(&CertTemplate, &dyn Env) -> Result<GeneratedCert, CertError>;
GeneratedChain::{chain_to_send, root_der, certified_key};  cert::to_pem(label, der);
cert::sct_list(&[SctSpec], not_before_unix, &dyn Env) -> Result<Vec<u8>, CertError>;
CertifiedKey::with_sct_list(list) / with_ocsp_response(der);   // TLS-extension SCTs, stapling

// Describer for captured server bytes.
describe::describe_server_bytes(&[u8]) -> FlightDescription; // records, handshake types,
//   ServerHello (version, suite, extension order, ALPN, key-share group, HRR, DOWNGRD
//   sentinel), certificates, alerts, problems
ServerHelloSummary::{parse, extension_types, ja3s_string, ja3s, ja4s};

// JARM-style probes (lab and tests).
probe::{jarm_style_probes, build_client_hello, probe_result, jarm_style_raw};

// Capabilities, for the profile compiler.
implemented_versions(), implemented_cipher_suites(), implemented_groups();
TlsPersona::validate() -> Result<Vec<PersonaWarning>, PersonaError>;
```

Time and randomness come only from `rsh_base::Env`. Handshake I/O deadlines use tokio
timers (`limits.handshake_timeout_ms`, `limits.max_hang_ms`). They bound resources and do
not shape observable output. Post-handshake randomness (TLS 1.1+ CBC IVs, random GCM
nonces, rekeying) comes from an AES-CTR DRBG seeded from `Env`.

## Persona reference

YAML or JSON. Code points can be written as IANA names (`TLS_AES_128_GCM_SHA256`,
`x25519`, `rsa_pss_rsae_sha256`, `application_layer_protocol_negotiation`), as short
aliases (`tls1.2`, `alpn`, `sni`, `ems`, `p-256`), or as numbers (`0xc02f`, `49199`).
Unknown fields are rejected. The complete commented schema is `src/persona.rs`. The
fixtures in `tests/fixtures/` are worked examples.

| Field | Controls |
|---|---|
| `versions`, `cipher_suites`, `groups`, `signature_schemes` | What is accepted, in server preference order |
| `cipher_preference`, `group_preference`, `signature_preference` | `server` or `client` order wins |
| `tls13_without_common_suite` | Client offers 1.3 but no common 1.3 suite: `fail` or `next_version` |
| `tls12_missing_signature_algorithms` | `assume_sha1` (RFC 5246), `first_supported`, `refuse` |
| `dhe` | Enables the `TLS_DHE_RSA_*` suites listed in `cipher_suites` (without it they are skipped with a warning). `params: {mode: named, group: ffdhe2048…8192}` or `{mode: explicit, p, g}` (hex). `negotiate_ffdhe`: pick an RFC 7919 group from the client's `supported_groups` (§4); `on_no_common_ffdhe: skip_dhe\|use_params`. `pad_public_value` (Ys left-padded to \|p\|). `exponent_bits` (0 = RFC 7919 §5.2 size; the TLS 1.3 FFDHE groups use it too) |
| `groups` | Besides x25519/P-256/P-384, TLS 1.3 accepts `ffdhe2048`–`ffdhe8192` and the hybrids `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` (layouts as in draft-ietf-tls-ecdhe-mlkem and rustls) |
| `server_hello.tls12_extensions` / `tls13_extensions` | Exact set and order. Each rule is `{type, when: if_offered\|always, data: hex}` |
| `server_hello.tls12_resumption_extensions` | ServerHello extensions of an abbreviated TLS 1.2 handshake (default: `tls12_extensions`) |
| `server_hello.random` | `random` or `unix_time_prefix` |
| `server_hello.session_id`, `session_id_with_ticket` | `{mode: random, length}`, `empty`, `echo` |
| `server_hello.empty_extensions_block` | `omit` or `empty` (`00 00`) |
| `encrypted_extensions` | TLS 1.3 EncryptedExtensions set and order |
| `hello_retry` | `enabled`, `prefer_server_group`, `cookie_len`, HRR extension order |
| `alpn` | `protocols`, `preference`, `on_no_overlap` (reaction or `continue`) |
| `sni` | `on_unknown` (reaction or `continue`), `ack: matched\|any` |
| `sessions` | TLS 1.2 tickets and lifetime hint; TLS 1.3 ticket count, lifetime, nonce length; ticket length. TLS 1.2 resumption (needs a `SessionCache` from the caller): `tls12_session_id_resumption`, `tls12_ticket_resumption`, `tls12_renew_ticket_on_resumption`, `tls12_session_lifetime` (s, 0 = until evicted), `ems_mismatch` (RFC 7627 §5.3: `continue` = full handshake, or a reaction). Resumption also requires the same version, an offered suite and SNI (RFC 6066 §3) |
| `records` | `max_fragment`, `handshake_fragment`, `coalesce_handshake`, `single_write_flight`, `initial_record_version`, `gcm_explicit_nonce: sequence\|random`, `tls13_compat_ccs: never\|always\|if_client_session_id` |
| `downgrade` | `sentinel` (RFC 8446 DOWNGRD), `honor_fallback_scsv` |
| `post_handshake` | `client_renegotiation: refuse\|secure\|any` (TLS ≤ 1.2; `secure` needs the RFC 5746 binding of the previous handshake), `renegotiation` (reaction when refused; default warning `no_renegotiation`), `heartbeat: ignore\|respond`, `reply_close_notify` |
| `reactions.*` | For each abnormal condition (`not_tls`, `sslv2_hello`, `malformed_hello`, `unsupported_version`, `no_common_cipher`, `no_common_group`, `no_common_signature`, `no_null_compression`, `inappropriate_fallback`, `missing_extension`, `renegotiation_info_mismatch` (RFC 5746 binding wrong or SCSV in a renegotiation; default `handshake_failure`), `unexpected_message`, `bad_record`, `record_overflow`, `bad_record_mac`, `bad_key_exchange`, `bad_finished`, `unimplemented`, `timeout`): `{action: alert, level, description, linger_ms}`, `{action: close}`, `{action: hang, max_ms}` or `{action: continue}` |
| `limits.*` | Handshake timeout, record and message sizes, record counts, empty and warning-alert floods, captured bytes, early-data skip budget, hang cap, `max_renegotiations` (16) |

The defaults are RFC-generic. They describe no product. Extension body generation:
`server_name`, `ec_point_formats`, `renegotiation_info`, `extended_master_secret`,
`session_ticket`, `status_request` (only when an OCSP response is configured), ALPN,
`max_fragment_length`, `record_size_limit`, `supported_versions`, `key_share`, `cookie`
and `supported_groups` are computed. `renegotiation_info` carries the RFC 5746 binding
(`client_verify || server_verify`) in a renegotiation. `signed_certificate_timestamp`
sends the rule's `data`, else the certificate's `sct_list`; in TLS 1.3 an
`encrypted_extensions` rule for it (or for `status_request`) puts it in the leaf
CertificateEntry, in rule order. Any other type is sent with the rule's `data`.
`validate()` refuses types whose behaviour the engine would only pretend to have
(`encrypt_then_mac`, `early_data`, `pre_shared_key`, NPN). It warns about versions,
suites, groups and schemes it will skip.

### Certificate templates (`cert::ChainTemplate`)

`leaf`, `issuers` (leaf-signer first, root last) and `send_root`. Each `CertTemplate`
sets `version` (v1/v3), `serial` (`{mode: random, bytes, positive}` or
`{mode: fixed, hex}`), `signature` (RSA/ECDSA × SHA-1/256/384/512), `rsa_null_params`,
`subject`/`issuer` RDNs in wire order, each with an `encoding` (utf8, printable, ia5,
teletex, visible, bmp), multi-valued RDNs, `validity` (relative/absolute/after-not-before,
UTCTime/GeneralizedTime/auto, truncation), `key` (RSA bits and exponent, P-256, P-384)
and `extensions` in wire order (basicConstraints with optional explicit `cA FALSE`,
keyUsage, EKU, SAN, SKI by SHA-1 or random, AKI, `sct_list` (RFC 6962 §3.3; each SCT
`{mode: raw, hex}` or `{mode: generated, log_id, timestamp: after_not_before\|relative\|absolute,
extensions_hex, signature_algorithm, signature: fixed\|random_ecdsa\|random}`: a generated
SCT has the reference's shape and random signature bytes), and raw DER for anything else).

## Implemented, refused, and verified

| Area | Status | Verified against |
|---|---|---|
| TLS 1.3: AES-128/256-GCM, ChaCha20-Poly1305; x25519, P-256, P-384; HRR (with cookie), compat CCS, NewSessionTicket, KeyUpdate | Implemented | rustls 0.23.49, OpenSSL 3.6.3 `s_client`, RFC 8448 vectors |
| TLS 1.2 ECDHE-RSA/ECDSA with AES-GCM, ChaCha20, AES-CBC SHA/SHA256/SHA384; EMS; tickets | Implemented | rustls, OpenSSL, curl (SecureTransport) |
| TLS 1.2 static-RSA (AES-GCM, AES-CBC) | Implemented, with a Bleichenbacher-safe premaster fallback | OpenSSL |
| TLS 1.0/1.1 CBC (chained IV in 1.0, explicit IV in 1.1), MD5+SHA-1 PRF and signatures | Implemented | OpenSSL (`@SECLEVEL=0`) |
| 3DES suites (`000a`, `c008`, `c012`, `0016`) | Implemented | **Round trip only.** The OpenSSL build here has no 3DES. |
| TLS 1.2/1.0 DHE-RSA (`009e`, `009f`, `ccaa`, `0033`, `0039`, `0067`, `006b`, `0016`) with named FFDHE or explicit groups; TLS 1.3 FFDHE groups | Implemented (persona `dhe`) | **Not run against a client yet** (compile-checked only this round). FFDHE primes checked byte for byte against OpenSSL 3.6.3's |
| TLS 1.3 X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 | Implemented | **Not run against a client yet.** Share layouts taken from rustls 0.23.49 |
| TLS 1.2 abbreviated handshake by session ID and by ticket (shared `SessionCache`), EMS rules | Implemented (persona `sessions`) | **Not run against a client yet** |
| RFC 5746 secure renegotiation, client-initiated, as `refuse`/`secure`/`any` | Implemented (persona `post_handshake`) | **Not run against a client yet** |
| SCT lists in the certificate extension and the TLS extension (1.2 ServerHello, 1.3 CertificateEntry) | Implemented | **Not run against a client yet** |
| Key schedule, record protection | Known-answer tests | RFC 8448 §3 values; TLS PRF values from `openssl kdf TLS1-PRF` |
| Certificates | Generated chains | rustls/webpki and `openssl verify`, byte-level checks of field order and encodings |
| DHE-DSS, SSLv3, CCM, x448, Ed25519/RSA-PSS certificates, TLS 1.3 PSK resumption and 0-RTT, server-initiated renegotiation, client certificates, encrypt-then-MAC, SSLv2-hello negotiation | **Refused.** Skipped at selection with a validation warning (suites, groups, schemes), rejected by validation (extensions), or answered with the persona's reaction (renegotiation, SSLv2 hello). Never accepted by accident. | — |

Tests: `cargo test` runs unit tests (codec, codes, hello parser, CBC/AEAD round trips,
DER), 13 known-answer tests, rustls interop (11), OpenSSL/curl interop (9, skipped when
the tools are absent), JARM-style determinism and persona reflection (8), certificate
factory (8), and hostile input (17, including proptest over arbitrary and mutated
hellos and records, flood and size limits, timeout and hang caps). Fixtures in
`tests/fixtures/illustrative-*` are made up and say so on their first line.

## S1 assessment (how close this gets to a real stack's fingerprint)

What the engine can reproduce exactly when the persona carries the right values:

- Everything JARM, JA3S and JA4S read: version, cipher-suite choice and preference, the
  set and order of ServerHello extensions, ALPN choice, key-share group, HRR behaviour,
  failure versus answer per probe. This includes "1.3 offered without 1.3 suites", which
  the persona decides.
- Alerts versus silent close versus hang for each abnormal condition, and the record
  version of early alerts.
- Record framing: fragment sizes, coalescing, one write versus one write per record, GCM
  explicit nonce style, TLS 1.3 compat CCS.
- Certificate shape: RDN order, string types, serial length, validity encoding, extension
  order, key size, signature algorithm.

What limits equality today:

1. **No reference captures yet.** Every persona shipped here is illustrative. Equality
   with Windows Schannel or an appliance can only be shown by the lab: capture the
   reference, compile a persona, compare JARM/JA3S/JA4S and byte-level flights.
   `describe` and `probe` provide the comparison tooling.
2. **Missing features that real stacks have.** Certificate-request flights, CCM,
   encrypt-then-MAC, DHE-DSS, TLS 1.3 PSK resumption and server-initiated renegotiation.
   A product that uses one of these on a probe path cannot be matched until it is
   implemented. DHE/FFDHE, ML-KEM hybrids, TLS 1.2 resumption and client renegotiation are
   implemented but not yet interop-tested.
3. **Properties outside this layer.** TCP/IP behaviour (window, options, segmentation
   beyond write grouping) belongs to rsh-netstack. Timing of the server's answer is not
   modelled.
4. **Unverified details.** The exact JARM tool's hellos differ from ours: our probes
   follow JARM's structure but are not byte-identical, and the result string is not a
   JARM hash. Our JA4S follows the published description and has not been compared with
   the reference implementation.

Verdict: equality for both S1 targets is plausible for the ServerHello-level
fingerprints and alert behaviour, given lab captures. DHE, ML-KEM hybrids, TLS 1.2
resumption and renegotiation now exist as persona options. They still have to be
validated against real clients and reference captures before a persona that relies on them
is trusted.

## Known gaps and follow-ups

- DHE, FFDHE groups, the ML-KEM hybrids, TLS 1.2 resumption, renegotiation and SCT lists
  were written in a round that allowed no new tests. They compile, but none has been
  exercised against rustls or OpenSSL. Interop tests are the first follow-up: OpenSSL
  `s_client -sess_out/-sess_in`, `-reconnect`, `R` for renegotiation, `-groups
  X25519MLKEM768`, `-cipher DHE-RSA-…`, `-ct`.
- The session cache is in memory and per process: TTL by `tls12_session_lifetime`, FIFO
  eviction at capacity. There is no TLS 1.3 PSK resumption and no server-initiated
  renegotiation (HelloRequest).
- With the borrowing `accept`, a renegotiation draws randomness from a DRBG seeded from the
  handshake's `Env`, and time from that `Env`'s clock advanced by tokio's monotonic clock.
  Use `accept_shared` (as `PersonaUpgrader` does) to keep the caller's `Env`.
- Renegotiation is handled in the stream's read path. A renegotiation that the client
  starts while application data is pending interleaves with it, as RFC 5246 allows. The
  server never starts one itself.
- A lab harness that runs the real JARM, JA4S and ja3 tools against reference and decoy.
- 3DES has no independent interop test on this machine.
- CBC decryption checks padding and MAC with uniform errors but is not Lucky13
  constant-time. Acceptable for a decoy, noted for completeness.
