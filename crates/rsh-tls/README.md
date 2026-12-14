# rsh-tls

A TLS **server** whose wire behaviour comes entirely from data. A decoy's TLS
fingerprint (JARM-style active probing, JA3S/JA4S, record framing, alerts, certificate
shape) is meant to equal a real product's, and every observable choice is read from a
serde `TlsPersona`. Nothing fingerprintable is hard-coded in the engine.

This is a purpose-built handshake and record layer built on audited pure-Rust RustCrypto
primitives (AES, AES-GCM, ChaCha20-Poly1305, 3DES, SHA-1/2, MD5, HMAC, X25519, P-256,
P-384, RSA). It uses no OpenSSL, no ring and no aws-lc. rustls appears only as a
test-time client.

Spike **S1** (docs/08-roadmap.md §3) uses this crate. See "S1 assessment" below.

## Public API

```rust
// Server handshake on any rsh_base::Io. The crate never binds or listens.
pub async fn accept<S: rsh_base::Io>(io: S, persona: &TlsPersona, identity: &ServerIdentity,
    env: &dyn Env) -> Result<(TlsStream<S>, HandshakeInfo), TlsError>;

// TlsStream<S>: AsyncRead + AsyncWrite. Also summary(), get_ref(), get_mut().
// HandshakeInfo (Serialize): client_hello_raw, client_hello: ClientHelloInfo (every field in
//   wire order: versions, suites, extensions, groups, sig algs, SNI, ALPN, key shares,
//   anomalies), initial_client_hello_raw (after HRR), server_hello_raw, hello_retry, version,
//   cipher_suite, group, signature_scheme, alpn, sni, sni_matched, extended_master_secret,
//   summary: rsh_base::TlsSummary, keylog: Vec<String> (NSS SSLKEYLOGFILE lines).
// TlsError (Serialize): kind, client_bytes (everything received, bounded), client_hello,
//   client_hello_raw, alert_sent. The persona's reaction has already been carried out.

// In-band upgrade (STARTTLS, RDP, …) behind the shared trait.
pub struct PersonaUpgrader; // impl rsh_base::TlsUpgrader
PersonaUpgrader::new(Arc<TlsPersona>, Arc<ServerIdentity>, Arc<dyn Env>)
    .with_observer(Arc<dyn TlsObserver>);   // handshake_completed / handshake_failed

// Identity: chains and keys selected by SNI (exact or *.wildcard), then by suite.
ServerIdentity::single(chain, key) / ServerIdentity::multi(vec![rsa_key, ecdsa_key]);
PrivateKey::{generate_rsa, generate_p256, generate_p384, from_pkcs8_der, to_pkcs8_der};

// Certificate factory.
cert::generate(&ChainTemplate, &dyn Env) -> Result<GeneratedChain, CertError>;
cert::self_signed(&CertTemplate, &dyn Env) -> Result<GeneratedCert, CertError>;
GeneratedChain::{chain_to_send, root_der, certified_key};  cert::to_pem(label, der);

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
| `server_hello.tls12_extensions` / `tls13_extensions` | Exact set and order. Each rule is `{type, when: if_offered\|always, data: hex}` |
| `server_hello.random` | `random` or `unix_time_prefix` |
| `server_hello.session_id`, `session_id_with_ticket` | `{mode: random, length}`, `empty`, `echo` |
| `server_hello.empty_extensions_block` | `omit` or `empty` (`00 00`) |
| `encrypted_extensions` | TLS 1.3 EncryptedExtensions set and order |
| `hello_retry` | `enabled`, `prefer_server_group`, `cookie_len`, HRR extension order |
| `alpn` | `protocols`, `preference`, `on_no_overlap` (reaction or `continue`) |
| `sni` | `on_unknown` (reaction or `continue`), `ack: matched\|any` |
| `sessions` | TLS 1.2 tickets and lifetime hint; TLS 1.3 ticket count, lifetime, nonce length; ticket length |
| `records` | `max_fragment`, `handshake_fragment`, `coalesce_handshake`, `single_write_flight`, `initial_record_version`, `gcm_explicit_nonce: sequence\|random`, `tls13_compat_ccs: never\|always\|if_client_session_id` |
| `downgrade` | `sentinel` (RFC 8446 DOWNGRD), `honor_fallback_scsv` |
| `post_handshake` | `renegotiation` reaction (default warning `no_renegotiation`), `heartbeat: ignore\|respond`, `reply_close_notify` |
| `reactions.*` | For each abnormal condition (`not_tls`, `sslv2_hello`, `malformed_hello`, `unsupported_version`, `no_common_cipher`, `no_common_group`, `no_common_signature`, `no_null_compression`, `inappropriate_fallback`, `missing_extension`, `unexpected_message`, `bad_record`, `record_overflow`, `bad_record_mac`, `bad_key_exchange`, `bad_finished`, `unimplemented`, `timeout`): `{action: alert, level, description, linger_ms}`, `{action: close}`, `{action: hang, max_ms}` or `{action: continue}` |
| `limits.*` | Handshake timeout, record and message sizes, record counts, empty and warning-alert floods, captured bytes, early-data skip budget, hang cap |

The defaults are RFC-generic. They describe no product. Extension body generation:
`server_name`, `ec_point_formats`, `renegotiation_info`, `extended_master_secret`,
`session_ticket`, `status_request` (only when an OCSP response is configured), ALPN,
`max_fragment_length`, `record_size_limit`, `supported_versions`, `key_share`, `cookie`
and `supported_groups` are computed. Any other type is sent with the rule's `data`.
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
keyUsage, EKU, SAN, SKI by SHA-1 or random, AKI, and raw DER for anything else).

## Implemented, refused, and verified

| Area | Status | Verified against |
|---|---|---|
| TLS 1.3: AES-128/256-GCM, ChaCha20-Poly1305; x25519, P-256, P-384; HRR (with cookie), compat CCS, NewSessionTicket, KeyUpdate | Implemented | rustls 0.23.49, OpenSSL 3.6.3 `s_client`, RFC 8448 vectors |
| TLS 1.2 ECDHE-RSA/ECDSA with AES-GCM, ChaCha20, AES-CBC SHA/SHA256/SHA384; EMS; tickets | Implemented | rustls, OpenSSL, curl (SecureTransport) |
| TLS 1.2 static-RSA (AES-GCM, AES-CBC) | Implemented, with a Bleichenbacher-safe premaster fallback | OpenSSL |
| TLS 1.0/1.1 CBC (chained IV in 1.0, explicit IV in 1.1), MD5+SHA-1 PRF and signatures | Implemented | OpenSSL (`@SECLEVEL=0`) |
| 3DES suites (`000a`, `c008`, `c012`) | Implemented | **Round trip only.** The OpenSSL build here has no 3DES. |
| Key schedule, record protection | Known-answer tests | RFC 8448 §3 values; TLS PRF values from `openssl kdf TLS1-PRF` |
| Certificates | Generated chains | rustls/webpki and `openssl verify`, byte-level checks of field order and encodings |
| DHE, SSLv3, CCM, x448/FFDHE/ML-KEM hybrids, Ed25519/RSA-PSS certificates, PSK resumption and 0-RTT, TLS 1.2 session resumption, renegotiation, client certificates, encrypt-then-MAC, SSLv2-hello negotiation | **Refused.** Skipped at selection with a validation warning (suites, groups, schemes), rejected by validation (extensions), or answered with the persona's reaction (renegotiation, SSLv2 hello). Never accepted by accident. | — |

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
2. **Missing features that real stacks have.** DHE suites and FFDHE groups (older
   Schannel and many appliances offer `TLS_DHE_RSA_*`), ML-KEM hybrid groups (current
   Schannel and OpenSSL 3.5+ answer with `X25519MLKEM768`), session resumption,
   renegotiation (Schannel accepts it on some configurations), certificate-request
   flights, CCM and encrypt-then-MAC. A product that uses one of these on a probe path
   cannot be matched until it is implemented.
3. **Properties outside this layer.** TCP/IP behaviour (window, options, segmentation
   beyond write grouping) belongs to rsh-netstack. Timing of the server's answer is not
   modelled.
4. **Unverified details.** The exact JARM tool's hellos differ from ours: our probes
   follow JARM's structure but are not byte-identical, and the result string is not a
   JARM hash. Our JA4S follows the published description and has not been compared with
   the reference implementation.

Verdict: equality for both S1 targets is plausible for the ServerHello-level
fingerprints and alert behaviour, given lab captures. Two cases need follow-up work
before they can match: products that negotiate DHE or ML-KEM on common probes, and any
fingerprint that depends on resumption or renegotiation.

## Known gaps and follow-ups

- Implement DHE + FFDHE, X25519MLKEM768 (pure-Rust ML-KEM), TLS 1.2 session-ID
  resumption, and secure renegotiation as persona options.
- Optional OCSP stapling exists (`CertifiedKey::ocsp_response`). There are no SCT lists.
- A lab harness that runs the real JARM, JA4S and ja3 tools against reference and decoy.
- 3DES has no independent interop test on this machine.
- CBC decryption checks padding and MAC with uniform errors but is not Lucky13
  constant-time. Acceptable for a decoy, noted for completeness.
