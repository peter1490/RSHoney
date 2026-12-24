# rsh-tls

A TLS **server** whose wire behaviour comes entirely from data. A decoy's TLS
fingerprint (JARM-style active probing, JA3S/JA4S, record framing, alerts, certificate
shape) is meant to equal a real product's, and every observable choice is read from a
serde `TlsPersona`. Nothing fingerprintable is hard-coded in the engine.

This is a purpose-built handshake and record layer built on audited pure-Rust RustCrypto
primitives (AES, AES-GCM, AES-CCM, ARIA, Camellia, ChaCha20-Poly1305, 3DES, SHA-1/2, MD5,
HMAC, X25519, X448, P-256, P-384, P-521, RSA, ML-KEM through `ml-kem`, finite-field DH
through `crypto-bigint`). It uses no OpenSSL, no ring and no aws-lc. rustls appears only as
a test-time client.

Spike **S1** (docs/08-roadmap.md §3) uses this crate. See "S1 assessment" below.

## Public API

```rust
// Server handshake on any rsh_base::Io. The crate never binds or listens.
pub async fn accept<S: rsh_base::Io>(io: S, persona: &TlsPersona, identity: &ServerIdentity,
    env: &dyn Env) -> Result<(TlsStream<S>, HandshakeInfo), TlsError>;
// Same, with a session cache and a post-handshake observer.
pub async fn accept_with<S>(io, &TlsPersona, &ServerIdentity, &dyn Env, &AcceptOptions) -> …;
// Same on shared values (a later renegotiation reuses them instead of copies).
pub async fn accept_shared<S>(io, Arc<TlsPersona>, Arc<ServerIdentity>, Arc<dyn Env>,
    &AcceptOptions) -> …;
AcceptOptions::new().with_session_cache(Arc<SessionCache>).with_observer(Arc<dyn TlsObserver>, ConnInfo);
SessionCache::new(capacity);   // shared, FIFO-evicted: TLS ≤ 1.2 sessions and TLS 1.3 tickets
    .with_max_bytes(bytes)     // default SessionCache::DEFAULT_MAX_BYTES, 1 MiB; .bytes()

// TlsStream<S>: AsyncRead + AsyncWrite. Also summary(), get_ref(), get_mut(),
//   renegotiations() -> &[RenegotiationEvent] (raw and parsed ClientHello, outcome, and
//   `server_requested`: it answers our HelloRequest; bounded, see "What a hello can make the
//   engine hold"), renegotiation_count().
// HandshakeInfo (Serialize): client_hello_raw, client_hello: ClientHelloInfo (every field in
//   wire order: versions, suites, extensions, groups, sig algs, SNI, the first 64 ALPN names
//   and key shares, anomalies), initial_client_hello_raw (after HRR), server_hello_raw, hello_retry, version,
//   cipher_suite, group, signature_scheme, alpn, sni, sni_matched, extended_master_secret,
//   resumed, secure_renegotiation, summary: rsh_base::TlsSummary. For a hello in the SSL 2.0
//   framing client_hello_raw is the whole record with its two-byte header, and
//   client_hello.anomalies is [Sslv2Framing],
//   keylog: Vec<String> (NSS SSLKEYLOGFILE lines).
// TlsError (Serialize): kind, client_bytes (everything received, bounded), client_hello,
//   client_hello_raw, alert_sent. The persona's reaction has already been carried out.

// In-band upgrade (STARTTLS, RDP, …) behind the shared trait.
pub struct PersonaUpgrader; // impl rsh_base::TlsUpgrader
PersonaUpgrader::new(Arc<TlsPersona>, Arc<ServerIdentity>, Arc<dyn Env>)
    .with_observer(Arc<dyn TlsObserver>)    // handshake_completed / handshake_failed /
                                            // renegotiation (default no-op)
    .with_session_cache(Arc<SessionCache>); // resumption across connections (TLS 1.2 and 1.3)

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
// A TLS 1.3 observer client for the lab: it reads the server's flight and hands over the keys,
// so that what follows can be sent wrongly on purpose.
probe::{ClientShare, read_first_flight, read_flight_keys, ClientKeys};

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
| `group_tuples`, `equal_group_preference` | TLS 1.3 groups of equal standing, best tuple first (OpenSSL 3.5). A usable share is taken from the first tuple holding a group the client lists, else a retry asks for one of that tuple. `equal_group_preference` (unset: `group_preference`) says whose order decides within a tuple, and for the TLS ≤ 1.2 ECDHE curve. No tuples: every group stands alone |
| `tls12_certificate_needs_signature` | TLS ≤ 1.2: a certificate whose key no offered `signature_algorithms` entry fits serves no suite, static RSA included (off) |
| `tls13_without_common_suite` | Client offers 1.3 but no common 1.3 suite: `fail` or `next_version` |
| `tls12_missing_signature_algorithms` | `assume_sha1` (RFC 5246), `first_supported`, `refuse` (suites that sign are passed over; static RSA still serves), `refuse_handshake` (nothing serves; `no_common_signature`) |
| `tls12_missing_supported_groups` | A TLS ≤ 1.2 hello without `supported_groups`: `any_group` (default: the persona's first curve) or `no_ecdhe` |
| `tls12_unoffered_ecdsa_curve` | The ECDSA certificate's curve is not in the client's `supported_groups`: `use` (default) or `skip` (no `ECDHE_ECDSA` suite with it) |
| `dhe` | Enables the `TLS_DHE_RSA_*` suites listed in `cipher_suites` (without it they are skipped with a warning). `params: {mode: named, group: ffdhe2048…8192}` or `{mode: explicit, p, g}` (hex). `negotiate_ffdhe`: pick an RFC 7919 group from the client's `supported_groups` (§4); `on_no_common_ffdhe: skip_dhe\|use_params`. `pad_public_value` (Ys left-padded to \|p\|). `exponent_bits` (0 = RFC 7919 §5.2 size; the TLS 1.3 FFDHE groups use it too). `anonymous: [{max_key_bits, params}]`: the parameters of `DH_anon` suites where they differ, by the strength of the suite's cipher (112 for 3DES; an entry without `max_key_bits` takes the rest) |
| `groups` | Besides x25519, x448, secp256r1, secp384r1 and secp521r1, TLS 1.3 accepts `ffdhe2048`–`ffdhe8192` and the hybrids `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` (layouts as in draft-ietf-tls-ecdhe-mlkem and rustls) |
| `server_hello.tls12_extensions` / `tls13_extensions` | Exact set and order. Each rule is `{type, when: if_offered\|always, data: hex}` |
| `server_hello.tls12_resumption_extensions` | ServerHello extensions of an abbreviated TLS 1.2 handshake (default: `tls12_extensions`) |
| `recognised_extensions`, `refused_extensions` | The ClientHello extension types the server reads (a second copy of one is refused also under `duplicate_unknown_extension: continue`; default: the types this engine knows), and those it refuses outright (`reactions.refused_extension`) |
| `server_hello.random` | `random` or `unix_time_prefix` |
| `server_hello.session_id`, `session_id_with_ticket` | `{mode: random, length}`, `empty`, `echo` |
| `server_hello.empty_extensions_block` | `omit` or `empty` (`00 00`) |
| `encrypted_extensions`, `omit_supported_groups_if_preferred` | TLS 1.3 EncryptedExtensions set and order; the flag leaves `supported_groups` out when the negotiated group is the first of the list that would be sent (off) |
| `hello_retry` | `enabled`, `prefer_server_group`, `cookie_len`, HRR extension order |
| `alpn` | `protocols`, `preference`, `on_no_overlap` (reaction or `continue`), `fallback` (answered when the client offers none of `protocols`, although it was not offered; `on_no_overlap` must be `continue`), `before_hello_retry` (`on_no_overlap` applies before a HelloRetryRequest; default off: after the retry) |
| `sni` | `on_unknown` (reaction or `continue`), `ack: matched\|any` (`any`: every name, one with a space or bytes beyond ASCII included; a name with a NUL is none), `ack_empty_name` (acknowledge a host name of no bytes; off) |
| `sessions` | TLS 1.2 tickets and lifetime hint; TLS 1.3 ticket count, lifetime, nonce length; `ticket_len` (both versions), `tls12_ticket_len` (TLS ≤ 1.2; unset: `ticket_len`), `ticket_key_name_len` (0–32, default 0: the leading bytes that are one value for all of this server's tickets, derived from its default private key; OpenSSL's are 16). A ticket needs 16 random bytes after the name. Resumption needs a `SessionCache` from the caller. TLS 1.2: `tls12_session_id_resumption`, `tls12_ticket_resumption`, `tls12_renew_ticket_on_resumption`, `tls12_session_lifetime` (s, 0 = until evicted), `ems_mismatch` (RFC 7627 §5.3: `continue` = full handshake, or a reaction), `tls12_resume_under_other_name` (off); needs the same version and an offered suite. TLS 1.3 (see below): `tls13_psk_resumption` (off), `tls13_ticket_use: reusable\|single_use`, `tls13_ticket_age_tolerance_ms` (unset: the client's reported age is not compared), `tls13_ticket_count_on_resumption` (unset: `tls13_ticket_count`), `tls13_session_lifetime` (s from the full handshake; unset: the ticket lifetime; 0: no total), `tls13_resume_under_other_name` (off), `tls13_resumption_lifetime_remaining` (a ticket issued on resumption says how long the session has left, as OpenSSL 3.5 does; off: the full `tls13_ticket_lifetime`) |
| `encrypted_extensions_resumption` | EncryptedExtensions of a resumed TLS 1.3 handshake (unset: `encrypted_extensions`) |
| `records` | `max_fragment`, `handshake_fragment`, `coalesce_handshake`, `single_write_flight`, `initial_record_version`, `gcm_explicit_nonce: sequence\|random`, `tls13_compat_ccs: never\|always\|if_client_session_id`. `initial_record_version: {mode: negotiated\|client_record\|fixed\|client_hello}` (`client_hello`: the negotiated version, before that the hello's, before a hello the record's), `first_ccs_alert_version`, `unread_hello_alert_version` (under `client_hello`: an alert about a first message whose hello was never read; unset: the record's) |
| `downgrade` | `sentinel` (RFC 8446 DOWNGRD), `honor_fallback_scsv` |
| `post_handshake` | `client_renegotiation: refuse\|secure\|any` (TLS ≤ 1.2; `secure` needs the RFC 5746 binding of the previous handshake), `renegotiation` (reaction when refused; default warning `no_renegotiation`), `hello_request: {after_client_bytes}` (server-initiated renegotiation, see below), `heartbeat: ignore\|respond`, `reply_close_notify` (off: a client that has ended its side, by `close_notify` or without, is sent none), `key_update_reply: at_once\|with_next_write` (TLS 1.3: when a `KeyUpdate` asking for one of ours is answered) |
| `reactions.*` | For each abnormal condition (`not_tls`, `sslv2_hello`, `malformed_hello`, `unsupported_version`, `no_common_cipher`, `no_common_group`, `no_common_signature`, `no_null_compression`, `inappropriate_fallback`, `missing_extension`, `renegotiation_info_mismatch` (RFC 5746 binding wrong or SCSV in a renegotiation; default `handshake_failure`), `unexpected_message`, `bad_record`, `record_overflow`, `bad_record_mac`, `bad_key_exchange`, `bad_finished`, `bad_psk` (default `illegal_parameter`), `bad_psk_binder` (default `decrypt_error`), `unimplemented`, `timeout`): `{action: alert, level, description, linger_ms, then_text}`, `{action: close}`, `{action: hang, max_ms}` or `{action: continue}`. `then_text` (at most 16 KiB, `{http_date}` replaced) is written in the clear after a fatal alert that ends a handshake, as vsftpd writes its `500 OOPS` line. More conditions, unset by default, are under "Reactions that are unset by default" |
| `limits.*` | Handshake timeout (`handshake_timeout_ms`), the wait for the first byte and for each later read (`first_byte_timeout_ms`, `handshake_idle_timeout_ms`; unset: only the total), record and message sizes, record counts, empty and warning-alert floods, captured bytes, early-data skip budget, hang cap, `max_renegotiations` (16), `max_queued_output` (64 KiB of unsent replies; then the peer is not read until it takes them) |

The defaults are RFC-generic. They describe no product. Extension body generation:
`server_name`, `ec_point_formats`, `renegotiation_info`, `extended_master_secret`,
`session_ticket`, `status_request` (only when an OCSP response is configured), ALPN,
`max_fragment_length`, `record_size_limit`, `supported_versions`, `key_share`, `cookie`
and `supported_groups` are computed. `renegotiation_info` carries the RFC 5746 binding
(`client_verify || server_verify`) in a renegotiation. `signed_certificate_timestamp`
sends the rule's `data`, else the certificate's `sct_list`; in TLS 1.3 an
`encrypted_extensions` rule for it (or for `status_request`) puts it in the leaf
CertificateEntry, in rule order. Any other type is sent with the rule's `data`.
A `max_fragment_length` or `record_size_limit` that the server's extension list acknowledges
bounds its handshake records as well as its application data (a long Certificate is split).
`encrypt_then_mac` in `server_hello.tls12_extensions` (or the resumption list), without data,
turns on RFC 7366 for a CBC suite of a client that offers it; it is left out for AEAD suites
and in TLS 1.3. `validate()` refuses types whose behaviour the engine would only pretend to
have (`early_data`, NPN, `encrypt_then_mac` anywhere else, and `pre_shared_key` anywhere but
where TLS 1.3 resumption needs it). It warns about versions, suites, groups and schemes it
will skip.

### Reactions that are unset by default

Unset, each condition is handled as it was before the field existed (the "Unset" column).
The last column is what OpenSSL did, at its default security level, in the comparison of
`src/openssl_tests.rs` (`openssl_like`), with 3.0.13 and, where marked, 3.5.9.

| `reactions.` field | Condition | Unset | OpenSSL |
|---|---|---|---|
| `not_tls_prefixed` | List of `{prefixes: [..], reaction}`: first bytes that are no TLS record and begin with a prefix (1–5 bytes; first match wins) | `not_tls` | closes (products answer: see below) |
| `first_record_unknown_type` | A connection begins with a record of major version 3 and an undefined type | `not_tls` | alert 10 |
| `unknown_record_type` | An undefined record type later | `bad_record` | alert 10 |
| `alert_before_hello` | An alert where the ClientHello is due, between its fragments too | read as any alert | alert 10 |
| `unanswered_heartbeat` | A heartbeat record that is not answered | ignored | alert 10 |
| `hello_without_extensions`, `hello_empty_extensions_block` | TLS ≤ 1.2 first hello with no extensions block, or an empty one | served | alert 40 (served below security level 1) |
| `empty_cipher_list` | A hello listing no suite | `malformed_hello` | 3.0: alert 47; 3.5: alert 50 |
| `short_hello` | A ClientHello of fewer than the two bytes of its version | `malformed_hello` | 3.5: alert 50, under another reason than other malformed hellos (vsftpd quotes it) |
| `finished_length` | A Finished of the wrong length | `bad_finished` | alert 50 |
| `tls13_repeated_ccs` | A second compatibility ChangeCipherSpec (`continue`: accepted, up to `limits.max_empty_records` in all) | `unexpected_message` | continue (32 in all) |
| `tls13_bad_ccs` | A ChangeCipherSpec whose body is not `01` | `unexpected_message` | 3.0: alert 47; 3.5: alert 10 |
| `tls13_plaintext_record` | An unprotected record after keys are on | `bad_record` | alert 10 |
| `tls13_plaintext_alert` | An unprotected alert while the client's Finished is due (`continue`: read) | as above | continue |
| `tls13_empty_handshake_record` | An empty handshake record | ignored | alert 10 |
| `tls13_user_canceled` | A `user_canceled` alert (`continue`: ignored) | closes | continue |
| `ssl3_hello` | A hello offering at most SSL 3.0 | `unsupported_version` | 3.5: alert 40 (other refused versions: 70) |
| `unlisted_key_share` | A TLS 1.3 `key_share` for a group the hello does not list, before or after a usable one (the refusal applies to either) | ignored | 3.5: alert 47 (the lab's references) |
| `peer_alert` | List of `{descriptions: [..], reaction}`: what an alert the client sends during the handshake draws; the first rule naming it wins | closes | closes; vsftpd writes a line |
| `pre_ssl3_hello` | A hello of a version below SSL 3.0 | `unsupported_version` | 3.5: as configured by the product |
| `invalid_max_fragment_length` | A `max_fragment_length` code outside 1–4 | ignored | 3.5: alert 47 (the lab's references) |
| `first_byte` | `{tls: [22], tls_high_bit, not_a_record, high_bit}`: who reads a connection, by its first byte. Another byte makes it a plain one, record header or not; a TLS-like start that is no record gets `not_a_record` (`high_bit` where the top bit is set and it differs). A plain connection is judged as soon as a byte cannot begin a request (not a method letter, `_`, `-`, a space after them, or an empty line before them) | record headers and SSL 2.0 hellos are TLS | nginx looks at this byte |
| `http_methods` | `{named: [{methods, reaction}], prefixed: [..], any}`: plain requests by method, after `not_tls_prefixed`; `named` takes whole method names followed by a space, `any` a method, a space and a path | `not_tls` | products differ |
| `duplicate_extension`, `duplicate_unknown_extension` | A type twice; a type not in `recognised_extensions` twice (`continue`: accepted). Found before any body is read | `malformed_hello` | alert 47 or 50; accepted |
| `trailing_hello_bytes` | Bytes after the extensions inside the hello | ignored | alert 50 |
| `empty_extension_list` | An empty `supported_groups`, `signature_algorithms` or ALPN list | read as absent (ALPN: `malformed_hello`) | alert 50 |
| `server_name_list`, `server_name_value` | A name of another type or two names; a NUL byte or more than 255 bytes | first name counts; unknown name | alerts 47 or 50, 112 |
| `oversized_message` | A handshake header declaring more than `limits.max_handshake_message` | `bad_record` | alert 47 |
| `malformed_alert`, `unknown_alert_level` | An alert not two bytes long; a level other than 1 or 2 | `bad_record`; read as fatal | alerts 50, 47 |
| `record_version_change` | TLS ≤ 1.2, during the handshake: a record of another version than the negotiated one, judged by its header before it is opened | accepted (a major version other than 3: `bad_record`) | alert 70 |
| `established_record_version` | The same after the handshake | accepted (a major version other than 3: `bad_record`) | 3.5: alert 70 (the lab's references) |
| `warning_no_renegotiation` | TLS ≤ 1.2, after the handshake: a `no_renegotiation` warning that nothing asked for | ignored, like other warnings | 3.5: alert 40 (the lab's references) |
| `refused_extension` | A type of `refused_extensions` in a hello | ignored | 3.5: `use_srtp`, alert 47 |
| `second_hello_violation`, `second_hello_without_versions` | TLS 1.3, after a HelloRetryRequest: `early_data` or other than one share; no `supported_versions` offering 1.3. The rules for a first hello's bodies apply to the second too | accepted; `bad_key_exchange` | 3.5: alerts 47, 70 |
| `empty_server_name`, `malformed_status_request` | A `server_name` with no body; a `status_request` that does not parse | read as no name; ignored | 3.5: alert 50 |
| `tls12_pre_shared_key` | `pre_shared_key` in a hello negotiating TLS ≤ 1.2 | ignored | 3.5: alert 40 |
| `rsa_premaster_length` | A static-RSA ClientKeyExchange whose encrypted secret is empty or longer than the modulus | as one that does not decrypt | 3.5: alert 51 |

With `sessions.tls13_psk_resumption`, a pre-shared key offered without
`psk_key_exchange_modes`, or not as the last extension, is refused before any
HelloRetryRequest.

`ChangeCipherSpec`, Finished and record faults of TLS ≤ 1.2 that OpenSSL answers as the
engine always did (a second CCS: alert 10, a CCS value 2: alert 10) need no field.

**Bytes instead of TLS.** `{action: respond, text: "...", linger_ms}` (or `data:` in hex, at
most 16 KiB) writes the bytes outside any record and closes; every `{http_date}` becomes the
time from `Env` as an HTTP date. Allowed for `not_tls`, `not_tls_prefixed`,
`first_record_unknown_type`, `sslv2_hello` and `alert_before_hello` (anywhere else it fails
validation; `timeout` and `peer_alert` may also respond). The answer goes out once five bytes
have shown that this is not TLS (under `first_byte`, as soon as they cannot begin a request), not after
the whole request: what has arrived by then is read and discarded, so that the close does not
reset the connection. The bytes are a product's and come from its observation: none ship here.

**The SSL 2.0 framing.** `reactions.sslv2_hello: {action: continue}` reads the two-byte-header
ClientHello (RFC 5246 Appendix E.2) and negotiates TLS 1.2 or below from it; the transcript is
the message without the header. Such a hello carries no extensions, so OpenSSL at its
default security level reads it and then refuses it (alert 40 when it offers TLS 1.2, no
signature algorithms being there to use; 70 for TLS 1.1 or below); below level 1 it serves it.
`openssl_like` does the first, and the same persona with `assume_sha1`, the old versions and
no refusal of bare hellos does the second.

### TLS 1.3 resumption

Off unless `sessions.tls13_psk_resumption` is set, and then `server_hello.tls13_extensions`
must list `pre_shared_key` (its position is the persona's), tickets need at least 16 bytes,
and the caller must pass a `SessionCache`. Only `psk_dhe_ke` is accepted. The first identity
that is one of our unexpired tickets, for the same persona, server name and suite hash, is
taken, and its binder is verified; a wrong one gets `reactions.bad_psk_binder`. A ticket
lasts `tls13_ticket_lifetime`, at most 7 days (RFC 8446 §4.6.1); 0 means never. A ticket
issued on resumption does not extend the chain: `tls13_session_lifetime` bounds it from the
full handshake (RFC 8446 §4.6.1 recommends a limit). Handing out more than one ticket per
handshake needs `tls13_ticket_nonce_len` above 0, or they would share one PSK. A resumed
handshake sends no Certificate or CertificateVerify. 0-RTT is never accepted: no ticket
advertises it, and early data a client sends anyway is skipped within
`limits.max_early_data`. Unknown or unusable identities get a full handshake.

### Where OpenSSL differs from the defaults

Observed with OpenSSL 3.0.13; each is a persona setting, off by default.

- **Server name.** `s_server` resumed a session offered under another name than it was made
  for, with a name when made without one, and the reverse: TLS 1.2 by ticket and by session
  ID, and TLS 1.3. Our default is a full handshake (RFC 6066 §3), so a client can tell the
  two apart: set `tls12_resume_under_other_name` and `tls13_resume_under_other_name` for an
  OpenSSL-like product. Its abbreviated TLS 1.2 handshake never acknowledged `server_name`,
  not even for the same name (leave it out of `tls12_resumption_extensions`). Its TLS 1.3
  resumption acknowledged as for any handshake, by the current name, as `sni.ack` does.
- **Ticket lifetime.** A server with a 4 s session timeout resumed, after 6 s, a TLS 1.3
  ticket that had been issued on a resumption 3 s before: each ticket's lifetime starts at
  its issue (`tls13_session_lifetime: 0`). In TLS 1.2 the same server counted from the full
  handshake, as we do.

The session cache holds at most `capacity` sessions and 1 MiB of keys, secrets and names.
A session whose server name is over 255 bytes is not kept, so it never resumes. The limits are
shared by all clients: one that makes enough handshakes pushes out everyone's sessions, and an
older ticket then gets a full handshake. A server that keeps the session inside the ticket
would still resume it, so a client can tell the two apart.

### What a hello can make the engine hold

- ALPN names and key shares are copied into `ClientHelloInfo` up to 64 of each
  (`hello::MAX_LISTED_ENTRIES`); all of them are in `extensions`, and negotiation reads all of
  them from there. The parsed hello is shared during the handshake, not copied.
- Extensions are kept one by one: a hello made of thousands of tiny ones holds up to about
  1 MiB of parsed fields until the handshake ends. Measured as memory of the process: 1.5 MB for
  a hello of 127 kB with 32 000 cipher suites and 15 800 extensions, the most found.
- A stream keeps at most 32 renegotiation events, with 16 KiB (`stream::MAX_EVENT_BYTES`) of
  ClientHello between them. An event past that budget keeps what of its hello still fits and
  no parsed fields. The observer is told each one whole.

### Record boundaries, and alerts about the client's flight

A ClientHello, either of the two, and the client's Finished must end their records, and no
other record type may come between the fragments of a TLS 1.3 handshake message (RFC 8446
§5.1): `unexpected_message`, and for the first hello before any HelloRetryRequest. After the
server's Finished, TLS 1.3 alerts are sent under the application keys (§7.3). OpenSSL
3.0.13 was seen to do the same: alert 10 for bytes after either hello (no HelloRetryRequest
for the first) and for application data or an alert inside a fragmented KeyUpdate, and
application keys for alerts 10 and 51 about the Finished. It differs during the handshake: a
ChangeCipherSpec or a warning alert between the two halves of a Finished did not stop it, where
we send alert 10.

### Server-initiated renegotiation

With `post_handshake.hello_request` the server sends one `HelloRequest` per TLS ≤ 1.2
connection, the first time it waits for input after `after_client_bytes` bytes of application
data have arrived, so that what the application answered is ahead of it. It is sent only if
the handshake bound the connection (RFC 5746) or `client_renegotiation` is `any`. A client
may answer, decline with `no_renegotiation`, or ignore it. Observed with OpenSSL 3.0.13's
`s_client`: application data sent between the request and the server's next ServerHello
leaves the client stuck. Data the application writes on its own in that window is not held
back. `after_client_bytes: 0` asks right after the handshake, which RFC 5246 §7.4.1.1 says a
server should not.

A renegotiation the client starts and never finishes (end of stream, transport error, alert,
`close_notify`, the server closing or dropping the stream) is reported as `Failed`, with the
bytes of its ClientHello, even a partial one. A dropped stream reaches only the observer.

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

"OpenSSL" is the `s_client` of OpenSSL 3.0.13 (an earlier round also ran the basic suites
against 3.6.3, and curl with SecureTransport). "Node" is Node 24.21 with its bundled OpenSSL
3.5.8. "rustls" is 0.23.49. "Scripted" is the crate's own test client (`src/testclient.rs`):
it shows that the server does what we read the RFC to say, not that a real client agrees.

| Area | Status | Verified against |
|---|---|---|
| TLS 1.3: AES-128/256-GCM, ChaCha20-Poly1305; x25519, P-256, P-384; HRR (with cookie), compat CCS, NewSessionTicket, KeyUpdate | Implemented | rustls, OpenSSL, RFC 8448 vectors |
| TLS 1.2 ECDHE-RSA/ECDSA with AES-GCM, ChaCha20, AES-CBC SHA/SHA256/SHA384; EMS; tickets | Implemented | rustls, OpenSSL, curl |
| TLS 1.2 static-RSA (AES-GCM, AES-CBC) | Implemented, with a Bleichenbacher-safe premaster fallback | OpenSSL |
| TLS 1.0/1.1 CBC (chained IV in 1.0, explicit IV in 1.1), MD5+SHA-1 PRF and signatures | Implemented | OpenSSL (`@SECLEVEL=0`) |
| Anonymous suites `TLS_DH_anon_*` (with `dhe`) and `TLS_ECDH_anon_*`: no Certificate, an unsigned ServerKeyExchange; DH parameters by cipher strength (`dhe.anonymous`) | Implemented (only when a persona lists them) | `rsh-lab tls` against Postfix, which accepts them; OpenSSL (`ADH-*`); scripted |
| Encrypt-then-MAC (RFC 7366), TLS 1.0–1.2 CBC suites, also on resumption | Implemented (persona: `encrypt_then_mac` in a ServerHello list) | OpenSSL 3.0.13; `rsh-lab tls` against the six references that take CBC suites |
| SHA-224 signatures (`rsa_pkcs1_sha224`, `ecdsa_sha224`), TLS 1.2 | Implemented | OpenSSL 3.0.13 `s_client -sigalgs` (both key types); scripted |
| 3DES suites (`000a`, `c008`, `c012`, `0016`) | Implemented | Record protection: known answers computed with Python `hmac` and `openssl enc -des-ede3-cbc`. Negotiation on TLS 1.0–1.2: scripted only. **No independent TLS client here offers 3DES.** |
| AES-CCM and CCM-8 (`c09c`–`c0a3`, `c0ac`–`c0af`; TLS 1.3 `1304`, `1305`), ARIA-GCM (`c050`–`c053`, `c05c`, `c05d`, `c060`, `c061`), Camellia-CBC (`0041`, `0045`, `0084`, `0088`, `00ba`, `00be`, `00c0`, `00c4`, `c072`, `c073`, `c076`, `c077`) | Implemented | Every one completes a handshake and echoes data with `s_client` of OpenSSL 3.0.13 and 3.5.9 (the SHA-1 Camellia suites in TLS 1.0/1.1 too); NIST SP 800-38C example 3 (CCM-8), RFC 3713 (Camellia) and RFC 5794 (ARIA) vectors |
| Groups x448 and secp521r1, TLS 1.2 ECDHE and TLS 1.3, also after HRR | Implemented | OpenSSL 3.0.13 and 3.5.9; RFC 7748 vectors |
| SSL 2.0-framed ClientHello | Implemented (persona `reactions.sslv2_hello: continue`) | Reactions and full TLS 1.0–1.2 handshakes compared with `s_server` 3.0.13 and 3.5.9 |
| TLS 1.0–1.2 DHE-RSA with named FFDHE or explicit groups, padded or unpadded Ys | Implemented (persona `dhe`) | OpenSSL (`009e`, `009f`, `ccaa`, `0067`, `006b`, `0033`, `0039`; TLS 1.0/1.1); FFDHE primes checked byte for byte against OpenSSL 3.6.3's |
| RFC 7919 group negotiation in TLS 1.2 (`negotiate_ffdhe`, `on_no_common_ffdhe`) | Implemented | Scripted only (OpenSSL 3.0 offers no FFDHE group in TLS 1.2; its fallback to the persona group is covered) |
| TLS 1.3 FFDHE groups 2048–8192, also after HRR | Implemented | OpenSSL |
| X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, also after HRR | Implemented | Node |
| TLS 1.2 resumption by session ID and by ticket | Implemented (persona `sessions`) | OpenSSL (`-sess_out`/`-sess_in`, `-reconnect`; also TLS 1.0/1.1), rustls, Node (tickets). Tampered, truncated, expired and out-of-context sessions: scripted |
| TLS 1.3 resumption (`psk_dhe_ke`) | Implemented (persona `sessions`) | OpenSSL, rustls, Node (also with a hybrid group); RFC 8448 resumption secret, ticket PSK and binder. Binder, age, single use, altered hellos, early data: scripted |
| Client-initiated renegotiation, `refuse`/`secure`/`any` | Implemented (persona `post_handshake`) | OpenSSL (`R`), Node. RFC 5746 binding failures: scripted |
| `HelloRequest` | Implemented (persona `post_handshake.hello_request`) | OpenSSL and Node renegotiate; rustls declines and the connection goes on |
| SCT lists in the certificate extension and the TLS extension (1.2 ServerHello, 1.3 CertificateEntry) | Implemented | OpenSSL (`-ct`: parsed; the SCTs are made up and from unknown logs) |
| Malformed key shares (all groups), truncation at every length of a TLS 1.2, TLS 1.3 and renegotiation exchange, replies to a peer that does not read | Handled | Scripted |
| Key schedule, record protection | Known-answer tests | RFC 8448 §3 and §4; TLS PRF values from `openssl kdf TLS1-PRF` |
| Certificates | Generated chains | rustls/webpki and `openssl verify`, byte-level checks of field order and encodings |
| What the lab's references do around a handshake (text after alerts, answers to the client's alerts, unlisted key shares, SSL 3.0 hellos, ALPN quirks, time limits) | Implemented (persona) | `rsh-lab tls` against seven references; `src/fidelity_tests.rs` |
| DHE-DSS, SSLv2 and SSLv3 as protocols, SEED, IDEA, RC4, PSK and SRP suites, brainpool groups, Ed25519/RSA-PSS certificates, `psk_ke` and external PSKs, 0-RTT, client certificates | **Refused.** Skipped at selection with a validation warning (suites, groups, schemes), rejected by validation (extensions), or ignored in favour of a full handshake (PSKs). Never accepted by accident. | — |

Tests (`cargo test`, 266 in all): unit, known-answer, scripted scenario and reaction tests,
bounds on the work one ClientHello can cause (`src/cost_tests.rs`) and the comparisons with
OpenSSL (178), rustls interop (14), OpenSSL/curl interop (9 basic,
23 features, 4 algorithms), Node interop (5), JARM-style determinism and persona reflection
(8), certificate factory (8), and hostile input (17, including proptest over arbitrary and
mutated hellos and records, flood and size limits, timeout and hang caps). The OpenSSL, curl
and Node tests print why and pass when the tool, or a new enough version, is missing: Node's
hybrid groups need a bundled OpenSSL 3.5. The comparisons of `src/openssl_tests.rs` need
`openssl` 3.0 or 3.5 (`RSH_TLS_OPENSSL` names another one); they were run with 3.0.13 and
with the 3.5.9 of the lab's Debian 13 image.

Two files pin behaviour: `tests/golden/server-bytes.txt` (every byte the server writes to a
set of scripted clients, per fixture persona; recorded before the fields of this round
existed; `RSH_TLS_GOLDEN_WRITE=1` rewrites it) and `tests/golden/fault-outcomes.txt` (what
each fault gets, with and without the OpenSSL-like fields; the second column was also
produced by the engine as it was before them).
Fixtures in `tests/fixtures/illustrative-*` are made up and say so on their first line.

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

1. **Captured for seven references only.** The lab's personas (`profiles/tls/`) cover nginx,
   Apache, WordPress on Apache, vsftpd, Postfix and OpenLDAP. Equality with Windows Schannel or
   an appliance can only be shown by capturing one: `rsh-lab tls` observes, compiles and
   compares; `describe` and `probe` read bytes.
2. **Missing features that real stacks have.** Certificate-request flights (vsftpd sends one),
   raw public keys, DHE-DSS and 0-RTT. A product that uses one of these on a probe path cannot
   be matched until it is implemented.
3. **Properties outside this layer.** TCP/IP behaviour (window, options, segmentation
   beyond write grouping) belongs to rsh-netstack. Timing of the server's answer is not
   modelled.
4. **Unverified details.** `probe::jarm_style_*` follow JARM's structure but are not
   byte-identical to it (rsh-lab's observer sends the real ten hellos, built by
   `rsh-fingerprint`). Our JA4S follows the published description and has not been compared
   with the reference implementation.

DHE, ML-KEM hybrids, resumption and renegotiation exist as persona options and work with real
clients.

## Differences from the lab's references

`rsh-lab tls` observed each reference (on 24 December 2026), compiled a persona from what it
saw, served it with this engine under a certificate of the captured one's shape, observed that
the same way and compared (`profiles/tls/*/*/check.json`). For nginx 1.30.9, nginx 1.28.3,
Apache 2.4.72, WordPress 7.2.0 (Apache 2.4.71), Postfix 3.10.13 and OpenLDAP 2.6.10 **nothing
observed differs** besides the certificate's own key and values; vsftpd 3.0.5 differs in one
field, the `CertificateRequest` it sends. That covers the ten hellos of JARM (each persona's
JARM is its reference's), what follows an alert of either side, and the handshake's time
limits. phpMyAdmin 5.2.3 (Apache) was taken the same way and nothing differs either. Tomcat
11.0.30 (JSSE) was taken earlier, with an observer that asked nothing after the handshake: its
persona sets none of the fields for that, and its `check.json` lists the 39 fields that
differed then, ClientHellos refused there and served here among them.

What the references do that needed a persona field:

| Behaviour | Field | Who |
|---|---|---|
| A key share for a group not listed: alert 47 | `reactions.unlisted_key_share` | all (OpenSSL 3.5) |
| SSL 3.0 hello: alert 40, other refused versions: alert 70 | `reactions.ssl3_hello` | all but Postfix |
| No `ftp` offered: refused before any retry | `alpn.before_hello_retry` | vsftpd, nginx |
| `http/1.1` answered although not offered | `alpn.fallback` | Apache, WordPress |
| `500 OOPS: …` in clear after a fatal alert | `then_text` | vsftpd |
| Client's alert after the server's flight draws a line | `reactions.peer_alert` | vsftpd |
| First record of unknown type, a later one | `reactions.first_record_unknown_type`, `unknown_record_type` | all |
| Hello without an extensions block, or an empty one: alert 40 | `reactions.hello_without_extensions`, `hello_empty_extensions_block` | all but Postfix, which serves it |
| Static RSA without `signature_algorithms` refused too | `tls12_missing_signature_algorithms: refuse_handshake` | nginx, Apache, WordPress, OpenLDAP |
| SSL 2.0 framed hello answered with a ServerHello | `reactions.sslv2_hello: continue` | Postfix (and, for a version 1.2 hello, the others) |
| `encrypt_then_mac` acknowledged and used with CBC suites | `server_hello.tls12_extensions` | all but vsftpd, which takes no CBC suite |
| A resumed TLS 1.2 ServerHello without `server_name`, `ec_point_formats` or `session_ticket` | `server_hello.tls12_resumption_extensions` | all |
| A heartbeat after the server's flight: alert 10 | `reactions.unanswered_heartbeat` | all |
| After a HelloRetryRequest: two shares or `early_data` alert 47, no `supported_versions` alert 70 | `reactions.second_hello_violation`, `second_hello_without_versions` | all (vsftpd has one curve: two shares not asked) |
| `use_srtp` alert 47; which types may not come twice | `refused_extensions`, `recognised_extensions` | all |
| Empty `server_name` or a cut `status_request`: alert 50; `pre_shared_key` in a TLS 1.2 hello: alert 40 | `reactions.empty_server_name`, `malformed_status_request`, `tls12_pre_shared_key` | all |
| A static-RSA key exchange with an empty encrypted secret: alert 51 | `reactions.rsa_premaster_length` | all that take static RSA |
| The inappropriate-fallback alert also followed by `500 OOPS` | `then_text` | vsftpd |
| A ticket issued on TLS 1.3 resumption lives as long as the session has left | `sessions.tls13_resumption_lifetime_remaining` | nginx (the others showed no change 2 s later, or gave no ticket to compare) |
| Anonymous suites with a DH group by cipher strength (1024 bits to 128, 3072 above) | `dhe.anonymous` | Postfix |
| TLS 1.2 ticket shorter than the 1.3 one, both starting with the server's 16-byte key name | `sessions.tls12_ticket_len`, `ticket_key_name_len: 16` | all but WordPress, which keeps sessions in a cache |
| `max_fragment_length` splits the handshake records and is echoed in EncryptedExtensions; a resumed session keeps the length it was made with, whatever the new hello asks, and says nothing of one it was made without | engine; `reactions.invalid_max_fragment_length` | all (resumption: seen by hand on nginx 1.30.9 and Postfix) |
| `supported_groups` in EncryptedExtensions only when the chosen group is not the preferred one | `omit_supported_groups_if_preferred` | all |
| Groups chosen by tuple, within one by the client's shares or the server's order | `group_tuples`, `equal_group_preference` | all but vsftpd (one curve) |
| Which alert record version a broken first message gets | `records.initial_record_version`, `first_ccs_alert_version`, `unread_hello_alert_version` | all |
| Who reads a connection (nginx: by the first byte), and plain requests by method | `reactions.first_byte`, `http_methods` | nginx, Apache |
| After the handshake: a `Finished` a byte short alert 50; TLS 1.3 `user_canceled` ignored, an empty handshake record alert 10 | `reactions.finished_length`, `tls13_user_canceled`, `tls13_empty_handshake_record` | all |
| A `KeyUpdate` asking for one is answered ahead of the next data, not at once | `post_handshake.key_update_reply: with_next_write` | all |
| `close_notify` not answered | `post_handshake.reply_close_notify: false` | nginx, Postfix, vsftpd |
| TLS 1.2, after the handshake: a `no_renegotiation` warning alert 40, a record of another version alert 70 | `reactions.warning_no_renegotiation`, `established_record_version` | all |
| `server_name` acknowledged for a name with a space | `sni.ack: any` | nginx, vsftpd |
| A ClientHello announced at up to 131396 bytes (the longest one there can be) is waited for, a longer one refused | `limits.max_handshake_message: 131396` | all |

Which of these a persona carries is in its `persona.yaml`, and why in its `provenance.json`.

Time limits measured (seconds until the server closed; the observer waits at most 400):

| Reference | Sends nothing | Stops after 16 bytes | One byte a second | Persona |
|---|---|---|---|---|
| nginx 1.30.9, 1.28.3 | 60 | 60 | 60 | total 60 |
| Apache 2.4.72 | 92 | 60 | still open at 400 | first byte 92, each read 60 |
| WordPress (Apache 2.4.71) | 332 | 300 | still open | first byte 332, each read 300 |
| vsftpd 3.0.5 (after `AUTH TLS`) | 300, `500 OOPS` | 300, `500 OOPS` | 300, `500 OOPS` | total 300, `reactions.timeout: respond` |
| Postfix 3.10.13 (after `STARTTLS`) | 300 | 300 | still open | each read 300 |
| OpenLDAP 2.6.10 (after StartTLS) | still open | still open | still open | none |

Where a client was not closed, `limits.handshake_timeout_ms` is 460000 (the wait and a margin):
the real bound, if any, is not known. A decoy that serves these personas holds such an
unfinished handshake that long, so it needs a limit on concurrent connections.

Known to differ, from a wider set of hellos and first bytes than the observer's (not part of
`check.json`):

- **Certificate requests.** vsftpd (Debian's default `ssl_request_cert=YES`) sends a
  `CertificateRequest` in its flight (certificate types 1, 2 and 64, no CA names). The engine
  cannot send one: `check.json` lists `strict.certificate_requested`, and a client that
  completes a handshake with vsftpd can tell.
- **nginx reads a plain request whole** before it answers; this engine answers once the method
  and the start of the target have arrived. So a request cut off by end of stream, or empty
  lines alone, get a page here and nothing from nginx, and a request nginx rejects for its own
  reasons gets nginx's page for that reason (400 or 505) where the persona gives the page for
  plain HTTP: HTTP/1.1 without `Host`, another HTTP major version, a request line of another
  protocol (`RTSP/1.0`, `SIP/2.0`), `OPTIONS *`, a path leading above the root. `GET /` with
  no version gets nginx's bare page and the persona's full one, and a request behind an empty
  line gets nginx's page for plain HTTP and the persona's plain 400.
- **Raw public keys.** Postfix answers a client that offers `server_certificate_type` with its
  raw public key (RFC 7250); the engine always sends the X.509 chain.
- **Rare hellos served here and refused there** (all seven): `signature_algorithms_cert` that
  admits no signature of the chain (alert 40), and `supported_versions` offering TLS 1.3 with
  `legacy_version` 0x0300 (alert 40) or 0x0200 (alert 70).
- vsftpd writes its `500 OOPS` line also after the alert for a `pre_shared_key` that is not
  last, and after the encrypted alerts for an undecryptable record, a plaintext Finished or a
  heartbeat following its TLS 1.3 flight; the persona writes none there.
- **Data sent behind the first hello**, before the server's flight, is judged here as the
  client's next record; Postfix closes (or waits) without an alert, and so does nginx for an
  over-long record.
- vsftpd's `500 OOPS` line quotes OpenSSL's reason, one per condition. A persona has one text
  per reaction field, so a condition that shares a field with another (say `bad extension`
  against `length mismatch`) carries that one's words.
- vsftpd writes a second `500 OOPS` line on some connections and not others (two processes
  write); the persona writes the first.
- **End of stream during the handshake**: vsftpd answers a half-closed connection with alert
  50 and a `500 OOPS` line (`unexpected eof while reading`); this engine closes. The other six
  close.
- Bytes of a ticket depend on what the session holds (SNI, ALPN, client certificate); a
  persona has one length per version.
- What the observer does not ask about (`tls12_unoffered_ecdsa_curve` and renegotiation) was
  measured against `s_server`, not against these seven. Heartbeats after a finished handshake
  are not asked either; by hand, the references answered alert 10 and closed, as the engine
  does under `unanswered_heartbeat`.

The rest were seen with scripted hellos and records sent by hand to nginx 1.30.9 and Postfix
3.10.13, some to the other references too; "reference" below means those.

**First messages.**

- A hello of SSL 3.0 to TLS 1.1 that is broken in its body (an odd suite list, an extension
  that does not parse): the reference refuses the version (alert 70, or 40 for SSL 3.0), the
  engine the fault (alert 50). Postfix serves a TLS 1.0 hello whose `signature_algorithms` or
  `key_share` do not parse, which it does not read below TLS 1.2; the engine refuses it.
- A TLS 1.2 hello with a malformed `key_share` is served by the references and refused here
  (alert 50); one with a malformed `supported_versions` draws alert 70 there, 50 here.
- nginx answers a malformed `server_name` in a hello below TLS 1.2 with an alert in a record
  of version 0x0303; the persona, like Apache and Postfix, uses the hello's.
- SSL 2.0 framing: a hello with no suites or an odd list draws alert 70 (40 for SSL 3.0) from
  the reference, 50 here; a version 0x0400 is refused there (alert 70) and here either
  refused with another alert or, under the Postfix persona, served.

**Resumption offers.**

- A `pre_shared_key` whose binder list is of another length than its identity list, or a
  binder of a wrong length, for an identity that is not usable: the reference does a full
  handshake, the engine alert 47.
- A non-empty `early_data` in a ClientHello: alert 50 there, served here.
- `pre_shared_key` not last in a hello that negotiates TLS 1.2: alert 47 there, 40 here.

**After a HelloRetryRequest.** A ChangeCipherSpec between two fragments of the second hello,
a record of version 0x0400 and a warning alert are passed over by the references and refused
here; bytes that are no record are waited on there, refused with alert 50 here.

**TLS 1.2, around and after the handshake.**

- An alert, warning or fatal, between the client's ChangeCipherSpec and its Finished, or
  another message behind the Finished in its record: alert 10 there; read or ignored here.
- With encrypt-then-MAC, a record too short or unprotected, a Finished in the clear or sent
  without a ChangeCipherSpec: alert 50 (10 for the last) there, 20 (47) here.
- After the handshake: an alert of one or three bytes (alert 10 there, 50 here), one of level
  3 (alert 47 there; closed here), an unprotected ChangeCipherSpec (20, or 50 with
  encrypt-then-MAC, there; 10 here) and forty empty application records (10, 50).

**TLS 1.3, around and after the handshake.**

- A ChangeCipherSpec between two parts of the Finished (the reference waits, we close), a
  protected record of version 0x0301, the Finished or one after the handshake (alert 50
  there, accepted here), and a ChangeCipherSpec inside protection (refused there, waited
  past here).
- A `KeyUpdate` with another value or length: alert 47 there, 50 here. Three that ask for one
  with nothing sent in between: the reference sends one of its own at once, we wait for the
  next data.
- A ClientHello under the application keys, an alert of one byte or in the clear, a record of
  zeros, forty empty records and bytes that are no record: alert 10 there, 50 here. An empty
  alert record: alert 10 there, ignored here. A record announced over the limit: alert 22 at
  once there, waited for here.

## Known gaps and follow-ups

- The session cache is in memory and per process: lifetimes from the persona, FIFO eviction
  at capacity or at the byte limit. Connections without a cache never resume.
- With the borrowing `accept`, a renegotiation draws randomness from a DRBG seeded from the
  handshake's `Env`, and time from that `Env`'s clock advanced by tokio's monotonic clock.
  Use `accept_shared` (as `PersonaUpgrader` does) to keep the caller's `Env`.
- Renegotiation is handled in the stream's read path. Application data pending when it starts
  interleaves with it, as RFC 5246 allows.
- `rsh-lab tls` compares JARM with `rsh-fingerprint`'s own implementation of its hellos; the
  published JARM, JA4S and ja3 tools have not been run against reference and decoy.
- No `CertificateRequest` (described under "Differences from the lab's references").
- 3DES has no independent interop test on this machine.
- CBC decryption checks padding and MAC with uniform errors but is not Lucky13
  constant-time. Acceptable for a decoy, noted for completeness.
