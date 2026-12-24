# rsh-proto-ike

A persona-driven, sans-IO IKEv1/IKEv2 **responder** for RSHoney.

It answers ISAKMP/IKE probes and negotiations exactly as a persona dictates. It records everything an initiator reveals: proposals, vendor IDs, identities, pre-shared-key audit material, XAUTH user names and passwords, EAP identities and configuration requests. It **never establishes a tunnel**: after authentication (and, in IKEv1, the persona's optional XAUTH and mode-config exchange) it sends the persona's refusal, or, where the persona says the reference keeps the IKE SA, holds it for a bounded time to answer probes, further requests and deletion. No child SA is ever created.

The crate never binds a socket. The caller feeds datagrams in and sends what comes out.

## Public API

```rust
// Build: the persona is validated here (PersonaError on anything it cannot compute).
let mut r = Responder::new(
    persona: Arc<IkePersona>,
    config: ResponderConfig,       // decoy_id, nat_t_ports, limits, vendor_ids
    env: Arc<dyn rsh_base::Env>,   // only source of time and randomness
    auth: Arc<dyn rsh_base::AuthPolicy>,
    observer: Arc<dyn IkeObserver>,
)?;

// Drive:
let actions: Vec<Action> = r.handle_datagram(now, peer, local, &bytes);
let actions = r.poll_timeout(now);                     // when now >= r.next_timeout()
let actions = r.auth_decided(now, ticket, &decision);  // answer to Action::Authorize

enum Action {
    Send(Datagram),                // { local, peer, bytes }; NAT-T marker already prefixed
    Authorize(Box<AuthRequest>),   // { ticket, conn, credential }: ask the farm's AuthPolicy
}

// Introspection:
r.counters() -> Counters          // datagrams, responses, retransmissions, drops by DropReason…
r.state_sizes() -> StateSizes     // half_open, tracked_sources, timers, pending_sends
r.next_timeout() -> Option<Duration>
```

- `now` is a monotonic `Duration`, taken from `Env::monotonic()`.
- `AuthPolicy::check` is async, so the machine emits `Action::Authorize` and resumes in `auth_decided`. Before deciding, the responder consults `AuthPolicy::known_password("ike", identity, None)` for the pre-shared key; if that returns nothing, it uses the persona's key table.
- Even an *accept* decision yields a refusal: the persona's `auth_accepted` reaction in IKEv1, its `on_accept` template in IKEv2. The exception is an IKEv1 persona with `xauth`: an accepted phase 1 then continues with XAUTH (below), whose credentials come back as a second `Action::Authorize` with a `Plaintext` secret and mechanism `ike-xauth`.
- Telemetry goes through `IkeObserver::on_event(&IkeEvent)`. `CollectingObserver` is for tests only and unbounded; `NullObserver` discards events.

Other public modules:

- `codec`: lossless parse and byte-exact build of ISAKMP and IKEv2, with typed `AnomalyKind`s.
- `crypto`: DH, PRF, ciphers and both key derivations, plus the audit-line formats.
- `fingerprint`: a stable `ClientFingerprint` computed from the first message.
- `vendor`: a `VendorIdTable` of labels, used for events only.

### Reference driver

`examples/support/driver.rs` contains `run(responder, auth, env, ike_socket, natt_socket, shutdown)`. It selects over two tokio UDP sockets, the authorization channel and a timer set to `next_timeout`.

`examples/udp_responder.rs` wraps it as a CLI:

```bash
cargo run --example udp_responder -- tests/fixtures/illustrative-gateway-a.yaml 127.0.0.1:0 127.0.0.1:0
```

It prints events as JSON lines and stops on Ctrl-C.

## Persona reference (`IkePersona`)

The persona is strict serde (`deny_unknown_fields`) and YAML or JSON. In YAML, externally tagged enums use tags (`!keyed_hash {…}`, `!notify_v2 {…}`) and unit variants are plain strings (`silence`, `sa`). `tests/fixtures/captured-strongswan-6.0.1/persona.yaml` is a **captured** product (see below); `tests/fixtures/illustrative-gateway-{a,b}.yaml` are **invented** values.

| Field | Meaning |
|---|---|
| `name` | Label carried in events. |
| `responder_spi` | `method: random \| !keyed_hash {hash, inputs}` plus `fixed_prefix` (hex). |
| `retransmission.v1` / `.v2` | `none`, `!intervals {intervals_ms, jitter_ms}` or `!exponential {initial_ms, factor, count, max_interval_ms, jitter_ms}`. The last response is resent on this schedule until the next request arrives, the schedule ends or the SA expires. |
| `half_open_lifetime_ms` | How long an SA lives without progress. Refreshed by each valid request. |
| `delays` | `default` and `per_kind` `{min_ms, max_ms}` per `ResponseKind` (`v1_main_sa`, `v2_sa_init`, `reaction`, …). |
| `nat_traversal` | Accepted IKEv1 NAT-T variants `{client_vendor_id, natd_payload_type, response_vendor_id}`, `v1_selection`, `port_float`. |
| `max_amplification` | Bytes sent ÷ bytes received per request, retransmissions included. Responses that would exceed it are withheld and reported. |
| `duplicate_request` | `resend_last_response` or `ignore`. |
| `max_message_bytes` (optional) | Longer datagrams are not read (dropped and reported). |
| `ikev1` (nullable) | See below. |
| `ikev2` (nullable) | See below. |
| `reactions` | Answer to every error situation: `silence`, `!notify_v1 {…}` or `!notify_v2 {…}`. The notify specs set version, flags, SPI, message ID, exchange type, protocol, notify type, data (`empty`, `!hex`, `cookie`, `preferred_group`, `offending_payload_type`, …) and `encrypted`. The shared table is `unknown_major_version`, `v1_not_supported`, `v2_not_supported`. The IKEv1 table is `unsupported_exchange`, `no_proposal_chosen`, `malformed`, `invalid_cookie`, `invalid_key_exchange`, `decryption_failed`, `auth_rejected`, `auth_accepted`, `overload`. The IKEv2 table is `unsupported_exchange`, `no_proposal_chosen`, `invalid_ke_payload`, `invalid_syntax`, `invalid_spi`, `unsupported_critical_payload`, `invalid_cookie`, `overload`, and others; see `V2Reactions`. |

**`ikev1`** fields:

- **Modes and selection:**
  - `main_mode` and `aggressive_mode`;
  - `transforms`: acceptable encryption, key length, hash, authentication method, group, maximum lifetime, and whether to reject unknown attributes;
  - `selection`: `initiator_order` or `responder_order`.
- **SA payload layout (`sa_response`):** each part is echoed, fixed or rebuilt (`situation`, `proposal_spi`, `reserved`, `transform_number`, `attributes`). Rebuilt attributes can be reordered or replaced.
- **Response templates:** one for each of `main_sa_response`, `main_ke_response` and `aggressive_response`. Each template lists its header bytes and its payload `elements`.
  - Each element is `{payload, when}`, where `payload` is one of `sa`, `key_exchange`, `nonce`, `identification`, `hash`, `!nat_d local|remote`, `nat_t_vendor_id`, `!vendor_id "hex"`, `!cert_request {…}`, `!notify {…}` or `!raw {payload_type, body}`.
  - `when` is optional: `nat_t`, `!client_vendor_id`, `!client_notify`, `client_cert_req`, `!not`, `!all` or `!any`.
- **Identity and keys:**
  - `nonce_len`;
  - `identity`: type, protocol, port, and value `local_address`, `!text` or `!hex`;
  - `psk`: a `default` key plus `per_identity` keys. In main mode the identity is the peer's IP address, because the key must be chosen before the identity is revealed;
  - `unknown_identity`: `respond_with_random_key` or `!react`.
- **Encryption:** `padding`, giving extra blocks, the fill pattern, and whether the last byte holds the length.
- **Certificates:** template elements `!certificate {encoding, data}` (hex) send a responder certificate (payload 6).
- **`main_mode_psk`** (default `by_address`): `!by_identity {max_keys}` tries, on the encrypted identity message, the address key, the default key and the `per_identity` keys (at most `max_keys`, each costing one expensive-work token). A per-identity key only counts when the decrypted IDii is that identity.
- **`fragmentation`** (nullable, default absent: fragments refused): the vendor extension, payload 132.
  - `client_vendor_ids`: prefixes of the vendor IDs by which an initiator announces support (empty: fragments accepted from anyone, responses never fragmented);
  - `max_fragments`;
  - `fragment_responses_over`: responses longer than this are sent as fragments to an initiator that announced support;
  - `payload_header_byte`, `first_fragment_id` (absent: random).

  Fragments are reassembled within `Limits::max_reassembly_bytes`. A new fragment ID restarts the reassembly. The whole message is then handled as if it had arrived in one datagram.
- **`main_mode_signature`** (nullable, default absent: captured, never verified): verification of main-mode signature authentication (method 3 and the XAUTH RSA methods 65005/65006: PKCS #1 type-1 padding of HASH_I without a DigestInfo, RFC 2409 §5.1; methods 9 to 11: ECDSA `r ‖ s` over HASH_I, which for these methods is computed with the curve's hash (SHA-256/384/512) as PRF, whatever the proposal negotiated, and signed as it is), as a `SignatureAuth` (described under IKEv2 `auth.signature`). A persona whose transforms list a signature method must set `aggressive_mode: false`.
- **`xauth`** (nullable, default absent: refusal right after phase 1): XAUTH and mode-config, after the farm accepts phase 1 (or, with `after_rejected_phase_1`, whatever it decides about a right proof).
  - `auth_methods`: the phase-1 authentication methods it follows (pre-shared-key methods only, for example 65001 for XAUTHInitPreShared);
  - `main_final_response`: the main-mode message 6 template (`identification` and `hash` are required);
  - `version`, `flags`, `payload_header_byte`: the transaction-exchange headers (exchange 6, `HASH(1), ATTR`);
  - the messages `request` (`cfg_type` 1), `on_reject` and `on_accept` (`cfg_type` 3, XAUTH_STATUS), and an optional `mode_config_reply` (`cfg_type` 2). Each message has `cfg_type`, `reserved`, `identifier` (`random`, `echo`, `!fixed n`), and `attributes` `{attr_type, value: !short n | !hex … | !text …}`;
  - `finally`: the reaction to whatever comes after (quick mode, a second request), after which the exchange closes unless `keep_after_finally` is set and the user was accepted;
  - `after_rejected_phase_1` (default `false`): run XAUTH even when the farm's policy rejected the phase-1 proof, so that the user name and password are still captured from an initiator that holds the group key (one whose proof is wrong gets `auth_rejected`).

  The flow: main mode first sends message 6. Then come the XAUTH request, the reply (captured), the farm's verdict, the status set, and the initiator's acknowledgement. If the user was accepted and `mode_config_reply` is set, the initiator's mode-config request is captured and answered. The flow ends with `finally`.

**`ikev2`** fields:

- **Proposals and selection:**
  - `proposals`: encryption with key lengths, PRF, integrity and DH;
  - `selection`: `initiator_order` or `responder_order`;
  - `accept_client_ke_group`: accept the initiator's KE group, or demand the persona's preferred group with `INVALID_KE_PAYLOAD`.
- **SA payload layout (`sa_response`):** transform order, proposal SPI, reserved bytes, key-length form.
- **IKE_SA_INIT:** the `sa_init_response` template, using the same element and `when` model as IKEv1, with v2 payload kinds; and `nonce_len`.
- **Cookies (`cookies`):**
  - `demand`: `never`, `always` or `!half_open_at_least N`;
  - how the cookie is built: hash, version ID length, length and inputs;
  - secret handling: rotation period and acceptance of the previous secret;
  - the response template.
- **Fragmentation (RFC 7383):** accepted or not, the maximum number of fragments, and `fragment_responses_over`. Encrypted responses longer than this are sent as SKF fragments, if the initiator's IKE_SA_INIT carried `IKEV2_FRAGMENTATION_SUPPORTED`.
- **`ke_reserved`** (default 0): the two reserved bytes of the KE payload.
- **Certificates:** template elements `!certificate {encoding, data}` (payload 37).
- **Authentication (`auth`):**
  - the responder ID and the PSK table;
  - templates `on_reject`, `on_accept` and `no_auth`;
  - an optional EAP flow: `IDr`, `AUTH` and an EAP request, giving the EAP identity, then refusal;
  - `signature` (nullable, default absent: captured, never verified): a `SignatureAuth` that verifies AUTH methods 1 (RSASSA-PKCS1-v1_5, SHA-1 then SHA-2), 9/10/11 (ECDSA P-256/384/521, `r ‖ s`, RFC 4754) and 14 (RFC 7427: PKCS #1 v1.5 with SHA-1/256/384/512, RSASSA-PSS with MGF1, ECDSA with a DER or `r ‖ s` value) with the first X.509 certificate's key. A certificate only counts as an issuer in the chain if its basic constraints make it a CA, its path length allows the certificates below it and its key usage (if any) includes `keyCertSign`; trust anchors are taken as configured. Fields: `trust_anchors` (PEM, several blocks allowed, or hex DER), `check_validity`, `max_chain` (1..=16), and one answer per verdict, `on_valid`, `on_untrusted` (not anchored or out of validity), `on_invalid`, `on_unverifiable` (no certificate, undecodable, algorithm not served), each `policy` (ask the farm with the verdict as `matches_persona_key`), `reject` (send `on_reject` at once) or `accept` (send `on_accept` at once).
- **Other templates and encryption:** `informational_response`; `padding`.

**Fields that express what a real gateway does** (all optional; absent, the engine behaves as without them):

| Where | Field | Meaning |
|---|---|---|
| top | `version_reply_exchanges` | exchange types for which an unknown major version is answered |
| top | `ignore_header_length`, `duplicate_first_any_port`, `block_half_open_per_source` | header length not checked; a repeated first message recognised from any source port; further first messages of a source with this many half-open SAs dropped |
| `retransmission` | `v1_kinds`, `v1_last_datagram_only` | which IKEv1 responses are repeated |
| `ikev1` | `require_plain_first_message`, `nonce_i_len`, `curve25519_group` | first-message and nonce checks; group 31 in IKEv1 |
| `ikev1` | `aggressive_auth_methods`, `aggressive_psk` | what aggressive mode serves, with its own key table |
| `ikev1` | `repeat_after_decryption_failure`, `answer_dpd`, `established_lifetime_ms` | behaviour after a failed message 5, DPD acknowledgement, keeping the SA |
| `ikev1.sa_response` | `doi`, `transform_id`, `attributes: !canonical {…}` | the transform written anew: order, defaults, unknown authentication methods, numbers in their shortest form |
| `ikev1.psk`, `ikev2.auth.psk` entries | `id_type`, `suffix` | the identification type a key needs; a domain suffix |
| `ikev1` | `unknown_identity: !notify_v1 {…}`, `xauth.after_rejection`, `padding.v1_pad_when_aligned` | |
| `ikev2` | `nonce_i_len`, `require_initial_header`, `reject_repeated_payloads`, `reject_other_transform_types`, `reject_transform_count_mismatch`, `reject_bad_inner_chain`, `silent_sa_init_payloads`, `invalid_sa_init_payloads`, `accept_zero_shared_secret` | request checks and their exceptions |
| `ikev2.sa_response` | `key_length: only`, `only_short` | only the key-length attribute comes back; `only_short`: the first one, in the short form |
| `ikev2.cookies` | `per_source_at_least`, `time_prefix`, `accept_trailing_bytes`, `first_payload_only`, `before_validation`, `hold_ms` | cookie demand and format; how long a source stays asked after it last met the threshold |
| `ikev2.auth` | `require_responder_id_match`, `responder_id_ignore_case`, `established_lifetime_ms`; `psk` entries `ignore_case` | identities compared in either case; the initiator's spelling of the responder's name is sent back |
| `ikev1` | `first_message_rules`, `key_exchange_rules`, `aggressive_rules` | payload types ignored, refused, or limited in number |
| `ikev1` | `ignore_zero_initiator_cookie`, `reserved_protocol_is_no_proposal`, `key_exchange_auth_methods`, `duplicate_first_any_port` | first-message checks; methods message 3 can follow; the IKEv1 override of the top-level field |
| `ikev1.transforms`, `ikev1.sa_response` | `any_transform_id`; `zero_number_as`, `spi_echo`, `key_length_zero_is_absent`, `long_lifetime_truncated` | how odd numbers, SPIs, key lengths and lifetimes come back |
| `ikev1.xauth` | `address_pool` (attribute value `pool_address`), `mode_config_for`, `repeat_mode_config`, `early_quick_mode`, `keep_after_finally` | per-client addresses, per-attribute replies, repeated requests, quick mode before and after XAUTH |
| `ikev2` | `sa_init_limits`, `auth_limits`, `proposal_rules`, `notify_data_rules` | payload counts in IKE_SA_INIT and IKE_AUTH, proposal numbers and SPI sizes, notification data lengths |
| `ikev2.proposal_rules` | `refuse_decreasing_numbers`, `key_length_only_on_encryption` | numbers that go down; a key length on a PRF, integrity or group transform |
| `ikev2` | `require_request_flags`, `close_on_invalid_request`, `refuse_empty_encrypted`, `create_child_sa_required`, `informational_echo`, `informational_close` | requests inside an IKE SA |
| `ikev2` | `ignore_empty_aead`, `ignore_empty_after_payload` | where an empty encrypted payload is left unanswered although `refuse_empty_encrypted` is set |
| `ikev2` | `half_open_survives_delete`, `informational_nat_detection` | a delete before IKE_AUTH keeps the SA; MOBIKE's NAT detection is answered |
| `ikev2.auth` | `responder_id_any_types` | IDr types that are taken for any responder |
| `ikev1` | `reject_transform_count_mismatch`, `ignore_phase_1_message_id`, `ignore_clear_delete` | a wrong transform count; a message ID on main-mode messages; a delete in clear before the keys |
| `ikev1` | `established {quick_mode, unreadable, mode_config}` (nullable) | what a kept SA without XAUTH answers: to quick mode, to a quick mode or transaction message that does not decrypt, and to a mode-config request (`{version, flags, payload_header_byte, reply}`) |
| `ikev1` payload rules | `ignored_errors` | an error notification among the extra payloads gets no answer |
| `ikev2.fragmentation` | `ignore_when_established`, `refuse_impossible_unverified` | fragments after authentication; fragments judged without a checksum |
| conditions | `!client_vendor_id_prefix`, `child_sa_requested`, `!auth_notify`, `!config_request`, `!client_hash_algorithm`, `!auth_method`, `!none_of` | what the request held |
| reactions | `!delete_v1`, `mirror_initiator_flag`, `responder_spi: echo_or_generated`, `random_hash`; v1 `missing_payload`, `unencrypted_auth`, `wrong_protocol`, `aggressive_rejected`, `aggressive_accepted`, `unsupported_auth_method`, `unexpected_payload`, `bad_ciphertext_length`; v2 `invalid_key_exchange`, `early_child_sa`, `established_child_sa`, `missing_identity`, `unprotected_in_sa`, `sa_init_in_sa`, `rekey_unknown_child` | |

A persona's `auth_shared_key` in `ikev2.auth.on_accept` is sent only when the initiator proved the configured key, and is then made with that key.

`IkePersona::validate()` refuses anything the crate cannot compute or that is inconsistent, for example:

- algorithm IDs it cannot compute, or AES without a valid key length;
- AEAD proposals that carry an integrity transform, or proposals that mix AEAD and non-AEAD ciphers;
- templates that lack a required payload, or notify data that is unavailable in that exchange;
- encrypted reactions sent before keys exist;
- nonce lengths outside 8–256 (IKEv1) or 16–256 (IKEv2) bytes;
- cookie lengths inconsistent with the hash;
- a non-positive amplification factor;
- retransmission schedules longer than 32 steps or 600 s per step;
- delay ranges with min above max;
- NAT-D payload types other than 20 or 130.

## Telemetry

`IkeEvent` has these variants:

- `Exchange`: request and response kinds, plus the outcome (for example `sa_init_sent`, `aggressive_hash_captured`, `duplicate:withheld`);
- `ClientOffer`: the raw proposal bytes, parsed transforms, vendor IDs with labels, notifies and the fingerprint;
- `Identity`;
- `Credential`;
- `ConfigRequest`;
- `Anomaly`: from the codec or the protocol layer;
- `Scanner`: single probe, transform enumeration, identity enumeration, version probing;
- `Amplification`;
- `Retransmission`;
- `SaClosed`.

Each `Credential` carries a `rsh_base::CapturedCredential` (`ChallengeResponse`), together with `matches_persona_key`: whether the proof verifies against the key the persona holds. With a `SignatureAuth` in the persona, a signature attempt also carries `signature: SignatureCheck {method, algorithm, verdict, chain, detail}`: the verdict (`valid`, `untrusted`, `expired`, `bad_signature`, `no_certificate`, `malformed`, `unsupported`) and, as credential material, each presented certificate examined (`subject`, `issuer`, `serial`, validity, key type, SHA-256); the raw certificates stay in `certificates`. `matches_persona_key` is then `true` for `valid`, `false` for `untrusted`, `expired` and `bad_signature`, and absent otherwise.

| Scheme | Captured from | `crackable` |
|---|---|---|
| `ike-aggressive-psk` | AM1, plus the HASH_R computed with the persona key, or with a random key for unknown identities | 9 hex fields `g_xr:g_xi:cky_r:cky_i:sai_b:idir_b:ni_b:nr_b:hash_r` (the colon-separated layout used by `psk-crack`) |
| `ike-aggressive-psk-initiator` | AM3 HASH_I | same layout, initiator view |
| `ike-main-psk`, `ike-main-sig-<method>` | MM5 decrypted with the persona key | none (the main-mode proof depends on g^xy) |
| `ike-main-encrypted` | MM5 that does not decrypt (unknown key) | none; the raw encrypted body is kept |
| `ikev2-psk` | IKE_AUTH AUTH with method 2 | `$ikev2-psk$<prf>$<hex signed octets>$<hex auth>`, a format of this crate; `crypto::ikev2::check_psk_line` verifies a candidate |
| `ikev2-auth-method-<n>` | other AUTH methods | none |
| `eap-identity`, `eap-type-<t>` | EAP responses | none |
| `ike-xauth` | XAUTH reply (USER_NAME, USER_PASSWORD or PASSCODE, DOMAIN), after HASH(1) verifies | none: a `Plaintext` (or `PlaintextBytes`) secret |

An XAUTH user name is also reported as an `Identity` with source `xauth`. An IKEv1 mode-config request becomes a `ConfigRequest`, whose `CpPayload.reserved` holds the reserved byte and the two identifier bytes, and whose `reserved_bit` is the short-form flag. A transaction message whose HASH(1) does not verify is reported as the `hash_mismatch` protocol anomaly.

## Resource bounds (`Limits`, defaults)

| Limit | Default |
|---|---|
| Half-open SAs | 512 (oldest evicted) |
| Per source | 16 SAs |
| Tracked sources | 4096 (LRU) |
| Per-source rate | 40 burst, 20/s |
| Expensive work (DH, decryption) | 64 burst, 32/s; beyond it, the `overload` reaction without state |
| Delayed sends | 2048 |
| Reassembly | 65 536 bytes |
| Enumeration threshold | 3 |
| Timer heap | Compacts lazily, bounded by the above |

Drops are counted per `DropReason`.

## Algorithms

| Kind | Supported |
|---|---|
| DH | MODP 768/1024/1536/2048/3072/4096/6144/8192, ECP-256/384/521 (RFC 5903), Brainpool P256r1/P384r1 (groups 28/29, RFC 6954), Curve25519 |
| Encryption | IKEv1: DES, 3DES, AES-CBC-128/192/256. IKEv2: 3DES, AES-CBC, AES-CTR (RFC 5930), AES-GCM-16 (each AES mode with 128, 192 and 256 bits), ChaCha20-Poly1305 (RFC 7634) |
| Hash / PRF | MD5, SHA1, SHA2-256/384/512; IKEv2 also AES-XCBC-PRF-128 (RFC 4434) and AES-CMAC-PRF-128 (RFC 4615) |
| Integrity (v2) | HMAC-MD5-96, HMAC-SHA1-96, HMAC-SHA2-256-128/384-192/512-256, AES-XCBC-96 (RFC 3566), AES-CMAC-96 (RFC 4494) |

All are pure Rust (RustCrypto including bp256/bp384 and chacha20poly1305, x25519-dalek, crypto-bigint for MODP). There is no OpenSSL. For the fixed-key AES PRFs, SKEYSEED uses the half-nonces as the key (RFC 7296 §2.14). AES-CTR and ChaCha20-Poly1305 pad like AEAD ciphers: no alignment, extra padding in 4-byte units.

## Tests

From the crate directory:

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

| Suite | Covers |
|---|---|
| `codec` | Hand-assembled RFC-layout messages, round trips of every payload type, malformed input |
| `crypto` | RFC 7748 X25519 vectors, MODP KATs computed offline, both KDFs and seal/open, audit lines |
| `persona` | Fixtures parse, validate and round-trip; strictness and `validate()` refusals |
| `ikev1`, `ikev2` | Byte-exact answers of both personas to the same probes, every reaction, cookies, retransmission, half-open expiry, fragmentation, NAT-T float, captures checked by recomputation in an in-test initiator |
| `resources` | Spoofed floods, caps, eviction, rate limits, amplification |
| `proptests` | Arbitrary and mutated input; no panic, bounded actions and state |
| `udp` | The reference driver on loopback sockets |
| `signature` | Certificates built in the test: valid, wrong key, intermediate, chains through a non-CA or beyond a path length, expired, none, garbage, another anchor; method 14 (DER, `r ‖ s`, unknown algorithm); IKEv1 ECDSA's HASH_I; arbitrary certificates and signatures (property); `ke_reserved` |
| `captured_strongswan` | The captured conversations of strongSwan 6.0.1, replayed and compared (below): offers, odd and malformed first messages, authentication, signed-in SAs minutes later, repeated and unreadable requests, fragments, XAUTH follow-ups, cookie timing; changed copies of them never panic |
| `ikescan` | ike-scan and psk-crack print the same about the engine as about the reference (Linux and Docker; `SKIPPED` otherwise) |
| `interop` | A real strongSwan initiator (see below) |

## Captured persona: strongSwan 6.0.1 (Debian 13)

`tests/fixtures/captured-strongswan-6.0.1/` holds the persona, 922 captured conversations and the output of ike-scan against the reference; `PROVENANCE.md` there names the capture behind every value, lists the assumed ones and the known differences. The reference is `lab/refs/strongswan-6.0.1/`.

- `cargo test --test captured_strongswan`: the client's datagrams are sent to the engine at the captured times; header fields, payload order, types, critical bits and bodies are compared (SPIs, key exchange values, nonces, NAT detection hashes and cookies masked; the NAT detection hashes of IKEv2 informationals are recomputed). Exchanges under keys (IKE_AUTH, main mode, XAUTH, mode-config, aggressive-mode message 3, IKEv1 fragments, DPD answers) are driven by a client that derives the keys of the run. Retransmissions must be due within 100 ms of the reference's.
- `cargo test --test ikescan`: default, offered-transform, aggressive-mode and IKEv2 probes, `--showbackoff` and `psk-crack`, run in a container on an internal network of the test's own; outputs must be equal after removing addresses, cookies, message identifiers, hashes and times, and backoff delays within 0.5 s. About 90 s. Needs the client image:

```bash
docker build -t rsh-proto-ike-capture:1 ../../lab/refs/strongswan-6.0.1/client
```

## strongSwan interop

**strongSwan interop** (`tests/interop.rs`, harness in `tests/swan/`) runs only if the image `rsh-proto-ike-strongswan:1` already exists. The tests never pull or build images. Build it once:

```bash
docker build -t rsh-proto-ike-strongswan:1 tests/interop
```

This is alpine 3.22 with strongSwan 5.9.14, about 36 MB. The test passes `tests/interop/initiate.sh` to the container, so the image only has to hold strongSwan. On Linux each test creates an `--internal` Docker network, binds the responder to its gateway address and attaches the initiator (`--cap-add NET_ADMIN`, in its own network namespace); elsewhere the responder binds the loopback and the container calls `host.docker.internal` (a container that cannot reach it skips the test; on Linux that is a failure). Containers and networks are named `rsh-proto-ike-*`, removed afterwards, one stack at a time. The whole file takes about two and a half minutes, most of it the large MODP groups in a debug build. NAT detection payloads stay in the persona: strongSwan reports no NAT, which checks them. Cases:

- pre-shared keys in IKEv2, IKEv1 main and aggressive mode, and a wrong key;
- every encryption, PRF, integrity and DH group of the table below that the image offers (not DES);
- signature authentication with certificates made by strongSwan's `pki`: RSA (method 1), RSA and ECDSA with RFC 7427 (method 14, PKCS #1 and PSS), ECDSA methods 9 to 11, an intermediate authority, an unknown authority, an expired certificate, in IKEv2; RSA, ECDSA 9 to 11 (also with a SHA-1 proposal), intermediate and unknown authority in IKEv1 main mode;
- XAUTH accepted, rejected and run after a rejected phase 1, with mode-config; main-mode key trial by identity;
- IKEv1 and IKEv2 fragmentation in both directions (IKEv2 with a responder certificate in the refusal);
- cookies; EAP (strongSwan verifies the responder's AUTH before it answers the identity request);
- NAT-T on port 4500 (non-ESP marker) for IKEv2 and IKEv1, and the draft-02 variant (NAT-D payload 130).

## Verified vs assumed

**Compared with a real system, strongSwan 6.0.1 as a responder** (the captured persona; `tests/captured_strongswan.rs`, `tests/ikescan.rs`): answers to IKE_SA_INIT and main/aggressive-mode offers, error and silence behaviour for malformed, unknown-version and unknown-exchange input, cookies and half-open limits, retransmission times, NAT-T, IKEv2 PSK IKE_AUTH outcomes and requests inside an IKE SA, IKEv1 main mode, XAUTH, mode-config and aggressive mode, signed-in IKEv1 SAs (quick mode, dead peer detection, deletion, repeats), what ike-scan prints for the captured cases and its backoff verdict. The known exceptions are listed in the fixtures' `PROVENANCE.md`.

**Verified against an independent implementation (strongSwan 5.9.14 as an initiator, `tests/interop.rs`):**

- IKEv2: the DH groups, PRFs, ciphers and integrity algorithms of the table above (all but Brainpool 224/512 and DES, which are not served), SKEYSEED and `prf+`, SK decryption and integrity, PSK AUTH in both directions (the responder's in the EAP flow), signature verification of methods 1, 9, 10, 11 and 14, RFC 7383 fragmentation both ways, cookies, the EAP identity exchange, NAT detection and the non-ESP marker.
- IKEv1: SKEYID and key expansion, phase-1 IV and CBC, HASH_R, HASH_I, the encrypted informational with HASH(1), signature verification of method 3 and of ECDSA 9 to 11, XAUTH and mode-config, vendor fragmentation both ways, main-mode key trial, the RFC 3947 and draft-02 NAT-T variants.

**Verified against published vectors:** X25519 (RFC 7748). The MODP KATs come from the RFC 2409/3526 primes, computed independently offline.

**Assumed, not verified:**

- **Illustrative personas:** every value of `illustrative-gateway-{a,b}`. Only strongSwan 6.0.1 was captured.
- **Other initiators:** only strongSwan and ike-scan were used. In particular the IKEv1 ECDSA form (HASH_I computed with the curve's hash and signed without hashing again) is strongSwan's; other implementations may differ.
- **Audit formats:** `psk-crack` recovers the key from the aggressive-mode hash ike-scan collects from the engine; it was not fed the line in this crate's telemetry. The `$ikev2-psk$` format is this crate's own.
- **XAUTH RSA methods (65005/65006)** were not driven by a real initiator; IKEv2 method 1 with a SHA-2 `DigestInfo` neither (strongSwan used SHA-1).
- **Derivations** of the cookie and responder SPI only need to be self-consistent.

## Known gaps

- **Against the captured strongSwan:** AES-CCM, AES-GCM with 8- and 12-byte tags, Camellia and groups 30 and 32 are not computed (offers of only these are refused, mixed offers answered with the next computed one); the responder holds no private key, so certificate authentication is always refused; no child SA is created, traffic selectors are not evaluated and the IKE SA cannot be rekeyed; the responder answers dead peer detection and does not start it. The full list is in the fixtures' `PROVENANCE.md`.
- After a sign-in, a duplicated IKEv1 datagram can get an answer strongSwan does not send (N(PAYLOAD_MALFORMED) for a repeated XAUTH reply or status acknowledgement), or none where it repeats its own.
- An IKEv1 quick mode or transaction message that cannot be read gets another notification than strongSwan's, or none, except for whole blocks of noise.
- Some deletes and dead-peer-detection combinations end the SA here and not on strongSwan, so a later probe of the same SA is answered there only.
- Several odd IKEv1 and IKEv2 requests (repeated or surplus payloads, short nonces, odd lengths, proposals with a shared number, partial NAT detection) are refused by one side and accepted by the other.
- An empty encrypted payload under AES-CTR, a REKEY_SA with protocol 0 or 1 or without traffic
  selectors, and IKEv1 exchange types 3 and 33 inside an SA are answered unlike strongSwan.
- `ike-scan --nextpayload=2` prints another notification number than against strongSwan.
- The default `Limits` drop one source's datagrams beyond a burst of 40 (decryptions beyond 64); a reference under test may take more, such as 255 fragments at once.
- **IKEv1 coverage:**
  - DSS (method 2) and the RSA-encryption methods (4, 5) are not verified;
  - a persona cannot accept signature methods and aggressive mode at once (the responder would have to sign in AM2), so enabling main-mode signatures turns aggressive-mode PSK capture off for that persona;
  - XAUTH follows pre-shared-key phase 1 only (no hybrid or signature XAUTH); no quick mode, by design. The initiator's quick mode request is reported as an `UnsupportedExchange` anomaly and gets the `early_quick_mode` reaction before XAUTH is done, the `finally` reaction after it, and in a kept SA without XAUTH the `established.quick_mode` one;
  - a kept SA (XAUTH accepted, or `established_lifetime_ms` after a plain sign-in) ends on a delete that names its cookies, no longer counts as half-open, and answers dead peer detection; a probe sent while XAUTH is pending is answered after the sign-in (at most eight are held, each with at most 64 bytes of sequence data);
- **IKEv2 coverage:**
  - the responder never signs its own AUTH; certificate requests (CERTREQ) are not matched against anchors; chain checks are names, signatures, validity period and the CA constraints above (no name constraints, revocation or extended key usage); only X.509 signature certificates (encoding 4) are decoded, others make the attempt `malformed`. Verification spends one expensive-work token; over budget, the attempt is not verified and the farm's policy decides as before;
  - a fragment whose `Total Fragments` differs from the first one's discards the reassembly; RFC 7383 §2.6 would start again with the larger total;
  - Brainpool 224 and 512 (groups 27 and 30) are missing, because there is no pure-Rust crate for them;
  - fragmented responses rely on the persona's own `IKE_SA_INIT` template to announce `IKEV2_FRAGMENTATION_SUPPORTED`. The responder checks only the initiator's notify.
- **Driver:** only the reference driver exists; RSHoney's datagram listener integration belongs to the integration crate.
