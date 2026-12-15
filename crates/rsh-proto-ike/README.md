# rsh-proto-ike

A persona-driven, sans-IO IKEv1/IKEv2 **responder** for RSHoney.

It answers ISAKMP/IKE probes and negotiations exactly as a persona dictates. It records everything an initiator reveals: proposals, vendor IDs, identities, pre-shared-key audit material, EAP identities and configuration requests. It **never establishes a tunnel**: after authentication it sends the persona's refusal and discards all state. No child SA is ever created.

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
- Even an *accept* decision yields a refusal: the persona's `auth_accepted` reaction in IKEv1, its `on_accept` template in IKEv2.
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

The persona is strict serde (`deny_unknown_fields`) and YAML or JSON. In YAML, externally tagged enums use tags (`!keyed_hash {…}`, `!notify_v2 {…}`) and unit variants are plain strings (`silence`, `sa`). See `tests/fixtures/illustrative-gateway-{a,b}.yaml` for complete examples. Both are **invented** values.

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
- **Fragmentation:** accepted or not, and the maximum number of fragments (RFC 7383).
- **Authentication (`auth`):**
  - the responder ID and the PSK table;
  - templates `on_reject`, `on_accept` and `no_auth`;
  - an optional EAP flow: `IDr`, `AUTH` and an EAP request, giving the EAP identity, then refusal.
- **Other templates and encryption:** `informational_response`; `padding`.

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

Each `Credential` carries a `rsh_base::CapturedCredential` (`ChallengeResponse`), together with `matches_persona_key`: whether the proof verifies against the key the persona holds.

| Scheme | Captured from | `crackable` |
|---|---|---|
| `ike-aggressive-psk` | AM1, plus the HASH_R computed with the persona key, or with a random key for unknown identities | 9 hex fields `g_xr:g_xi:cky_r:cky_i:sai_b:idir_b:ni_b:nr_b:hash_r` (the colon-separated layout used by `psk-crack`) |
| `ike-aggressive-psk-initiator` | AM3 HASH_I | same layout, initiator view |
| `ike-main-psk`, `ike-main-sig-<method>` | MM5 decrypted with the persona key | none (the main-mode proof depends on g^xy) |
| `ike-main-encrypted` | MM5 that does not decrypt (unknown key) | none; the raw encrypted body is kept |
| `ikev2-psk` | IKE_AUTH AUTH with method 2 | `$ikev2-psk$<prf>$<hex signed octets>$<hex auth>`, a format of this crate; `crypto::ikev2::check_psk_line` verifies a candidate |
| `ikev2-auth-method-<n>` | other AUTH methods | none |
| `eap-identity`, `eap-type-<t>` | EAP responses | none |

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
| DH | MODP 768/1024/1536/2048/3072/4096/6144/8192, ECP-256/384/521 (RFC 5903), Curve25519 |
| Encryption | IKEv1: DES, 3DES, AES-CBC-128/192/256. IKEv2: 3DES, AES-CBC, AES-GCM-16 |
| Hash / PRF | MD5, SHA1, SHA2-256/384/512 |
| Integrity (v2) | HMAC-MD5-96, HMAC-SHA1-96, HMAC-SHA2-256-128/384-192/512-256 |

All are pure Rust (RustCrypto, x25519-dalek, crypto-bigint for MODP). There is no OpenSSL.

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
| `interop` | A real strongSwan initiator (see below) |

**strongSwan interop** (`tests/interop.rs`) runs only if the image `rsh-proto-ike-strongswan:1` already exists. The test never pulls or builds images. Build it once:

```bash
docker build -t rsh-proto-ike-strongswan:1 tests/interop
```

This is alpine 3.22 with strongSwan 5.9.14, about 36 MB. The test exercises:

- **IKEv2:** AES-CBC-256/SHA2-256/ECP-256, AES-GCM-256/X25519, AES-128/SHA1/MODP-2048, and a wrong key.
- **IKEv1 aggressive mode:** AES-256/SHA2-256/MODP-2048.
- **IKEv1 main mode:** AES-128/SHA1/MODP-2048 and 3DES/SHA1/MODP-1024.

Containers are named `rsh-proto-ike-interop-*` and removed afterwards. The test skips cleanly without Docker, or if the container cannot reach the host loopback (it uses Docker Desktop's `host.docker.internal`). The test persona omits NAT-D and NAT-T vendor IDs, so strongSwan sees no NAT and does not float to port 4500, which a test may not bind.

## Verified vs assumed

**Verified against an independent implementation (strongSwan 5.9.14):**

- IKEv2:
  - the DH groups listed above;
  - SKEYSEED and `prf+`;
  - SK decryption and integrity;
  - PSK AUTH (`matches_persona_key` agrees with strongSwan's key, and the audit line verifies);
  - strongSwan accepts the encrypted `AUTHENTICATION_FAILED` refusal.
- IKEv1:
  - SKEYID and key expansion;
  - phase-1 IV and CBC;
  - HASH_R (strongSwan accepts it, so the `ike-aggressive-psk` line is built from a correct value);
  - HASH_I verification;
  - the encrypted informational with HASH(1), accepted by strongSwan.

**Verified against published vectors:** X25519 (RFC 7748). The MODP KATs come from the RFC 2409/3526 primes, computed independently offline.

**Assumed, not verified:**

- **Personas:** every persona value. No product was captured; the fixtures are illustrative.
- **Audit formats:** whether `psk-crack` (ike-scan) accepts the aggressive-mode line was not run against that tool. The `$ikev2-psk$` format is this crate's own.
- **Untested against real implementations:**
  - IKEv1 NAT-T draft variants;
  - IKEv2 fragmentation and EAP;
  - cookies;
  - signature authentication;
  - cookie and responder-SPI derivations, which only need to be self-consistent.
- **Timing:** retransmission and delay behaviour against real gateway timing.

## Known gaps

- **IKEv1 coverage:**
  - no IKEv1 fragmentation (the Cisco/strongSwan vendor extension);
  - no XAUTH or mode-config after phase 1 (the refusal comes first);
  - main-mode PSK keys can only be chosen per peer address or by default;
  - main-mode signature/RSA auth is captured, not verified.
- **IKEv2 coverage:**
  - no AES-CTR, AES-XCBC, CMAC, ChaCha20-Poly1305 or Brainpool groups; personas naming them fail `validate()`;
  - responses are never fragmented, even when large;
  - the reserved bytes of the KE payload are always zero;
  - signature or certificate AUTH is captured, never verified;
  - no responder certificates.
- **Driver:** only the reference driver exists; RSHoney's datagram listener integration belongs to the integration crate.
