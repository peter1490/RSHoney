# rsh-proto-rdp

RDP server engine for RSHoney. It negotiates the way a specific Windows build would and records who tried to log in, and with what. It covers the connection sequence up to and including authentication:

| Stage | What happens |
|---|---|
| X.224 | Parse the Connection Request: `mstshash` cookie or routing token, `RDP_NEG_REQ`, correlation info. Persona rules choose the protocol, and the engine answers with a Connection Confirm (`RDP_NEG_RSP` or `RDP_NEG_FAILURE`) or a silent close. |
| TLS | In-band upgrade through the caller's `rsh_base::TlsUpgrader` (skipped when standard RDP security is selected). |
| RDSTLS | Capabilities PDU, the client's Authentication Request (redirection user, domain and password blob, or an auto-reconnect cookie), Authentication Response with a persona result code. |
| CredSSP / NLA | `TSRequest` exchange. Raw NTLMSSP or SPNEGO tokens go through `rsh_base::TokenExchangeFactory`; the engine never parses NTLM. For an accepted honey account the engine also does the public-key binding (legacy for v2–4, nonce hash for v5–6) and decrypts `TSCredentials` (password, smart card or Remote Guard). Failures are reported with an `errorCode` or a disconnect, depending on the persona and the client's version. |
| HYBRID_EX | Sends the Early User Authorization Result. |
| MCS / GCC | Parses the Connect Initial and all client data blocks, then sends a Connect Response with persona-ordered server blocks. Handles Erect Domain, Attach User and Channel Join. |
| Standard RDP security | `SC_SECURITY` with a server random and the persona's certificate; the Security Exchange PDU is decrypted with the persona's RSA key; session keys, RC4 (with the 4096-packet key update) and the MAC (plain or salted) protect every later PDU in both directions. |
| Client Info | Captures user, domain, password, client address and directory, and decodes the auto-reconnect cookie (logon id, verifier). Without NLA, `rsh_base::AuthPolicy` decides. |
| Activation | Optional: Demand Active with persona capability sets, the client's Confirm Active (capability sets recorded), and the finalisation PDUs the persona plays after each client PDU (Synchronize, Control, Persistent Key List, Font List). No graphics. |
| Ending | Licence Error PDU (or skip), Set Error Info PDU, Disconnect Provider Ultimatum. Each step comes from the persona. |

A graphical session is out of scope. When policy wants one, the caller relays the TCP connection to a VM before this engine is involved.

## Public API

```rust
pub async fn serve_connection(
    io: impl rsh_base::Io,
    conn: rsh_base::ConnInfo,
    persona: Arc<RdpPersona>,
    handler: Arc<dyn RdpHandler>,
    env: Arc<dyn rsh_base::Env>,
) -> Result<RdpSummary, RdpError>;      // Err only for configuration errors

pub trait RdpHandler: Send + Sync + 'static {
    fn on_event(&self, conn: &ConnInfo, event: RdpEvent);
    fn on_extension_event(&self, conn: &ConnInfo, event: RdpExtensionEvent) {}  // default: drop
    fn tls_upgrader(&self) -> Option<Arc<dyn TlsUpgrader>>;              // required if the persona can select TLS/NLA
    fn token_exchange(&self) -> Option<Arc<dyn TokenExchangeFactory>>;   // required if the persona can select NLA
    fn auth_policy(&self) -> Arc<dyn AuthPolicy>;                         // default: reject all
    fn server_public_key(&self, conn: &ConnInfo) -> Option<Vec<u8>>;    // SubjectPublicKey of the TLS cert
    fn session_security(&self, mech: &Mechanism, key: &[u8]) -> Option<Box<dyn SessionSecurity>>; // default: NTLM
}
```

- `RdpEvent` is serde, internally tagged with `event`. The variants are:
  - `connection_request` (raw bytes and parsed request)
  - `negotiation`
  - `tls_established` / `tls_failed`
  - `credssp_start` (client version, mechanism, first token, raw `TSRequest`)
  - `public_key_binding` (scheme, effective version, verified)
  - `early_user_authorization`
  - `client_data` (Connect Initial, H.221 key and every GCC block, including unknown ones)
  - `client_info` (password removed)
  - `credential` (a `rsh_base::CapturedCredential` with its source and decision)
  - `anomaly` (stage, kind, detail, excerpt of at most 64 bytes)
  - `disconnect`
- Credential sources:
  - `cookie_hint`: the `mstshash` user name, with no secret.
  - `nla_token_exchange`: whatever the token exchange returns, for example an NTLMv2 challenge-response.
  - `rdstls`: the RDSTLS redirection credential; the password blob is opaque and reported as `Hash { scheme: "rdstls-redirection-password", value: hex }`.
  - `credssp_ts_credentials`: the clear-text password after NLA.
  - `client_info`: clear text without NLA. After NLA it is informational, with decision `None`.
- `RdpExtensionEvent` (serde, tag `event`), through `on_extension_event`: `standard_security_selected` (client methods, chosen method and level, server random), `security_exchange` (encrypted and decrypted client random), `mac_mismatch`, `rdstls_capabilities`, `rdstls_auth_request` (user, domain, GUID, password length, auto-reconnect cookie), `rdstls_auth_response`, `demand_active_sent`, `confirm_active` (every capability set, general capability OS fields), `activation_pdu`, `fast_path_pdu`, `activation_complete`. New stages: `rdstls`, `activation`.
- `ConnectionRequest.routing` interprets the routing token: `msts` (target IPv4 address and port decoded from `Cookie: msts=`), `tsv` (Connection Broker URL and collection), `cookie` or `opaque`. `ExtendedInfo.auto_reconnect_cookie` decodes `ARC_CS_PRIVATE_PACKET`.
- `RdpSummary` holds the last stage, the disconnect reason, cookie, requested protocols, negotiation result, TLS summary, CredSSP client version, number of credentials and anomalies, authenticated principal, client name and build, duration, the standard-security method and whether the activation completed.
- `codec::*` exposes the PDU codecs (TPKT, X.224, BER, PER, MCS, GCC, Client Info, licensing, Share Data, TSRequest and TSCredentials, Security Exchange, RDSTLS, Demand/Confirm Active and finalisation PDUs) for tests and for other crates.
- `stdsec` implements standard RDP security: proprietary-certificate parsing, raw RSA decryption of the client random, key derivation (40/56/128-bit), RC4 with key update, MAC and salted MAC.
- `sealing::NtlmSessionSecurity` implements NTLM session security with extended session security, following [MS-NLMP] 3.4. It is used to unseal `pubKeyAuth` and `authInfo`.
- `client_binding` and `server_binding` compute the CredSSP binding values.

## Persona reference (`RdpPersona`, serde, unknown keys rejected)

Two illustrative fixtures live under `tests/fixtures/`: `illustrative-windows-server-nla.yaml` and `illustrative-windows-server-tls.yaml`. `RdpPersona::validate()` runs at the start of every connection.

| Section | Fields |
|---|---|
| `descriptor` | Free-form identifier. |
| `x224` | `confirm_dst_ref` and `confirm_src_ref`. Each is `{mode: echo_client_source_ref}` or `{mode: fixed, value}`. Also `confirm_class_option`. |
| `negotiation` | `response_flags`, `failure_flags` and `rules`, an ordered list where the first match wins. Each rule is `when: {all_of, any_of, none_of, only_standard_security, request_flags_all}` with `then: {action: select, protocol, flags?} \| {action: fail, code} \| {action: disconnect}`. Also `otherwise` and `without_negotiation_request`. The protocols are `rdp` (standard security), `ssl`, `hybrid`, `hybrid_ex`, `rdstls` and `rdsaad`; all but `rdsaad` can be selected. Selecting `rdp` for a client that sent no `RDP_NEG_REQ` sends a Connection Confirm without `RDP_NEG_RSP`. |
| `credssp` | `server_version` (2–6), `reply_version` (`server` or `negotiated`), `min_client_version`, `accept_raw_ntlm`, `accept_spnego`, `error_code_client_versions`, and `encoding: {length_form: minimal\|long2, error_code: signed\|unsigned}`. Failure behaviour is `on_unsupported_version`, `on_unsupported_mechanism`, `on_rejected_account`, `on_token_failure`, `on_binding_failure` and `on_bad_credentials`, each `{error_code: u32 \| null}`. With `null`, the server disconnects without sending a code. |
| `early_user_authorization` | `accepted_result`. |
| `mcs` | `result` and `called_connect_id`. `domain_parameters` holds the 8 T.125 values. `ber_length_form`. `gcc` covers the response fields: `{node_id, tag, result, h221_key, connect_pdu_length?}`. `block_order` lists `core`, `security`, `network`, `message_channel` and `multitransport`. `core: {version, echo_requested_protocols, early_capability_flags?}`. `security: {encryption_method, encryption_level}`, which must be 0/0 (enhanced security; standard security has its own section). `network: {io_channel_id, pad_odd_channel_count, max_static_channels}`. Also `message_channel`, `multitransport_flags?` and `user_channel` (`{mode: after_channels}` or `{mode: fixed, value}`). Then `server_initiator`, `attach_user_result`, `join_unknown_channel_result`, and `share`, which holds the Share Data header fields including `uncompressed_length` (`total_length`, `payload` or `fixed`). |
| `licensing` | `{mode: error_alert, security_flags, security_flags_hi, preamble_flags, error_code, state_transition, blob_type}` or `{mode: skip}`. |
| `endings` | `accepted` and `rejected`, each `{error_info?, disconnect_reason?}`. |
| `timeouts` | In milliseconds: `connection_request_ms`, `tls_handshake_ms`, `credssp_message_ms`, `mcs_message_ms`, `session_total_ms`, `hang_ms`, `shutdown_ms`. |
| `limits` | `max_credssp_message_len`, `max_credssp_rounds`, `max_mcs_pdus`, `max_rdstls_field_len` (default 4096). |
| `standard_security` | Optional, required when a rule selects `rdp`: `method_preference` (`[2, 8, 1]`-style list of `0x01`/`0x02`/`0x08`), `encryption_level` (0–3), `use_ext_encryption_methods`, `server_certificate` (hex, sent verbatim: proprietary or X.509 chain), `private_key: {modulus, private_exponent}` (big-endian hex; checked against a proprietary certificate), `secure_checksum`, `low_level_server_header` (flags or null), `license_encryption` (`never`, `always`, `when_client_requests`). |
| `rdstls` | Optional, required when a rule selects `rdstls`: `version`, `supported_versions`, `accepted_result`, `rejected_result`, `close_after_rejection`. |
| `activation` | Optional: `only_when_accepted`, `share_id`, `pdu_source`, `source_descriptor` (hex), `pad2_octets`, `capability_sets: [{capability_type, data (hex)}]`, `session_id`, `finalisation: [{after, send}]` where `after` is `confirm_active`, `synchronize`, `control_cooperate`, `control_request_control`, `persistent_key_list` or `font_list` and `send` is `{pdu: synchronize, message_type, target_user}`, `{pdu: control, action, grant_id, control_id}`, `{pdu: font_map, ...}` or `{pdu: raw, pdu_type2, payload}` (ids are `{mode: fixed, value}`, `user_channel`, `server_initiator` or `io_channel`); `complete_after`, `max_client_pdus`. |
| `violations` | One action per kind: `not_tpkt`, `bad_tpkt_length`, `bad_connection_request`, `bad_negotiation_request`, `unexpected_tpdu`, `bad_credssp_message`, `bad_mcs_connect_initial`, `selected_protocol_mismatch`, `bad_mcs_domain_pdu`, `unexpected_mcs_pdu`, `bad_client_info`, `limit_exceeded`, and (default `close`) `no_common_encryption_method`, `bad_security_exchange`, `bad_encrypted_pdu`, `bad_rdstls_message`, `bad_activation_pdu`. Each action is `{action: close}`, `{action: hang}`, `{action: x224_disconnect, reason}` or `{action: mcs_disconnect, reason}`. |

## Hostile input

- No `unwrap`, `expect`, `panic` or unchecked indexing in library code; lints enforce this outside tests. Arithmetic on input is checked or saturating.
- Memory is bounded: a TPKT carries at most 65 535 bytes. CredSSP messages are capped by `limits`. Token, block, channel and unknown-field counts are capped.
- Time is bounded: every read has a stage timeout, the whole session has `session_total_ms`, and the shutdown has `shutdown_ms`.
- The engine never touches the host: no files, no processes, no outbound connections.

## Verification status

The following is verified against a real client or the specification:
- **FreeRDP 3.15.0** (`xfreerdp3 /auth-only`, Alpine image, `tests/interop_freerdp.rs`) against the engine with real TLS (rustls, TLS 1.3) and a test-only NTLMv2 server:
  - X.224 negotiation, CredSSP v6 and the nonce-hash binding in both directions.
  - `TSCredentials` decryption, which captures the clear-text password.
  - A rejected account: FreeRDP receives `errorCode` `0xC000006D` and reports `LOGON_FAILURE`.
- Known-answer tests from the annotated examples of [MS-RDPBCGR] 4.1.1–4.1.11:
  - X.224 CR and CC.
  - Connect Initial and the Connect Response header.
  - Erect Domain, Attach User Request and Confirm, Channel Join Request and Confirm, Send Data headers and the Disconnect Provider Ultimatum.
  - Client Info.
  - The licence valid-client PDU.
  - The Share Data header layout.
- Known-answer tests from [MS-NLMP] 4.2.4.4: seal and sign keys and the GSS_WrapEx signature and ciphertext. Known RC4 vectors.

The following is not verified and is assumed:
- Every value in the two fixtures beyond the spec examples is a placeholder, not a capture: flags, failure codes, CredSSP version, server core version, error-info codes, licence choice, timeouts and violation reactions. The fixtures are named `illustrative-*` and marked `UNVERIFIED`. Before exposure, build personas from captures of pinned Windows builds.
- Whether Windows reports the `errorCode` to CredSSP v2 and v5 clients. The fixture assumes it reports to v3, v4 and v6 only, following the [MS-CSSP] text.
- The order in which Windows sends the licence, error-info and disconnect PDUs, as well as the exact moment of the TCP close.
- Standard RDP security was compared line by line with the published [MS-RDPBCGR] text (learn.microsoft.com, fetched 2026-12): 5.3.5.1 (pre-master secret, `A`/`BB`/`CCC` and `X`/`YY`/`ZZZ` salted hashes, MAC key and the server's encryption and decryption keys, 40-bit `D1 26 9E` and 56-bit `D1` salting of the first 64 bits), 5.3.6.1 and 5.3.6.1.1 (MAC with `Pad1`/`Pad2`, data length and the cumulative encryption count), 5.3.7.1 (update after 4,096 packets, `TempKey` from the initial and current keys, RC4 of the temporary key, re-salting). The code matched the text in every step; nothing was changed. The unit test `stdsec::tests::ms_rdpbcgr_section_4_known_answers` checks the RSA decryption of the client random with the 4.8 sample key set and the parsing of the 4.1.4 proprietary certificate. The spec has no worked example of the key derivation, the MAC or the key update (the 4.1 sequence gives the client random only encrypted, to a key whose private half is not published), so those steps are verified against the text, not against vectors. The [MS-RDPELE] section 4 licensing examples were tried as vectors for the shared salted-hash construction and are not mutually consistent (the premaster secret of 4.2 does not decrypt the challenge of 4.4), so they were not used.
- RDSTLS and the activation are written from the specification as remembered, with no client run in this round: the fast-path encryption flags, the RDSTLS field layout and result codes, and the Demand Active layout. No persona with captured capability sets or a captured certificate exists yet.
- mstsc itself has not been tested: no Windows client is available here. The SPNEGO path is covered only by the default `session_security` (fresh NTLM state, per [MS-SPNG] 3.3.5.1) and unit tests.

## Tests

```sh
cd crates/rsh-proto-rdp
cargo test                                   # all suites; the interop test skips without Docker or the image
docker build -t rsh-proto-rdp-freerdp:1 tests/docker   # once, with network, to enable the interop test
```

| Suite | Contents |
|---|---|
| unit | Codec known-answer tests, sealing vectors, binding helpers. |
| `negotiation` | Persona rules, failure codes, violations, timeouts, fixture validation. |
| `nla` | Full NLA round trips (v6 nonce hash, v2 legacy, HYBRID_EX), rejection by client version, binding mismatch, tampered `authInfo`, client `errorCode`, garbage input and size limits. Uses a plain-duplex TLS stand-in and a scripted token exchange. |
| `tls_client_info` | TLS without NLA through Client Info, licence and ending; downgrade detection; unknown channels; floods. |
| `proptest_codecs` | Arbitrary and mutated bytes into every decoder; round trips for `TSRequest` and sealing. |
| `proptest_engine` | Arbitrary bytes injected at each stage, with time paused. Asserts no panic, termination within `session_total_ms + shutdown_ms`, at most 64 events, and excerpts of at most 64 bytes. |
| `interop_freerdp` | The real-client test described above. |

## Known gaps

- FIPS standard security (`ENCRYPTION_METHOD_FIPS`, level 4) and RDSAAD are not implemented.
- Standard security key derivation, MAC and key update have no known-answer vector: [MS-RDPBCGR] section 4 publishes none. A FreeRDP run with `/sec:rdp` (40-, 56- and 128-bit, past 4,096 packets to exercise the key update, with and without the salted MAC) is the next step. RDSTLS and the activation have no tests yet.
- RDSTLS auto-reconnect requests are always rejected (the server keeps no cookies); the redirection password blob is recorded, not decrypted.
- Kerberos session security for `pubKeyAuth`: a handler can supply one through `session_security`. The default covers NTLM only.
- The activation stops at the persona's last finalisation PDU; the graphical session (bitmap updates, input handling) is out of scope.
- No ALPN or TLS-level fingerprint is recorded here; the upgrader owns that.
- Multitransport requests and Remote Credential Guard credentials are recorded but not acted on. Auto-reconnect cookies are decoded but never validated.
