# rsh-proto-rdp

RDP server engine for RSHoney. It negotiates the way a specific Windows build would and records who tried to log in, and with what. It covers the connection sequence up to and including authentication:

| Stage | What happens |
|---|---|
| X.224 | Parse the Connection Request: `mstshash` cookie or routing token, `RDP_NEG_REQ`, correlation info. Persona rules choose the protocol, and the engine answers with a Connection Confirm (`RDP_NEG_RSP` or `RDP_NEG_FAILURE`) or a silent close. |
| TLS | In-band upgrade through the caller's `rsh_base::TlsUpgrader`. |
| CredSSP / NLA | `TSRequest` exchange. Raw NTLMSSP or SPNEGO tokens go through `rsh_base::TokenExchangeFactory`; the engine never parses NTLM. For an accepted honey account the engine also does the public-key binding (legacy for v2–4, nonce hash for v5–6) and decrypts `TSCredentials` (password, smart card or Remote Guard). Failures are reported with an `errorCode` or a disconnect, depending on the persona and the client's version. |
| HYBRID_EX | Sends the Early User Authorization Result. |
| MCS / GCC | Parses the Connect Initial and all client data blocks, then sends a Connect Response with persona-ordered server blocks. Handles Erect Domain, Attach User and Channel Join. |
| Client Info | Captures user, domain, password, client address and directory. Without NLA, `rsh_base::AuthPolicy` decides. |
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
  - `credssp_ts_credentials`: the clear-text password after NLA.
  - `client_info`: clear text without NLA. After NLA it is informational, with decision `None`.
- `RdpSummary` holds the last stage, the disconnect reason, cookie, requested protocols, negotiation result, TLS summary, CredSSP client version, number of credentials and anomalies, authenticated principal, client name and build, and duration.
- `codec::*` exposes the PDU codecs (TPKT, X.224, BER, PER, MCS, GCC, Client Info, licensing, Share Data, TSRequest and TSCredentials) for tests and for other crates.
- `sealing::NtlmSessionSecurity` implements NTLM session security with extended session security, following [MS-NLMP] 3.4. It is used to unseal `pubKeyAuth` and `authInfo`.
- `client_binding` and `server_binding` compute the CredSSP binding values.

## Persona reference (`RdpPersona`, serde, unknown keys rejected)

Two illustrative fixtures live under `tests/fixtures/`: `illustrative-windows-server-nla.yaml` and `illustrative-windows-server-tls.yaml`. `RdpPersona::validate()` runs at the start of every connection.

| Section | Fields |
|---|---|
| `descriptor` | Free-form identifier. |
| `x224` | `confirm_dst_ref` and `confirm_src_ref`. Each is `{mode: echo_client_source_ref}` or `{mode: fixed, value}`. Also `confirm_class_option`. |
| `negotiation` | `response_flags`, `failure_flags` and `rules`, an ordered list where the first match wins. Each rule is `when: {all_of, any_of, none_of, only_standard_security, request_flags_all}` with `then: {action: select, protocol, flags?} \| {action: fail, code} \| {action: disconnect}`. Also `otherwise` and `without_negotiation_request`. The protocols are `ssl`, `hybrid`, `hybrid_ex`, `rdstls` and `rdsaad`; only the first three can be selected. |
| `credssp` | `server_version` (2–6), `reply_version` (`server` or `negotiated`), `min_client_version`, `accept_raw_ntlm`, `accept_spnego`, `error_code_client_versions`, and `encoding: {length_form: minimal\|long2, error_code: signed\|unsigned}`. Failure behaviour is `on_unsupported_version`, `on_unsupported_mechanism`, `on_rejected_account`, `on_token_failure`, `on_binding_failure` and `on_bad_credentials`, each `{error_code: u32 \| null}`. With `null`, the server disconnects without sending a code. |
| `early_user_authorization` | `accepted_result`. |
| `mcs` | `result` and `called_connect_id`. `domain_parameters` holds the 8 T.125 values. `ber_length_form`. `gcc` covers the response fields: `{node_id, tag, result, h221_key, connect_pdu_length?}`. `block_order` lists `core`, `security`, `network`, `message_channel` and `multitransport`. `core: {version, echo_requested_protocols, early_capability_flags?}`. `security: {encryption_method, encryption_level}`, which must be 0/0. `network: {io_channel_id, pad_odd_channel_count, max_static_channels}`. Also `message_channel`, `multitransport_flags?` and `user_channel` (`{mode: after_channels}` or `{mode: fixed, value}`). Then `server_initiator`, `attach_user_result`, `join_unknown_channel_result`, and `share`, which holds the Share Data header fields including `uncompressed_length` (`total_length`, `payload` or `fixed`). |
| `licensing` | `{mode: error_alert, security_flags, security_flags_hi, preamble_flags, error_code, state_transition, blob_type}` or `{mode: skip}`. |
| `endings` | `accepted` and `rejected`, each `{error_info?, disconnect_reason?}`. |
| `timeouts` | In milliseconds: `connection_request_ms`, `tls_handshake_ms`, `credssp_message_ms`, `mcs_message_ms`, `session_total_ms`, `hang_ms`, `shutdown_ms`. |
| `limits` | `max_credssp_message_len`, `max_credssp_rounds`, `max_mcs_pdus`. |
| `violations` | One action per kind: `not_tpkt`, `bad_tpkt_length`, `bad_connection_request`, `bad_negotiation_request`, `unexpected_tpdu`, `bad_credssp_message`, `bad_mcs_connect_initial`, `selected_protocol_mismatch`, `bad_mcs_domain_pdu`, `unexpected_mcs_pdu`, `bad_client_info`, `limit_exceeded`. Each action is `{action: close}`, `{action: hang}`, `{action: x224_disconnect, reason}` or `{action: mcs_disconnect, reason}`. |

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

- Standard RDP security (RSA key exchange and RC4 encryption of the Security Exchange and Client Info PDUs) is not implemented. Personas must refuse it, and validation rejects an encryption method or level other than 0.
- RDSTLS and RDSAAD are not implemented.
- Kerberos session security for `pubKeyAuth`: a handler can supply one through `session_security`. The default covers NTLM only.
- The non-NLA path always ends after licensing. Capability exchange, finalisation and the graphical session are out of scope.
- No ALPN or TLS-level fingerprint is recorded here; the upgrader owns that.
- Multitransport requests and Remote Credential Guard credentials are recorded but not acted on. For auto-reconnect cookies only the length is recorded, not the content.
- The redirection routing token is captured but not interpreted.
