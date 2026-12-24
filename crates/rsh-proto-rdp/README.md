# rsh-proto-rdp

RDP server engine for RSHoney. It negotiates the way the server its persona describes would (a Windows build, or xrdp) and records who tried to log in, and with what. It covers the connection sequence up to and including authentication:

| Stage | What happens |
|---|---|
| X.224 | Parse the Connection Request: `mstshash` cookie or routing token, `RDP_NEG_REQ`, correlation info. Persona rules choose the protocol, and the engine answers with a Connection Confirm (`RDP_NEG_RSP` or `RDP_NEG_FAILURE`) or a silent close. |
| TLS | In-band upgrade through the caller's `rsh_base::TlsUpgrader` (skipped when standard RDP security is selected). |
| RDSTLS | Capabilities PDU, the client's Authentication Request (redirection user, domain and password blob, or an auto-reconnect cookie, checked against the handler's store), Authentication Response with a persona result code. |
| CredSSP / NLA | `TSRequest` exchange. Raw NTLMSSP or SPNEGO tokens go through `rsh_base::TokenExchangeFactory`; the engine never parses NTLM. For an accepted honey account the engine also does the public-key binding (legacy for v2–4, nonce hash for v5–6) and decrypts `TSCredentials` (password, smart card or Remote Guard). Failures are reported with an `errorCode` or a disconnect, depending on the persona and the client's version. |
| HYBRID_EX | Sends the Early User Authorization Result. |
| MCS / GCC | Parses the Connect Initial and all client data blocks, then sends a Connect Response with persona-ordered server blocks. Handles Erect Domain, Attach User and Channel Join. |
| Standard RDP security | `SC_SECURITY` with a server random and the persona's certificate; the Security Exchange PDU is decrypted with the persona's RSA key; session keys, RC4 (with the 4096-packet key update) and the MAC (plain or salted), or FIPS (Triple DES-CBC and HMAC-SHA1), protect every later PDU in both directions. |
| Client Info | Captures user, domain, password, client address and directory, and decodes the auto-reconnect cookie (logon id, verifier). Without NLA, `rsh_base::AuthPolicy` decides; a cookie that verifies gives the session back whatever the password. |
| Activation | Optional: Demand Active with persona capability sets, the client's Confirm Active (capability sets recorded), and the finalisation PDUs the persona plays after each client PDU (Synchronize, Control, Persistent Key List, Font List), including a Save Session Info PDU with a fresh auto-reconnect cookie. A persona may also ask for dynamic virtual channels ([MS-RDPEDYC]). No graphics. |
| Ending | Licence Error PDU (or skip), Set Error Info PDU, Disconnect Provider Ultimatum. Each step comes from the persona. |

A graphical session is out of scope. When policy wants one, the caller relays the TCP connection to a VM before this engine is involved.

## Personas

| Fixtures under `tests/fixtures/` | What they are |
|---|---|
| `captured-xrdp-0.10.1/persona*.yaml` | **Captured** from xrdp 0.10.1 as Debian 13 packages it (`lab/refs/xrdp-0.10.1`): negotiate, TLS only, TLS only with an unreadable key, standard security only. See its `PROVENANCE.md`. |
| `illustrative-windows-server-*.yaml` | **Unverified** shapes of a Windows server, written from the specification. No Windows reference is available. |

The captured personas keep the server's behaviour after the logon: xrdp leaves its login window
up, so they hold the session open (`activation.hold`), answer as xrdp does, and report what is
typed. The engine draws nothing, so an interactive client sees an empty screen where xrdp shows
the window. Their RSA key and certificate are the lab image's and are public in this repository:
give a deployment its own pair.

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
    fn reconnect_store(&self) -> Option<Arc<dyn ReconnectStore>>;       // default: none, no cookie is issued or accepted
}

pub trait ReconnectStore: Send + Sync {
    fn issue(&self, principal: &str, client: IpAddr, random: [u8; 16], first_logon_id: u32) -> u32;  // logon id
    fn lookup(&self, logon_id: u32) -> Option<IssuedCookie>;             // principal and random
    fn flush(&self, principal: &str);                                    // a client connected: cookie dead
}
pub struct MemoryReconnectStore;  // ::new(capacity).with_per_source(n): one cookie per principal;
                                  // per source (IPv4 address, IPv6 /64) at most n, default capacity/4;
                                  // a source at its limit displaces only its own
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
  - `login_window`: keystrokes of a held session, taken at each `ENTER` (`activation.capture_typed_credentials`). Scancodes are read with the US layout; `TAB` separates the user name from the password, and with one field the user name is the Client Info's. Decision `None`.
- `RdpExtensionEvent` (serde, tag `event`), through `on_extension_event`: `standard_security_selected` (client methods, chosen method and level, server random), `security_exchange` (encrypted and decrypted client random), `mac_mismatch`, `rdstls_capabilities`, `rdstls_auth_request` (user, domain, GUID, password length, auto-reconnect cookie), `rdstls_auth_response`, `demand_active_sent`, `confirm_active` (every capability set, general capability OS fields), `activation_pdu`, `fast_path_pdu`, `activation_complete`, `auto_reconnect_cookie_issued` (logon id), `auto_reconnect_checked` (logon id, `valid` / `bad_verifier` / `unknown_logon_id` / `malformed`, owner of a valid one). Stages also include `rdstls` and `activation`.
- `ConnectionRequest.routing` interprets the routing token: `msts` (target IPv4 address and port decoded from `Cookie: msts=`), `tsv` (Connection Broker URL and collection), `cookie` or `opaque`. `ExtendedInfo.auto_reconnect_cookie` decodes `ARC_CS_PRIVATE_PACKET`.
- `RdpSummary` holds the last stage, the disconnect reason, cookie, requested protocols, negotiation result, TLS summary, CredSSP client version, number of credentials and anomalies, authenticated principal, client name and build, duration, the standard-security method and whether the activation completed.
- `codec::*` exposes the PDU codecs (TPKT, X.224, BER, PER, MCS, GCC, Client Info, licensing, Share Data, TSRequest and TSCredentials, Security Exchange, RDSTLS, Demand/Confirm Active and finalisation PDUs) for tests and for other crates.
- `stdsec` implements standard RDP security: proprietary-certificate parsing, raw RSA decryption of the client random, key derivation (40/56/128-bit), RC4 with key update, MAC and salted MAC (`StandardSecurity`), and FIPS key derivation, Triple DES-CBC and HMAC-SHA1 (`FipsSecurity`).
- `reconnect` holds the auto-reconnect store and `security_verifier` (HMAC-MD5 of the client random; 32 zero bytes under enhanced security).
- `sealing::NtlmSessionSecurity` implements NTLM session security with extended session security, following [MS-NLMP] 3.4. It is used to unseal `pubKeyAuth` and `authInfo`.
- `client_binding` and `server_binding` compute the CredSSP binding values.

## Persona reference (`RdpPersona`, serde, unknown keys rejected)

`RdpPersona::validate()` runs at the start of every connection. Every field added for xrdp is optional, with a default that keeps the behaviour the illustrative personas had.

| Section | Fields |
|---|---|
| `descriptor` | Free-form identifier. |
| `x224` | `confirm_dst_ref` and `confirm_src_ref`. Each is `{mode: echo_client_source_ref}` or `{mode: fixed, value}`. Also `confirm_class_option`. |
| `negotiation` | `response_flags`, `failure_flags` and `rules`, an ordered list where the first match wins. Each rule is `when: {all_of, any_of, none_of, only_standard_security, request_flags_all}` with `then: {action: select, protocol, flags?} \| {action: fail, code} \| {action: disconnect}`. Also `otherwise` and `without_negotiation_request`. The protocols are `rdp` (standard security), `ssl`, `hybrid`, `hybrid_ex`, `rdstls` and `rdsaad`; all but `rdsaad` can be selected. Selecting `rdp` for a client that sent no `RDP_NEG_REQ` sends a Connection Confirm without `RDP_NEG_RSP`. |
| `credssp` | `server_version` (2–6), `reply_version` (`server` or `negotiated`), `min_client_version`, `accept_raw_ntlm`, `accept_spnego`, `error_code_client_versions`, and `encoding: {length_form: minimal\|long2, error_code: signed\|unsigned}`. Failure behaviour is `on_unsupported_version`, `on_unsupported_mechanism`, `on_rejected_account`, `on_token_failure`, `on_binding_failure` and `on_bad_credentials`, each `{error_code: u32 \| null}`. With `null`, the server disconnects without sending a code. |
| `early_user_authorization` | `accepted_result`. |
| `mcs` | `result` and `called_connect_id`. `domain_parameters` holds the 8 T.125 values. `ber_length_form`. `gcc` covers the response fields: `{node_id, tag, result, h221_key, connect_pdu_length?}`. `block_order` lists `core`, `security`, `network`, `message_channel` and `multitransport`. `core: {version, echo_requested_protocols, echo_only_if_negotiated?, early_capability_flags?}`. `security: {encryption_method, encryption_level}`, which must be 0/0 (enhanced security; standard security has its own section). `network: {io_channel_id, pad_odd_channel_count, max_static_channels}`. Also `message_channel`, `multitransport_flags?` and `user_channel` (`{mode: after_channels}` or `{mode: fixed, value}`). Then `server_initiator`, `attach_user_result`, `join_unknown_channel_result`, and `share`, which holds the Share Data header fields including `uncompressed_length` (`total_length`, `payload` or `fixed`). |
| `licensing` | `{mode: error_alert, security_flags, security_flags_hi, preamble_flags, error_code, state_transition, blob_type}` or `{mode: skip}`. |
| `endings` | `accepted` and `rejected`, each `{error_info?, disconnect_reason?}`. |
| `timeouts` | In milliseconds: `connection_request_ms`, `tls_handshake_ms`, `credssp_message_ms`, `mcs_message_ms`, `session_total_ms`, `hang_ms`, `shutdown_ms`. |
| `limits` | `max_credssp_message_len`, `max_credssp_rounds`, `max_mcs_pdus`, `max_rdstls_field_len` (default 4096), `close_grace_ms` (default 2000) and `close_grace_bytes` (default 262144), for [a client that leaves](#a-client-that-leaves), and `max_typed_credentials` (default 32) per connection, after which one `typed_credentials_limit` anomaly is reported. |
| `standard_security` | Optional, required when a rule selects `rdp`: `method_preference` (`[2, 8, 1]`-style list of `0x01`/`0x02`/`0x08`, or `[0x10]`), `encryption_level` (0–3; 4 is FIPS and goes with `0x10` only), `use_ext_encryption_methods`, `server_certificate` (hex, sent verbatim: proprietary or X.509 chain), `private_key: {modulus, private_exponent}` (big-endian hex; checked against a proprietary certificate), `secure_checksum`, `low_level_server_header` (flags or null), `license_encryption` (`never`, `always`, `when_client_requests`). |
| `rdstls` | Optional, required when a rule selects `rdstls`: `version`, `supported_versions`, `accepted_result`, `rejected_result`, `close_after_rejection`. |
| `activation` | Optional: `only_when_accepted`, `share_id`, `pdu_source`, `source_descriptor` (hex), `pad2_octets`, `capability_sets: [{capability_type, data (hex)}]`, `session_id`, `finalisation: [{after, send}]` where `after` is `confirm_active`, `synchronize`, `control_cooperate`, `control_request_control`, `persistent_key_list` or `font_list` and `send` is `{pdu: synchronize, message_type, target_user}`, `{pdu: control, action, grant_id, control_id}`, `{pdu: font_map, ...}`, `{pdu: auto_reconnect_cookie, first_logon_id}` (sent only to an accepted session, and only with a store) or `{pdu: raw, pdu_type2, payload}` (ids are `{mode: fixed, value}`, `user_channel`, `server_initiator` or `io_channel`); `complete_after`, `max_client_pdus`. |
| `violations` | One action per kind: `not_tpkt`, `bad_tpkt_length`, `bad_connection_request`, `bad_negotiation_request`, `unexpected_tpdu`, `bad_credssp_message`, `bad_mcs_connect_initial`, `selected_protocol_mismatch`, `bad_mcs_domain_pdu`, `unexpected_mcs_pdu`, `bad_client_info`, `limit_exceeded`, and (default `close`) `no_common_encryption_method`, `bad_security_exchange`, `bad_encrypted_pdu`, `bad_rdstls_message`, `bad_activation_pdu`. Each action is `{action: close}`, `{action: hang}`, `{action: x224_disconnect, reason}` or `{action: mcs_disconnect, reason}`. |

### Fields for behaviour beyond the illustrative personas

| Field | Default | Effect |
|---|---|---|
| `framing` | `{mode: tpkt}` | `{mode: first_byte, max_length, silent_once_active?}`: a PDU that starts with `0x03` has a TPKT length, anything else a fast-path length; the version is checked once the whole PDU is read. A longer PDU ends the connection, with `silent_once_active` without a word after the activation is complete. |
| `before_client_info` | none | `{ignored_exchange_lengths, ignore_encrypt_flag}`: between the last channel join and the Client Info, read what arrives as the server's general receive loop does. A Client Info is taken on any channel, channel data and fast-path input are passed over, share PDUs are read by `activation.reading` (under standard security both only after the Security Exchange), a Security Exchange of a listed length is passed over, and `ignore_encrypt_flag` accepts `SEC_ENCRYPT` where there are no session keys. |
| `x224.request_scan` | none (strict parser) | `{negotiation_flags, max_requested_protocols}`: read the request as a list of items by their first byte, skipping what is not one. |
| `negotiation.after_failure` | none | Disconnect Provider Ultimatum with this reason after an `RDP_NEG_FAILURE`. |
| `negotiation.bare_confirm_on_failure_without_request` | `false` | A client with no `RDP_NEG_REQ` gets a bare Connection Confirm instead of the failure. |
| `violations.not_tls_handshake` | none (the upgrader sees every byte) | Action when the first byte after selecting TLS is not `0x16`. |
| `mcs.gcc.two_octet_user_data_length` | `false` | The PER length of the response's `userData` always takes two octets. |
| `mcs.ber_length_form` | | New value `short_or_long2`: short form below 128, else `0x82`. |
| `mcs.client_data` | strict | What a Connect Initial must satisfy: `require_h221_key`, `require_core`, `check_selected_protocol` (all `true`), `lenient_connect_initial`, `gcc_header_skip: {bytes, min_length}`, `min_length_after_domain`, `require_terminated_channel_names`, `refuse_excess_channels`. |
| `mcs.domain_sequence` | all `false` | `ordered`, `refuse_trailing_bytes`, `exact_joins`, `confirm_assigned_initiator`, `exact_join_length` (under enhanced security a Channel Join Request has exactly its own length). |
| `mcs.indications_from_user_channel`, `mcs.user_channel_without_client_network` | `false`, none | The sender of server data; the user channel when the client sent no network block. |
| `mcs.client_data.by_offset` | none | `{core_min_length, security_min_length, last_color_depth_wins, monitors?}`: take the client data fields by offset, past the end of a short block, every repeated block processed again; the desktop, colour depth, channels and refusals follow from this. `monitors: {count_limit, min_desktop, max_desktop, attribute_size}` makes the bounding rectangle of `CS_MONITOR` the desktop and checks `CS_MONITOR_EX`. Telemetry still reports each block by its own length. |
| `mcs.reading` | all `false`, none | Where the server reads MCS traffic unlike T.125 and X.224: `ignore_x224_eot`, `ignore_send_data_length`, `opaque_erect_domain` (the two integers are not decoded), `skip_domain_parameters` (Connect Initial fields stepped over by length), `option_octets_set_user_id` (with bit 2 of the first octet of Erect Domain or Attach User, two more octets are read and become the user id) and `max_user_data_len`. |
| `client_info` | none | `{required_flags, max_field_bytes}`: refuse other Client Info PDUs. `strings: {max_utf8_bytes, check_terminators}` checks the five strings; `extended: {flag, max_client_address_len, max_client_dir_len, fixed_len}` reads the extended packet only under `flag` and refuses a short one. A refused PDU whose five strings are whole is reported all the same. |
| `client_disconnect_reply` | none | Answer a client's Disconnect Provider Ultimatum with one. |
| `standard_security.announce_without_common_method`, `.tolerate_unencrypted_client`, `.client_mac_unsalted` | `false` | Announce a method the client did not offer; accept unencrypted PDUs and a missing Security Exchange; verify MACs as unsalted even when the client salts them. |
| `activation.source_is_user_channel`, `.compressed_length_is_total`, `.deny_shutdown_requests`, `.font_list_flags` | `false`, `false`, `false`, 0 | Share header details; answer a Shutdown Request with Shutdown Denied; `listFlags` bits a Font List needs to count. |
| `activation.capability_sets[].patches`, `.client_info_flags` | none | `[{offset, value}]` writes a value of this client into the set (`{from: user_channel \| desktop_width \| desktop_height \| color_depth \| tiled_screen_bytes}`; the last takes `tile_limit` and `beyond_value` for huge desktops); send the set only when Client Info has one of these flags. |
| `activation.reading` | all off | How odd PDUs after the Demand Active are read: `ignore_unknown_channels`, `several_share_pdus`, `ignore_bad_pdus`, `font_list_values`, `any_first_octet_is_fast_path`, `zero_events_min_len`, `assume_fast_path_output`, `fast_path_min_len_before_activation`, `deaf_after_bad_pdu_before_activation`, `channel_zero_is_io` (data for channel 0 is read as the I/O channel's), and `capability_reading: {minimum_data: [{capability_type, length}]}`: the capability sets of the Confirm Active are read one by one, only as many as declared, up to the first that is cut or shorter than its minimum; a General set without `FASTPATH_OUTPUT_SUPPORTED` among those read turns fast-path output off for good. |
| `activation.monitor_layout` | none | `{client_early_capability_flag, pdu_type2, pdu_source}`: a Monitor Layout PDU after the Demand Active. |
| `activation.fast_path_compression_flag` | none | With this Client Info flag, fast-path updates carry the (uncompressed) compression octet. |
| `activation.hold` | none | `{idle_ms, max_client_pdus, end_key?}`: stay connected after `complete_after`. `end_key: {scancode, disconnect_reason?, inert_with_info_flags, inert_after_enter}`: pressing this key ends the session, unless the Client Info had a user name, a password and one of the flags, or, with `inert_after_enter`, ENTER has been pressed. |
| `activation.dynamic_channels` | none | `{static_channel, capability_versions, channels: [{name, client_early_capability_flag?, min_color_depth?, data_on_open?}]}`: after a capability response of a listed version on this static channel, a Create Request for each channel the client qualifies for, lowest free id first; on a successful Create Response `data_on_open` is sent; Close frees the id. |
| `activation.repeated_client_info` | none | `{end_after_font_list?}`: answer a further Client Info (standard security) with the licence and the Demand Active again, and, after the finalisation, end with this Disconnect Provider Ultimatum reason. `limits.max_repeated_client_info` (default 16) bounds it. |
| `activation.capture_typed_credentials` | `false` | Report typed text as `login_window` credentials. |
| `activation.finalisation[].send` | | New `{pdu: update_synchronize}`: fast-path when the client supports it, else a slow Update PDU. New `{pdu: static_channel, channel, flags, data, once}`: data on a static channel the client declared (name compared without case). |

## A client that leaves

A failed write, or a reset, loses the client, not what it had sent. An `Unanswered` event
says so; the engine then writes nothing and reads on within `close_grace_ms` and
`close_grace_bytes` (zero: it stops at once). What the client sent is parsed and reported as
usual, with one difference: a password in a Client Info PDU or an RDSTLS request is not put
to the policy (`decision` is `None`), no auto-reconnect cookie is flushed, and no one is
authenticated. A PDU cut off by the close is a `truncated_pdu` anomaly. The session ends
with the transport error.

CredSSP answers a challenge of the server: a client that never got it cannot have sent its
answer.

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
- **Standard RDP security** against `xfreerdp3` 3.15.0 (`tests/interop_freerdp_stdsec.rs`): 40-, 56- and 128-bit, with and without the salted MAC, and FIPS. Each run goes from the Security Exchange to the end of the activation, then past 4,096 packets in each direction (the RC4 key update; for FIPS the CBC chaining and encryption count), with no bad MAC on either side.
- **RDSTLS** password requests against libfreerdp over real TLS (`tests/interop_freerdp_rdstls.rs`).
- **Auto-reconnect**: `xfreerdp3 +auto-reconnect` is given a cookie, loses the connection, reconnects by itself and gets the session back although the policy by then rejects its password, under standard security and under TLS. A connecting client ends the earlier cookie ([MS-RDPBCGR] 1.3.1.5). The Save Session Info PDU matches the annotated example of 4.1.21 byte for byte, and the key expansion of FIPS matches the example of 5.3.5.2.
- **A wrong NLA password against FreeRDP 3.15.0's own server** (`freerdp-proxy3` with NLA, impacket's
  `rdp_check.py` as the client, which speaks CredSSP version 2; run by hand, not in the tests):
  it sends a `TSRequest` carrying the client's own `pubKeyAuth` back, no `errorCode`, and
  closes without a TLS alert. This engine closes without an alert too, and echoes nothing.
- The derivations follow 5.3.5, 5.3.6 and 5.3.7; section 4 publishes no vector for them (`stdsec::tests::ms_rdpbcgr_section_4_known_answers` checks the RSA step and the certificate), so the FreeRDP runs are the evidence.

- **xrdp 0.10.1** (`tests/replay_xrdp.rs`): 641 conversations captured from the lab reference
  (negotiation and its failures, malformed framing, TLS refusals, Connect Initial and GCC
  variations with monitor layouts, the domain sequence, channel joins and Erect Domain forms,
  standard security with and without a Security Exchange, Client Info variants and everything
  that can arrive before it, a further Client Info, capability sets and how they are read, the
  finalisation with dynamic channels and compression, odd and oversized PDUs, shutdown,
  disconnects, typing and Escape) are replayed and the server's bytes compared, the ciphertext
  of standard security included (the captured server random is replayed). Not compared: the
  TLS handshake and its alerts (`tls-1.0-only`, `tls-1.1-only` are skipped; see below), the
  login window's graphics, and, under standard security, more than headers and length of what
  is encrypted after them. In a conversation with drawing the replay also accepts the engine
  closing where the reference kept the connection.
- **FreeRDP 3.15.0, rdesktop 1.9.0 and nmap 7.95** (`tests/interop_xrdp.rs`): eight FreeRDP
  command lines, rdesktop and nmap's `rdp-enum-encryption`, `rdp-ntlm-info` and `-sV` give
  the same verdict, exit status and lines against this engine with rustls as against the
  reference. For FreeRDP and rdesktop the server's records up to the update synchronize are
  the same, and what it then sends on static channels: the `drdynvc` capability request, the
  Create Requests (DisplayControl, and Graphics first for a graphics pipeline client) and the
  DisplayControl capabilities (lengths only under standard security). The drawing and what
  goes over the Graphics channel are left out of the comparison: the engine sends neither.
- **`lab/corpus/rdp`** (79 probes, nmap's service probes among them), run by hand with
  `rsh-lab capture`, `analyze` and `diff` against the reference and `serve_persona`: 78 probes
  answer the same bytes. Four of those carry the server random (`std-channel-join`,
  `std-info-without-exchange`, `join-before-attach`, `data-before-attach`), which two reference
  repetitions do not always expose in full; against a reference of 12 repetitions they match.
  The one difference is `tls-finalisation`: the engine's answer is, byte for byte, the start of
  xrdp's, which then draws its login window (43 more PDUs). Response times were not compared.

The following is not verified and is assumed:
- Every value in the illustrative fixtures beyond the spec examples is a placeholder, not a capture: flags, failure codes, CredSSP version, server core version, error-info codes, licence choice, capability sets, certificates, timeouts and violation reactions. The fixtures are named `illustrative-*` and marked `UNVERIFIED`. Before exposure, build personas from captures of pinned Windows builds.
- Whether Windows reports the `errorCode` to CredSSP v2 and v5 clients. The fixture assumes it reports to v3, v4 and v6 only, following the [MS-CSSP] text.
- What Windows does on a wrong password from a client too old for `errorCode`. `rdp_check.py`
  looks for a TLS `access_denied` alert (and prints an empty error without one), so presumably
  Windows sends one. This engine cannot: `TlsUpgrader` returns a byte stream, and rustls has no
  call that sends an alert after the handshake.
- The order in which Windows sends the licence, error-info, Save Session Info and disconnect PDUs, as well as the exact moment of the TCP close.
- The RDSTLS auto-reconnect request has no client here to send it: it is read as `ARC_CS_PRIVATE_PACKET` with a zero client random.
- mstsc itself has not been tested: no Windows client is available here. The SPNEGO path is covered only by the default `session_security` (fresh NTLM state, per [MS-SPNG] 3.3.5.1) and unit tests.

## Tests

```sh
cd crates/rsh-proto-rdp
cargo test                                   # all suites; interop tests skip without Docker or an image
# once, with network, to enable the interop tests
docker build -t rsh-proto-rdp-freerdp:1 tests/docker
docker build -t rsh-proto-rdp-xvfb:2 tests/docker/xvfb   # its container has no network
docker build -t rsh-proto-rdp-rdstls:1 tests/docker/rdstls
```

| Suite | Contents |
|---|---|
| unit | Codec known-answer tests, sealing vectors, binding helpers. |
| `negotiation` | Persona rules, failure codes, violations, timeouts, fixture validation. |
| `nla` | Full NLA round trips (v6 nonce hash, v2 legacy, HYBRID_EX), rejection by client version, binding mismatch, tampered `authInfo`, client `errorCode`, garbage input and size limits. Uses a plain-duplex TLS stand-in and a scripted token exchange. |
| `tls_client_info` | TLS without NLA through Client Info, licence and ending; downgrade detection; unknown channels; floods. |
| `proptest_codecs` | Arbitrary and mutated bytes into every decoder; round trips for `TSRequest` and sealing. |
| `proptest_engine` | Arbitrary bytes injected at each stage, standard security (RC4 and FIPS) after a real Security Exchange included, with time paused. Asserts no panic, termination within `session_total_ms + shutdown_ms`, at most 64 events, and excerpts of at most 64 bytes. |
| `rdstls_activation` | Activation PDUs of 4.1.13–4.1.22 byte for byte, the activation's order and bounds, RDSTLS requests, auto-reconnect with a store. |
| `interop_freerdp`, `interop_freerdp_stdsec`, `interop_freerdp_rdstls` | The real-client tests described above. |
| `replay_xrdp` | The captured xrdp conversations, the credentials they reported, and a check that a wrong persona fails the replay. |
| `proptest_xrdp` | Arbitrary and mutated captured input to the parsers and personas added for xrdp, the held session included. |
| `interop_xrdp` | FreeRDP, rdesktop and nmap against the captured persona. Needs the lab client image (`lab/refs/xrdp-0.10.1/capture/run.sh` builds `rsh-proto-rdp-capture:1`) and Docker host networking; prints `SKIPPED` without them. |

`cargo run --example serve_persona -- PERSONA.yaml [ADDRESS]` serves a persona for comparisons by hand.

## Known gaps

- A client that left: the byte budget and a zero time budget are tested, not the passing of
  the deadline during a drain, and no property test covers that path. A client that stays but
  never reads may see the connection close up to `close_grace_ms` later.
- RDSAAD is not implemented.
- The xrdp login window is not drawn, so a person at a client sees a blank session. The same
  window's OK button, clicked with the mouse, does not submit what was typed.
- Keystrokes are read with the US layout whatever the client's keyboard layout.
- xrdp: no TLS persona is compiled (version, ciphers, certificate, alerts belong to the TLS
  layer); what follows a successful login (session, channels) was not captured.
- xrdp: after a TLS handshake that fails (TLS 1.0 or 1.1), the reference sends its alert and
  then a Disconnect Provider Ultimatum in clear (`tls-1.0-only`, `tls-1.1-only`, raw bytes in
  `transcripts.json`). This engine sends nothing after the upgrader fails: `TlsUpgrader`
  consumes the stream and does not give it back.
- Of what a client sends on virtual channels only `drdynvc` is read, and of that only the
  capability response, the create responses and the closes of the channels the persona names.
  Nothing of it is reported as an event.
- xrdp: the graphics pipeline is not answered. What a client sends on the
  `Microsoft::Windows::RDS::Graphics` channel is ignored, where xrdp answers with graphics
  pipeline messages and draws the login window over that channel.
- xrdp: the capability reading does not repeat the length checks inside a Bitmap Codecs set,
  and the minimum lengths of the sets come from the packaged source (the captured probes show
  that a set below its minimum ends the reading, not each boundary).
- xrdp: Escape ends the held session as at the login window. After a failed login, where xrdp
  shows its log window, the engine keeps ignoring Escape, also once that window is closed.
- xrdp, held session: a mouse click on the login window's Cancel button ends the session on
  the reference and not here. Escape is taken only as scancode 0x01; the reference also ends
  the session for 0x81, 0x0101 and Unicode U+001B.
- xrdp, standard security: channel data or a share PDU ahead of the Security Exchange ends the
  connection here; the reference passes over the first, answers the second and goes on. A
  further Client Info is not held to the `client_info` rules: the reference refuses flags it
  does not accept, the engine starts the licence and activation again.
- xrdp: a create response for a dynamic channel id that was not asked for does not mark the id
  as used, so the next Create Request can carry another id than the reference's. A Confirm
  Active without fast-path output support sent before the Client Info does not shorten the
  following Demand Active (14 capability sets, the reference 10).
- A persona that does not ignore `SEC_ENCRYPT` without session keys refuses such a Client Info
  without reporting a credential from it: what says it is ciphertext is not read.
- A client data block read by offset (`by_offset`) decides the server's answer; the
  `client_data` event still reports each block parsed within its own length.
- Auto-reconnect cookies are not refreshed during a session and do not expire ([MS-RDPBCGR] 1.3.1.5 has them replaced hourly); how long a store keeps them is its own affair. The only fast-path server output is the update-synchronize PDU, whose FIPS form is untested.
- The RDSTLS redirection password blob is recorded, not decrypted.
- Kerberos session security for `pubKeyAuth`: a handler can supply one through `session_security`. The default covers NTLM only.
- The activation stops at the persona's last finalisation PDU; the graphical session (bitmap updates) is out of scope. Input is only decoded and reported.
- No ALPN or TLS-level fingerprint is recorded here; the upgrader owns that.
- Multitransport requests and Remote Credential Guard credentials are recorded but not acted on.
