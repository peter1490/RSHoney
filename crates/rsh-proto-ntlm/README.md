# rsh-proto-ntlm

The server side of NTLM and SPNEGO for every RSHoney engine that needs it: HTTP, SMTP, SMB, RDP,
LDAP and TDS. Engines move opaque tokens through `rsh_base::TokenExchange`. Everything that
needs NTLM knowledge lives in this crate. It is a synchronous library with no I/O. Time and
randomness come from `rsh_base::Env`.

## Public API sketch

```rust
// Wiring (farm): one factory per decoy.
let factory = NtlmFactory::new(Arc::new(persona), policy /* Arc<dyn AuthPolicy> */, env)?
    .with_observer(observer);                       // optional: Arc<dyn NtlmObserver>
let ex: Box<dyn TokenExchange> = factory.start(Mechanism::Spnego, "http", &conn);
match ex.step(client_token) {
    TokenStep::Continue(token) => { /* send, wait for the next client token */ }
    TokenStep::Complete { output, credential, decision, session_key } => { /* ... */ }
    TokenStep::Failed { output, reason } => { /* ... */ }
}

// SMB: the NEGOTIATE response security buffer, before any client token.
factory.negotiate_hint()?;                          // or step(&[]) on a fresh SPNEGO exchange
neg_token_init2_hint(&persona.spnego)?;

// Concrete exchanges expose the keys and flags (RDP CredSSP sealing, SMB signing).
let mut ex = factory.start_ntlm("rdp", &conn);      // NtlmExchange; start_spnego -> SpnegoExchange
ex.session_keys().map(|k| k.session_security(Role::Server)); // sign/verify/seal/unseal
spnego_ex.session_security();                       // the same after SPNEGO, see below
// Protecting what follows, for engines that only hold a `dyn TokenExchange`:
ex.security_context();                              // Option<Box<dyn rsh_base::SecurityContext>>
Protection::negotiated(session_security);           // the same, from a SessionSecurity

// Engines that need an async AuthPolicy::check drive the acceptor themselves.
let mut srv = NtlmServer::new(persona, env);
match srv.step(token, &*policy, "smtp") {
    ServerStep::Challenge(c) => {}
    ServerStep::Authenticated(outcome) => { /* outcome.credential, .verification, .keys */ }
    ServerStep::Failed(e) => {}
}

// Extended Protection: the farm supplies the expected channel bindings per connection
// (for TLS: ChannelBindings::tls_server_end_point(&cert_hash)); persona `checks` decide.
let factory = factory.with_channel_bindings(source /* Arc<dyn ChannelBindingSource> */);
// Connectionless NTLM: the server speaks first (persona `connectionless` section).
let mut ex = factory.start_connectionless("rpc", &conn); // ex.step(&[]) -> CHALLENGE
let srv = NtlmServer::new_connectionless(persona, env).with_channel_bindings(Some(cb));
build_connectionless_challenge(&persona, server_challenge, now)?;
// Kerberos tokens are recognised, reported (realm, sname, etype) and declined.
is_kerberos_token(&t); parse_kerberos_token(&t, &limits)?; // KerberosToken
// NegoEx likewise: every message's header, offered schemes, sizes, checksum type, alerts.
is_negoex_token(&t); parse_negoex(&t, &limits);             // Option<NegoExToken>
run_checks(&persona.checks, &msg, scheme, now, expected_cb.as_ref()); // CheckResults
persona.strictness; // what a readable message is refused for (`Strictness`, persona table)

// HTTP helpers.
parse_authorization(header_value, persona.limits.max_token_len)?; // Option<HttpAuthorization>
www_authenticate("NTLM", &token);                   // "NTLM TlRMTVNT..."

// Codec and primitives, usable on their own.
parse_negotiate(&t)?; parse_challenge(&t, &limits)?; parse_authenticate(&t, flags, &limits)?;
build_challenge(&persona, client_flags, server_challenge, now)?;
verify_response(password, &msg, &server_challenge, Some(&transcript))?;
captured_credential(&msg, scheme, &server_challenge); crackable_line(scheme, &msg, &chal);
spnego::{parse_token, encode_neg_token_resp, encode_neg_token_init, encode_mech_type_list};
client::NtlmClient                                  // test client for engine tests
```

### Decision flow (AUTHENTICATE)

1. Decode the message and classify it as `anonymous`, `ntlmv1`, `ntlmv1-ess`, `ntlmv2`, `lm` or
   `unknown`. The persona `strictness` may refuse it here (and a second NEGOTIATE at once):
   the exchange fails, `NtlmError::Refused`, and only the `authenticate` event carries the
   message.
2. Build the `CapturedCredential`: mechanism `ntlm`, secret `ChallengeResponse`, the server
   challenge, and the `crackable` line. For NTLMv1 the response is `LM ‖ NT` (48 bytes), so an
   ESS client challenge is kept. For NTLMv2 it is the full NT response. Anonymous logons get
   `CapturedSecret::None`.
3. The persona `checks` run on every AUTHENTICATE that is not anonymous (timestamp window,
   channel bindings, `MsvAvSingleHost` machine id; the first and the last need an NTLMv2
   response). A check with `on_violation: reject` (or `enforcement: required`/`when_supported`
   for bindings) fails the exchange as `Reject` and reports `failed {reason}`.
   Otherwise, if `AuthPolicy::known_password(service, user, domain)` returns a password,
   verify the response. NTLMv2 tries the domain as sent, then upper-cased, then empty. Then
   derive the session base key, KXKEY and exported session key (with key exchange) and check the MIC
   over NEGOTIATE ‖ CHALLENGE ‖ AUTHENTICATE. A wrong password or MIC is a `Reject`, and the
   policy is not consulted.
4. Otherwise, or after a successful verification, the decision comes from
   `AuthPolicy::check`. `session_key` (the exported session key) is returned only when the
   decision is `Accept` and the password verified.

SPNEGO adds the following. The server verifies the client mechListMIC over the `MechTypeList`
exactly as sent; an invalid MIC is a `Reject`. It signs its own mechListMIC according to
persona policy. Kerberos and NegoEx can be advertised but are never accepted: an optimistic
token of either is decoded and reported, also when the client offers nothing else. When NTLMSSP
is not the client's first choice, the server answers with `supportedMech` NTLMSSP and the
persona's `negState`. A raw NTLMSSP token on a Negotiate exchange is handled as raw NTLM when
the persona allows it.

After a mechListMIC, signing does not start at zero: the RC4 streams start again but each
sequence number counts the MICs already sent that way. `SpnegoExchange::session_security()`
returns that state; a `SessionSecurity` built from `session_keys()` does not match such a peer.

`security_context()` (raw NTLM and SPNEGO) hands out the message protection of a completed,
accepted exchange, once: `Seal` when sealing was negotiated, `Sign` when only signing was,
`None` when neither was or there is no session key. `wrap` gives the 16-octet signature
followed by the message (sealed or not); `unwrap` returns `None` for an altered, truncated or
replayed token. After SPNEGO the sequence numbers continue as described above.

`mech_list_mic: always` sends a MIC also to a client that negotiated no signing. Samba refuses
the whole exchange then (`NT_STATUS_INVALID_PARAMETER`); `if_client_sent` does not do this.

`TokenExchange::step` is synchronous but `AuthPolicy::check` is async. The adapters run the
policy future on the calling thread with a parking executor. The future must therefore not
need the calling runtime thread to make progress. An in-memory honey-account table, which
resolves immediately, is the intended case. Otherwise use `NtlmServer` and await `check`
yourself.

## Persona reference (`NtlmPersona`, serde, `deny_unknown_fields`)

| Field | Content |
|---|---|
| `identity` | Filled from the persona fact sheet: `nb_computer_name`, `nb_domain_name`, `dns_computer_name`, `dns_domain_name`, `dns_tree_name`, `os_version {major, minor, build, reserved, revision}`. A field set to `None` is not disclosed. |
| `flags` | `echo` (bits granted when the client asks), `always`, and ordered `rules {client_has, client_lacks, set, clear}`. Flags are written as name lists (`NEGOTIATE_UNICODE`…), `"A\|B"` strings, `"0x…"` or numbers. |
| `target_name` | `source` (`nb_domain_name`, `nb_computer_name`, `dns_*`, `literal {value}`, `none`), `when` (`always`, `if_requested`), and `target_type` (`domain`, `server`, `share`), whose bit is ORed in whenever a name is sent. |
| `target_info` | AV pairs in wire order: identity pairs, `timestamp` (from `Env::now`), `flags {value}`, `target_name {value}`, `raw {id, value}`, `eol`. When `eol` is absent it is appended at the end. An identity pair whose value is `None` is skipped. The list is sent when the selected flags contain `NEGOTIATE_TARGET_INFO`. |
| `layout` | `version_field` (`always`, `when_negotiated`, `omit` = 48-byte header), `payload_order`, `alignment` (1/2/4/8), `empty_field_offset` (`zero`, `position`), `reserved` (8 bytes), `trailing_padding`, `header` (`standard`; legacy `context` = 40 bytes, `minimal` = 32 bytes, no target info, needs `version_field: omit`), `max_len: {target_name, target_info}` each `{filled: {rule: equal_len \| add {extra} \| fixed {value}}, empty}`. |
| `oem_code_page` | `{kind: ascii_latin1}` (default: decode Latin-1, encode ASCII), `{kind: latin1}`, or `{kind: table, name, high (128 characters for 0x80–0xFF), replacement}`. No code page is built in. |
| `strictness` | `second_negotiate`, `field_outside_message`, `session_key_length` (not 16 bytes with key exchange; a session key field pointing outside the message counts as no key, and is not a case for `field_outside_message`), `undecodable_av_pairs` (no `MsvAvEOL`, truncated pair, odd-length name, value shorter than its type), `av_pairs_not_echoed` (every AV pair of the CHALLENGE must come back unchanged), `ntlmv1_known_account` (NTLMv1 and LM for an account whose password is known); each `report` (default) or `reject`. The first five end the exchange as failed, the last is a failed verification (`scheme_refused`). |
| `checks` | `timestamp {max_past_secs, max_future_secs, on_violation: report\|reject}`, `channel_bindings {enforcement: none\|when_supported\|required}`, `single_host {machine_id (32 bytes hex), on_local_machine: report\|reject}`. All default to reporting only. |
| `connectionless` | Optional `{flags}` of the server-initiated CHALLENGE; must contain `NEGOTIATE_DATAGRAM`. |
| `spnego` | `hint_mechs` (dotted OIDs, in order), `hint_name`, `hint_address`, `supported_mech_in_first_response`, `non_preferred_state`, `preferred_without_token_state` (`negState` when NTLMSSP was preferred but no token came; default: `non_preferred_state`), `repeat_supported_mech` (name `supportedMech` again with the CHALLENGE after a reply without a token), `mech_list_mic` (`if_client_sent`, `always`, `never`), `reject_token`, `raw_ntlm_passthrough`. |
| `limits` | `max_token_len` (65536), `max_av_pairs` (64), `max_legs` (8), `max_mech_types` (32), `max_name_components` (16, Kerberos principals), `max_negoex_items` (16, NegoEx messages and list entries). These are safety bounds, not product values. |

There is no built-in or default product persona. The fixtures
`tests/fixtures/illustrative-*.yaml` are written from memory, marked UNVERIFIED, and exist
only to prove that the challenge follows the persona.

## Telemetry

`NtlmObserver::on_event(conn, service, &NtlmEvent)` receives serde-serialisable events:

- `negotiate`: the decoded client NEGOTIATE (flags, version, names) and its raw bytes;
- `challenge_sent`;
- `authenticate`: the decoded message, including client AV pairs such as the target SPN,
  channel bindings and MsvAvFlags, the client version and the MIC;
- `spnego_init`: offered mechanisms and the optimistic token;
- `spnego_resp`;
- `verification`: `anonymous`, `unknown_account`, `verified {mic}` or `failed {reason}`
  (other reasons: `timestamp_skew`, `channel_binding_mismatch`, `channel_binding_missing`,
  `single_host_local_machine`, `scheme_refused`);
- `client_timestamp` (client and server FILETIME, skew, window), `channel_binding` (status
  `not_checked`/`absent`/`unbound`/`match`/`mismatch`, client and expected hash),
  `single_host` (decoded `Single_Host_Data`, local-machine flag);
- `connectionless_challenge`;
- `kerberos_token`: GSS TOK_ID, message kind, realm, service principal, ticket etype and kvno,
  cipher length, AP options, and the raw token;
- `nego_ex`: the messages (type, sequence, conversation, offered schemes, extensions, sizes,
  checksum type, alerts) and the raw token. A list longer than `max_negoex_items` keeps its
  first entries and sets `truncated` on the message;
- `anomaly`: 25 kinds, such as out-of-bounds fields, odd Unicode lengths, unterminated AV
  pairs, ESS/LM mismatch, renegotiation, an ignored optimistic token, a bad mechListMIC and
  limit overruns.

The credential itself is returned through `TokenStep::Complete`. An AUTHENTICATE that
`strictness` ends as failed has none: `rsh_base::TokenStep::Failed` carries no credential.

## Verified against what

| Behaviour | Evidence |
|---|---|
| NTOWFv1/LMOWFv1/NTOWFv2, NTLMv1, NTLMv1-ESS and NTLMv2 responses, SessionBaseKey, KXKEY, encrypted session key, SIGNKEY/SEALKEY, sealing and signatures (v1, ESS, v2) | Byte-for-byte known-answer tests against the worked examples of [MS-NLMP] §4.2 (`tests/kat_msnlmp.rs`). The CHALLENGE messages of those examples are regenerated from a persona. |
| The acceptor of Samba 4.22.11 `smbd` | 21 logons captured with `tests/fixtures/captured-samba-4.22.11/acceptor_probe.py` and replayed by `tests/captured_acceptor.rs`: which domain an NTLMv2 key may be made with (as sent, upper-cased, empty; not lower-cased and not the server's own for another one), keys taken from the AUTHENTICATE flags, `negState` and `supportedMech` when NTLMSSP is not first or no token came, no reject token, the refusal of a Kerberos-only or unknown-mechanism offer. Answers match byte for byte except the server challenge and time. |
| What `smbd` turns away (`strictness`) and the flags for a client that offers no character set | 78 cases captured with `acceptor_probe.py ... refusals` and replayed by the same test: a second NEGOTIATE (raw and SPNEGO), each payload field outside the message, short or missing session keys, headers of 52 and 60 bytes, a session key field outside the message (not a refusal in itself: `smbd` reads such a message as having neither the key nor flags of its own), 40 shapes of NTLMv2 response (which AV values are refused at which length, which may be added, which must be echoed), NTLMv1, NTLMv1-ESS and LM for a known and an unknown account. |
| Verification, session keys, wrong passwords | Samba 4.23.14 `ntlm_auth` as client (NTLMv2 on both personas; NTLMv1 on the 40-byte header), same session key on both sides (`tests/docker_ref.rs`). |
| Signing, SPNEGO mechListMIC, sequence numbers after it | Samba's GENSEC client: signatures checked in both directions, its mechListMIC verified here, ours verified there (a flipped bit is refused), signing afterwards with `session_security()`. |
| Signing and sealing of a session that follows | impacket 0.13 signed and sealed LDAP sessions against rsh-proto-ldap (`rsh-proto-ldap/tests/sasl_layer.rs`); the context itself in `tests/exchange.rs`. No reference server. |
| Channel bindings from a third party | impacket 0.13 with the value computed by its own LDAP client code: match, relayed certificate, none. |
| CHALLENGE and NegoEx layouts | Samba's `ndrdump` decodes our CHALLENGEs (both personas and connectionless) and reads the four NegoEx message layouts with the same values as `parse_negoex`. |
| Kerberos tokens | GSS krb5 and SPNEGO tokens of MIT Kerberos 1.22.5 (`tests/fixtures/mit-gss-tokens.json`). |
| MIC and key exchange in a full transcript | An independent Python standard-library implementation (`tests/fixtures/gen_mic_vector.py`) produced `mic-vector.json`. |
| CHALLENGE parseable and NTLMv2 verifiable by a third party | Round trip with the `ntlmclient` crate (CC0) on both personas. |
| Checks, connectionless mode, header layouts, OEM code pages, MaxLen rules, NegoEx dialogue | `tests/acceptance.rs` and `tests/negoex.rs`, with a client written from the specification and checked against [MS-NLMP] §4.2.4. No product behind them. |
| DER of SPNEGO tokens | Structural vectors following RFC 4178 / MS-SPNG (`tests/spnego_vectors.rs`). |
| Robustness | Proptest on arbitrary and mutated tokens (NTLMSSP, SPNEGO, NegoEx): no panic, decoded sizes bounded by the input. |

The reference tests skip without Docker or the image:
`docker build -t rsh-proto-ntlm-ref:1 crates/rsh-proto-ntlm/tests/docker/ref`.
`tests/docker/capture` regenerates the MIT token fixture.

**Assumed, not verified against a real system** (no Windows peer was available):

- the Windows-like hint (mechanism list and `not_defined_in_RFC4178@please_ignore`);
- the flag rules and AV order of the illustrative personas;
- for any product but Samba 4.22.11: the NTLMv2 domain fallback order, which flags the keys
  follow, the `negState` and `supportedMech` choices and whether there is a reject token;
- that `when_supported` lets an all-zero `MsvAvChannelBindings` through;
- the 32-byte header layout (no client tried accepts it), and the 52- to 64-byte AUTHENTICATE
  headers;
- that the connectionless MIC covers CHALLENGE ‖ AUTHENTICATE ([MS-NLMP] §3.2.5.1.2). Samba's
  datagram mode is no reference for this: it also puts a NEGOTIATE of its own under the MIC.
  A client that does send that NEGOTIATE gets the ordinary exchange;
- the sequence number after a mechListMIC without extended session security.

All of these must be captured in the Golden Lab per product. The `strictness` values of
Samba rest on `smbd` 4.22.11 alone; a response of more than `limits.max_av_pairs` pairs is
refused by `undecodable_av_pairs`, where `smbd` was not tried. The `samba-4.22.11` persona's flag
rules for client flag sets the captured logons did not send are not covered by the capture.

## Known gaps

- `ntlmclient` 0.2's NTLMv1 path panics inside its own DES helper, so its round trip covers
  NTLMv2 only.
- Kerberos and NegoEx are decoded and reported, never accepted (by design).
- Channel bindings can only be enforced when the farm supplies them through
  `ChannelBindingSource` (rsh-base's `TlsSummary` carries no certificate hash).
- The `client` module is a test helper, not a hardened client.
