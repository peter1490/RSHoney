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

// Engines that need an async AuthPolicy::check drive the acceptor themselves.
let mut srv = NtlmServer::new(persona, env);
match srv.step(token, &*policy, "smtp") {
    ServerStep::Challenge(c) => {}
    ServerStep::Authenticated(outcome) => { /* outcome.credential, .verification, .keys */ }
    ServerStep::Failed(e) => {}
}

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
   `unknown`.
2. Build the `CapturedCredential`: mechanism `ntlm`, secret `ChallengeResponse`, the server
   challenge, and the `crackable` line. For NTLMv1 the response is `LM ‖ NT` (48 bytes), so an
   ESS client challenge is kept. For NTLMv2 it is the full NT response. Anonymous logons get
   `CapturedSecret::None`.
3. If `AuthPolicy::known_password(service, user, domain)` returns a password, verify the
   response. NTLMv2 tries the domain as sent, then upper-cased, then empty. Then derive the
   session base key, KXKEY and exported session key (with key exchange) and check the MIC
   over NEGOTIATE ‖ CHALLENGE ‖ AUTHENTICATE. A wrong password or MIC is a `Reject`, and the
   policy is not consulted.
4. Otherwise, or after a successful verification, the decision comes from
   `AuthPolicy::check`. `session_key` (the exported session key) is returned only when the
   decision is `Accept` and the password verified.

SPNEGO adds the following. The server verifies the client mechListMIC over the `MechTypeList`
exactly as sent; an invalid MIC is a `Reject`. It signs its own mechListMIC according to
persona policy. Kerberos and NegoEx can be advertised but are never accepted. When NTLMSSP is
not the client's first choice, the server answers with `supportedMech` NTLMSSP and the
persona's `negState`. A raw NTLMSSP token on a Negotiate exchange is handled as raw NTLM when
the persona allows it.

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
| `layout` | `version_field` (`always`, `when_negotiated`, `omit` = 48-byte header), `payload_order`, `alignment` (1/2/4/8), `empty_field_offset` (`zero`, `position`), `reserved` (8 bytes), `trailing_padding`. |
| `spnego` | `hint_mechs` (dotted OIDs, in order), `hint_name`, `hint_address`, `supported_mech_in_first_response`, `non_preferred_state`, `mech_list_mic` (`if_client_sent`, `always`, `never`), `reject_token`, `raw_ntlm_passthrough`. |
| `limits` | `max_token_len` (65536), `max_av_pairs` (64), `max_legs` (8), `max_mech_types` (32). These are safety bounds, not product values. |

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
- `verification`: `anonymous`, `unknown_account`, `verified {mic}` or `failed {reason}`;
- `anomaly`: 19 kinds, such as out-of-bounds fields, odd Unicode lengths, unterminated AV
  pairs, ESS/LM mismatch, renegotiation, an ignored optimistic token, a bad mechListMIC and
  limit overruns.

The credential itself is returned through `TokenStep::Complete`.

## Verified against what

| Behaviour | Evidence |
|---|---|
| NTOWFv1/LMOWFv1/NTOWFv2, NTLMv1, NTLMv1-ESS and NTLMv2 responses, SessionBaseKey, KXKEY, encrypted session key, SIGNKEY/SEALKEY, sealing and signatures (v1, ESS, v2) | Byte-for-byte known-answer tests against the worked examples of [MS-NLMP] §4.2 (`tests/kat_msnlmp.rs`). The CHALLENGE messages of those examples are regenerated from a persona. |
| MIC and key exchange in a full transcript | An independent Python standard-library implementation (`tests/fixtures/gen_mic_vector.py`) produced `mic-vector.json`. |
| CHALLENGE parseable and NTLMv2 verifiable by a third party | Round trip with the `ntlmclient` crate (CC0) on both personas. |
| DER of SPNEGO tokens | Structural vectors following RFC 4178 / MS-SPNG (`tests/spnego_vectors.rs`). |
| Robustness | Proptest on arbitrary and mutated tokens: no panic, decoded sizes bounded by the input. |

**Assumed, not verified against a real system:**

- the Windows-like hint (mechanism list and `not_defined_in_RFC4178@please_ignore`);
- the flag rules and AV order of the illustrative personas;
- the NTLMv2 domain fallback order;
- the use of the AUTHENTICATE flags (rather than an intersection with the CHALLENGE flags)
  for key derivation;
- the `negState` and `supportedMech` choices in non-preferred-mechanism exchanges;
- whether a product returns a reject token;
- mechListMIC verification with sequence number 0 in both directions;
- that crypto state is reset after the SPNEGO mechListMIC. The exported key is returned and
  the caller builds a fresh `SessionSecurity`.

All of these must be captured in the Golden Lab per product.

## Known gaps

- `ntlmclient` 0.2's NTLMv1 path panics inside its own DES helper, so the independent round
  trip covers NTLMv2 only. NTLMv1 is covered by the spec KATs.
- Not implemented:
  - NTLMv2 timestamp-skew checks;
  - channel-binding (EPA) enforcement: `MsvAvChannelBindings` is only reported;
  - `MsvAvSingleHost` semantics;
  - connectionless (datagram) NTLM;
  - 32-byte legacy CHALLENGE headers without target info fields;
  - NegoEx;
  - Kerberos AP-REQ parsing: the token is only reported as raw bytes.
- OEM strings are decoded as Latin-1 and encoded as ASCII, with `?` for anything else. A
  persona cannot yet pick an OEM code page.
- `MaxLen` always equals `Len` in generated CHALLENGE fields.
- The `client` module is a test helper, not a hardened client.
