# rsh-proto-kerberos

The Kerberos 5 KDC side for decoys that pose as domain controllers inside a corporate network. It answers AS and TGS requests, and frames password-change (kpasswd) requests, exactly as a persona dictates. It captures every request, credential and presented ticket. It hands out only material the operator planted, and it never issues anything usable against a real domain.

The crate never binds or listens. Streams use `serve_connection`. Datagrams use the sans-IO `KdcDatagram::handle_datagram`.

## Safety properties (enforced and tested)

| Property | How | Test |
|---|---|---|
| A principal gets keys only from a planted password | `PlantedKeys::derive` is the only constructor: standard string-to-key from a planted password, or from `AuthPolicy::known_password` for `password_from_auth_policy` bait. The directory parser refuses raw key fields. | `persona::invalid_directories_are_refused`, `safety` |
| A real `krbtgt` key can never enter a decoy | The ticket-granting keys (`DecoySecrets`) are generated per decoy from `Env` randomness and are not configurable. They persist only in the sealed form `DecoySecrets::seal` writes (marker and integrity tag), so a keytab or raw key cannot be loaded. The TGS principal gets no planted key, and bait on it is refused. | `safety` (the TGT does not open with directory-derived keys) |
| Nothing is encrypted for a principal without planted keys | Such requests get the persona's `client_without_key` / `service_without_key` answer. | `safety`, `exchanges::keyless_principal_accepted_by_policy_gets_nothing` |
| Only this decoy's tickets verify | TGS validation decrypts with this decoy's own keys only. | `exchanges::ticket_from_one_decoy_is_refused_by_another` |
| No delegation material | S4U2self, S4U2proxy, user-to-user and forwarding without persona permission are recorded and refused. A PAC, when the persona asks for one, describes a directory principal of this decoy and is signed with this decoy's keys only. | `safety`, `outcomes` |
| No derivation from request data at serving time | `derivation_count` stays the same while the decoy serves hostile traffic. | `safety` |
| kpasswd never changes anything | Without `kpasswd.change` it answers an error from the persona; with it, the request is decrypted, the new password captured, and the persona's result sent (success included), but nothing is changed. | `transport::kpasswd_is_recorded_and_refused` |
| Bounded datagram replies | Each reply is at most `min(max_reply_bytes, request_len × max_amplification_percent / 100)`. A larger reply becomes `response_too_big` (the client retries over TCP) or is dropped. A replaced reply is not reported as issued. | `transport`, `outcomes`, `fuzz` |
| Rate budgets on datagrams | A per-source and a global token bucket. Over budget, the persona chooses between silence and an error. | `transport::rate_budgets_hold_under_spoofed_flood` |

## Public API

```rust
pub async fn serve_connection(io: impl rsh_base::Io, conn: ConnInfo, persona: Arc<KdcPersona>,
    handler: Arc<dyn KdcHandler>, env: Arc<dyn Env>) -> Result<SessionSummary, KdcError>;        // port 88/tcp
pub async fn serve_kpasswd_connection(/* same */) -> Result<SessionSummary, KdcError>;      // port 464/tcp

impl KdcDatagram {                                                                          // sans-IO, 88/udp, 464/udp
    pub fn new(persona, handler, env, decoy_id) -> Result<Self, PersonaError>;
    pub fn kpasswd(persona, handler, env, decoy_id) -> Result<Self, PersonaError>;
    pub fn reply_limit(&self, request_len: usize) -> usize;
    pub async fn handle_datagram(&self, now: Duration, peer: SocketAddr, local: SocketAddr,
        bytes: &[u8]) -> Vec<DatagramAction>;          // DatagramAction::Send { to, bytes, delay }
}

pub trait KdcHandler: Send + Sync + 'static {
    fn on_event(&self, conn: &ConnInfo, event: &KdcEvent);
    fn auth_policy(&self) -> &dyn rsh_base::AuthPolicy;
    fn principals(&self) -> &dyn PrincipalStore;
    fn state(&self) -> &DecoyState;
    fn shutdown_signal(&self) -> BoxFuture<'_, ()>;
}
pub trait TicketStore: Send + Sync + 'static {         // sealed TGS keys and issued tickets survive restarts
    fn load_secrets(&self, decoy_id: &str) -> Option<SealedSecrets>;
    fn save_secrets(&self, decoy_id: &str, sealed: &SealedSecrets);
    fn record_ticket(&self, decoy_id: &str, ticket: &IssuedTicket) {}
    fn find_ticket(&self, decoy_id: &str, fingerprint: &str) -> Option<IssuedTicket> { None }
}
DecoyState::with_store(env, &persona, heuristics, store: Arc<dyn TicketStore>, decoy_id) // MemoryTicketStore by default
pac::{build_pac, PacIdentity, Sid}; msg::fast::{decode_fast_request, decode_pk_as_req}
pub trait PrincipalStore: Send + Sync + 'static {
    fn find(&self, components: &[&[u8]], lookup: Lookup, case_insensitive: bool) -> Option<Arc<Principal>>;
    fn ticket_granting(&self) -> Option<Arc<Principal>>;
}
// Ready-made parts:
KdcServices::new(store, Arc<DecoyState>).with_observer(o).with_auth_policy(p)  // implements KdcHandler
DecoyState::new(env, &persona, HeuristicTable::shipped())    // per-decoy TGS keys, lockout, budgets, facts
MemoryPrincipalStore::from_yaml(text) / ::from_descriptor(&d)
KdcPersona (serde) + persona.validate()
EventLog::new(capacity), NullObserver
crackable::{pa_enc_timestamp, as_rep, tgs_rep}                  // offline-crackable lines
crypto::{string_to_key, encrypt, decrypt, checksum, Etype, Key} // RFC 3961/3962/8009/4757
der, msg::*                                                      // lossless bounded codec
```

`SERVICE` (`"kerberos"`) is the service name passed to `AuthPolicy`.

## Persona reference (`persona::KdcPersona`, strict: `deny_unknown_fields`)

| Section | What it fixes |
|---|---|
| `realm` | The canonical name, other accepted spellings, case sensitivity and referrals (`realm` → `target`, answered with `wrong_realm_referral`). |
| `served` | `as_req`, `tgs_req`, `kpasswd`. Anything not served gets `service_not_served`. |
| `encoding` | GeneralString/UTF8String tag, the time precision, the `susec` mode (`zero`, `random`, `clock`), the EncASRepPart application tag (25 per RFC 4120; configurable, to be set from a capture), and which kvno fields appear. |
| `decoding` | Limits (depth, sizes, counts) and tolerances: non-minimal lengths, unknown fields, indefinite length, pvno. |
| `encryption` | Supported etypes in order, reply and session etype preference (client or server), and the ticket etype choice. |
| `names` | Case, enterprise names, service lookup by account name, `unknown_client: distinguishable \| indistinguishable` plus the `phantom` (etypes and iterations shown for names that do not exist), `reply_cname`, and the krbtgt name type. |
| `clock_skew_secs` | Tolerance for pre-authentication and authenticator times. |
| `as_exchange` | `state_check: before_preauth \| after_preauth`, the outcome for unsupported pre-authentication (and optionally `fast` and `pkinit` outcomes for FAST-armored and PKINIT requests), whether the AS issues service tickets, and the padata hints in replies and in the encrypted part. |
| `tickets` | TGT and service lifetimes, maximum renewal, flag rules (`always`, `on_request`, `on_preauth`, `on_canonicalize`), starttime, caddr, opaque authorization-data blobs, transited, last-req, and key expiration (`omit`, `!after_secs N`, `!fixed T`). Optional `pac`: `in_tgt`, `in_service_tickets`, `honour_pac_request`, `version`, `buffers` (`logon_info`, `client_info`, `upn_dns_info`, `attributes`, `requestor`, `server_checksum`, `kdc_checksum`, `!raw {ul_type, hex}`), `domain_sid`, `logon_domain_name`, `logon_server`, `dns_domain_name`, `upn_dns_flags`, `logon: {user_flags, group_attributes, extra_sid_attributes, logoff_time, kickoff_time, password_must_change, password_can_change_after_secs?}`. |
| `tgs_exchange` | `renew`/`forward`: `refuse \| allow`; whether a checksum is required; whether an unverifiable one is accepted; padata hints. |
| `errors` | A default `layout` (echo ctime, crealm, cname, the sname and realm sources) and an `outcomes` table with **one entry per `Outcome`** (`validate()` refuses a missing one). Each entry gives the code, optional e-text, e-data (`none`, method data from hints, typed data, a DER template or raw hex), an `action` (`reply`, `reply_close`, `close`, `silence`), and an optional layout override. |
| `transport` | Stream: maximum record, idle and session timeouts, `max_requests`, `close_after_reply`. Datagram: maximum request and reply, `max_amplification_percent`, rate buckets (`per_source`, `global`, `max_sources`, `over_budget: silence \| error`, `event_window_ms`: one `RateLimited` event per window and budget, the rest counted in a `rate_limited_summary` anomaly; 0 = one per datagram). |
| `pacing` | Delay ranges per outcome, drawn from `Env`. |
| `lockout` | Optional threshold, window and duration, applied to failed pre-authentication. |
| `kpasswd` | Framed or bare replies, the result code and text. Optional `change: {result, reply: priv \| error, s_address, undecryptable}` for requests whose ticket verifies (TGS key or the planted key of the ticket's service). |

There are 41 outcomes, listed in the `persona::Outcome` docs. Among them are `client_unknown`, `preauth_required`, `preauth_failed`, `client_without_key`, `ticket_invalid`, `response_too_big`, `rate_limited` and `length_high_bit`.

**YAML note.** serde_yaml_ng expects enum variants that carry data as YAML tags, for example `key_expiration: !after_secs 31536000`. A map such as `{ after_secs: … }` is rejected.

**Directory descriptor** (`MemoryPrincipalStore::from_yaml`). The format is `realm` plus `principals`. Each principal has a name, name type, kind (`user`, `service`, `machine`, `ticket_granting`), state (`active`, `disabled`, `locked`, `expired`, `password_expired`), `preauth_required`, SPNs, etypes, an optional salt and iterations, and a kvno. Its `bait` is either `{ role: honey_account | roastable, honeytoken_id, password | password_from_auth_policy }` or nothing. Its optional `pac` gives the PAC identity: `user_rid`, `primary_group_rid`, `group_rids`, `extra_sids`, `full_name`, `sam_account_name`, `upn`, `logon_script`, `profile_path`, `home_directory`, `home_directory_drive`, `user_account_control`, `logon_count`, `bad_password_count`, `password_last_set`. A principal without bait exists, so it answers realistically, but it never gets a key. The debug output redacts planted passwords and keys.

**Heuristics descriptor** (`descriptors/heuristics.yaml`, marked `heuristic: true`, embedded as `HeuristicTable::shipped()`). It defines per-source counting windows over signals, for example `user_enumeration`, `preauth_spraying`, `bulk_service_tickets`, `weak_etype_only`, `foreign_or_forged_ticket` and `delegation_extensions`. The resulting facts are neutral observations, not verdicts. The thresholds are judgement calls, not measured values.

## Telemetry (`KdcEventKind`)

The event kinds are `SessionStart`, `Request`, `Credential`, `Honeytoken`, `TicketIssued`, `TicketPresented`, `Extension`, `Reply`, `Anomaly`, `Fact`, `RateLimited`, `Kpasswd` and `SessionEnd`.

- **`Request`** carries the raw request bytes, a tool-fingerprint `shape` string (options, etype order, padata types, name types, string tag, till format, nonce length, …) and the decoded fields.
- **`Credential`** embeds a `rsh_base::CapturedCredential`. For pre-authentication it uses `ChallengeResponse { scheme: "kerberos-pa-enc-timestamp-<etype>", challenge: salt, response: cipher, crackable }`. The verdict is one of `Verified`, `Wrong`, `PolicyRejected`, `PolicyAcceptedWithoutKey`, `UnknownPrincipal`, `Probe` or `Skewed`.
- New credential verdicts: `PasswordChange` (the new password of a kpasswd request, `kpasswd-new-password`, clear text) and `CertificateOffered` (each PKINIT certificate as `PublicKey { algorithm: "x509:<oid>", fingerprint_sha256, blob }`).
- `TicketIssued` carries the ticket `fingerprint`; `TicketPresented` (also emitted for FAST armor tickets) and `Kpasswd` carry `issued`, the store's record of the issuing session. `Kpasswd` also has `client`, `target`, `password_captured`, `answered_with_priv`. Request padata details now include `fast_armored` and `pk_as_req` (certificate subjects, issuers, serials, UPNs, AuthPack fields).
- **`Honeytoken`** reports `AsRepIssued`, `ServiceTicketIssued` or `PasswordUsed`, with the token id. It is emitted only when the bytes were actually sent.

Crackable lines use the hashcat-style families `$krb5pa$`, `$krb5asrep$` and `$krb5tgs$`, for RC4 and AES. Fields are escaped as `\xNN` for `$ : * @ \` and non-printable characters.

## What is verified, and what is assumed

**Verified**
- Crypto against the published vectors of RFC 3961 (n-fold), RFC 3962 (PBKDF2 string-to-key, AES-CTS), RFC 8009 (key derivation, string-to-key, encryption and checksums) and RFC 4757 (RC4-HMAC). See `tests/crypto_vectors.rs`.
- The DER PrincipalName encoding against a hand-checked RFC 4120 encoding.
- Interoperability with **MIT Kerberos 1.22.4 client tools** (alpine 3.23 `krb5`) in `tests/docker_mit.rs`:
  - `kinit` with a wrong password is refused ("Password incorrect").
  - `kinit` with the honey password gets a TGT, shown by `klist -e` as aes256-sha384.
  - `kvno` for the bait SPN gets a service ticket (kvno 5).
  - A keytab of the planted password opens that ticket ("keytab entry valid"), and a keytab of any other password does not.
  - A keyless SPN is refused.
  - The default configuration made MIT use UDP. A second run with `udp_preference_limit = 1` repeats `kinit` and `kvno` over TCP.
  - A decoy with `max_amplification_percent: 100` answers MIT's UDP request with `response_too_big`. MIT then retries over TCP and gets its TGT: the real-client fallback.

**Assumed (not checked against a real KDC)**
- The fixture personas are illustrative and invented. No real product's behaviour (error codes per situation, ordering, e-data, flags, texts, timings) has been captured yet.
- The crackable line formats are believed to match hashcat and john. No cracker was run against them; they were only recomputed in tests.
- These engine choices are fixed in code:
  - Postdating is answered with `bad_option`.
  - Pre-authentication with an etype the principal lacks gives `preauth_failed` plus a `PreauthEtype` anomaly.
  - Renewal issues a fresh session key.
  - The TGS-REP enc-part kvno is the kvno of the TGS principal.
  - A `till` of 0 or less means infinite.
  - An end time at or before now gives `never_valid`.
- kpasswd: a "verified" request is one whose ticket decrypts with this decoy's TGT key. The reply is always an error.

## Known gaps

- No cross-realm trust or postdated tickets. FAST and PKINIT are parsed, captured and answered with a persona outcome, but never completed: the FAST request is not decrypted (no KRB-FX-CF2 armor key) and no PA-PK-AS-REP is built.
- The PAC has no ticket signature (type 16), full PAC checksum (type 19) or claims buffers built by the engine (claims can be planted as `raw`). The TGS rebuilds the PAC from the directory instead of copying the TGT's.
- None of this round's additions (PAC, ticket store, kpasswd change, FAST/PKINIT parsing, aggregated rate events) has tests yet; the PAC NDR layout and the kpasswd reply keying are written from the specifications, unverified against a Windows or MIT client.
- No reply over TCP for a request that arrived over UDP, other than the client retrying after `response_too_big`.
- Persistence needs a durable `TicketStore` from the caller; the shipped `MemoryTicketStore` keeps nothing across restarts. An aggregation window's summary is reported on the next datagram after the window ends, so the last window of a flood stays unreported until traffic resumes.
- No personas have been captured from real Active Directory or MIT/Heimdal KDCs yet. The persona format is designed to hold them (see `docs/`).

## Tests

Run `cargo test` in this directory. The suites are unit, `codec`, `crypto_vectors`, `persona`, `exchanges`, `outcomes`, `safety`, `transport`, `fuzz` (proptest on both transports) and `docker_mit`.

`docker_mit` skips without Docker or the image. Build the image once with `docker build -t rsh-proto-kerberos-mitkrb5:1 crates/rsh-proto-kerberos/tests/docker`. The containers are named `rsh-proto-kerberos-mit-<pid>`, run with `--rm --memory 128m`, and the test needs no internet.
