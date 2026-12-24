# rsh-proto-kerberos

The Kerberos 5 KDC side for decoys that pose as domain controllers inside a corporate network. It answers AS and TGS requests, and frames password-change (kpasswd) requests, exactly as a persona dictates. It captures every request, credential and presented ticket. It hands out only material the operator planted, and it never issues anything usable against a real domain.

The crate never binds or listens. Streams use `serve_connection`. Datagrams use the sans-IO `KdcDatagram::handle_datagram`.

## Safety properties (enforced and tested)

| Property | How | Test |
|---|---|---|
| A principal gets keys only from a planted password | `PlantedKeys::derive` is the only constructor: standard string-to-key from a planted password, or from `AuthPolicy::known_password` for `password_from_auth_policy` bait. The directory parser refuses raw key fields. | `persona::invalid_directories_are_refused`, `safety` |
| A real `krbtgt` key can never enter a decoy | The ticket-granting keys (`DecoySecrets`) are generated per decoy from `Env` randomness and are not configurable. They persist only in the sealed form `DecoySecrets::seal` writes (marker and integrity tag), so a keytab or raw key cannot be loaded. The TGS principal gets no planted key, and bait on it is refused. | `safety` (the TGT does not open with directory-derived keys) |
| Nothing is encrypted for a principal without planted keys | Such requests get the persona's `client_without_key` / `service_without_key` answer. | `safety`, `exchanges::keyless_principal_accepted_by_policy_gets_nothing` |
| Two counts the sender chooses do not multiply, in the two places where they could | With several encrypted challenges, the challenge keys are made once for each of the principal's keys, however long the list of types is. At most 8 certificates of a PKINIT request are summarised and reported, however many certificate elements it holds, and the client name repeated in their events is cut after 1 KiB. | `protocol::many_types_times_many_challenges_are_answered_in_linear_time`, unit `challenge_keys_are_made_once_however_long_the_clients_list`, `protocol::many_certificates_times_a_long_name_make_events_of_the_size_of_the_request` |
| Only this decoy's tickets verify | TGS validation decrypts with this decoy's own keys only. | `exchanges::ticket_from_one_decoy_is_refused_by_another` |
| No delegation material | S4U2self, S4U2proxy, user-to-user and forwarding without persona permission are recorded and refused. A PAC, when the persona asks for one, describes a directory principal of this decoy and is signed with this decoy's keys only. | `safety`, `outcomes` |
| No derivation from request data at serving time | `derivation_count` stays the same while the decoy serves hostile traffic. | `safety` |
| kpasswd never changes anything | Without `kpasswd.change` it answers an error from the persona; with it, the request is decrypted, the new password captured, and the persona's result sent (success included, or a refusal of `change.rules`), but nothing is changed. | `transport::kpasswd_is_recorded_and_refused`, `protocol::only_a_current_changepw_ticket_changes_a_password` |
| Bounded datagram replies | Each reply is at most `min(max_reply_bytes, request_len × max_amplification_percent / 100)`. A larger reply becomes `response_too_big` (the client retries over TCP) or is dropped. A replaced reply is not reported as issued. | `transport`, `outcomes`, `fuzz` |
| Rate budgets on datagrams | A per-source and a global token bucket. Over budget, the persona chooses between silence and an error. | `transport::rate_budgets_hold_under_spoofed_flood` |
| Only this decoy's ticket-granting ticket can be FAST armor | The armor ticket is decrypted with this decoy's own keys; a foreign, expired, not yet valid or service ticket, a missing subkey or a bad request checksum are refused, each with its own `errors.cases` entry where the persona has one and the `invalid_armor` outcome otherwise. A fault found after the armor key is made is answered inside the armor. | `protocol::unusable_armor_is_refused`, `protocol::an_invalid_flagged_ticket_is_neither_armor_nor_a_tgt` |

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
impl KdcDatagram {   // flood reports without waiting for traffic
    pub fn next_timeout(&self) -> Option<Duration>;    // on the caller's monotonic clock
    pub fn handle_timeout(&self, now: Duration);
}
pac::{build_pac, resign_pac, parse_pac, verify_pac, find_pac, pac_authorization_data, PacIdentity, Sid}
msg::fast::{decode_fast_request, decode_pk_as_req, FastReq, FastResponse, encode_fast_reply, decode_fast_reply}
crypto::{prf, fx_cf2}                                  // RFC 3961 pseudo-random, RFC 6113 KRB-FX-CF2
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
| `realm` | The canonical name, other accepted spellings, case sensitivity and client referrals (`realm` → `target`, answered with `wrong_realm_referral`). |
| `served` | `as_req`, `tgs_req`, `kpasswd`. Anything not served gets `service_not_served`. |
| `encoding` | GeneralString/UTF8String tag, the time precision, the `susec` mode (`zero`, `random`, `clock`, `clock_count`: the clock at the first answer of a second and one more for each further one, shared by both transports), optional `omit_empty_addresses`, the EncASRepPart application tag (25 per RFC 4120; configurable, to be set from a capture), which kvno fields appear, and `signed_nonce` (a nonce above 2^31-1 goes back as the negative number it was sent as). |
| `decoding` | Limits (depth, sizes, counts; at most 65536 elements and 1 MiB strings) and tolerances: non-minimal lengths, unknown fields, indefinite length, pvno and more. `time_range` and `microseconds_range` (parts out of range carry over), `nonce_range`, and `sequence_extension` (the first element that is no field of the SEQUENCE ends what is read of it). |
| `encryption` | Supported etypes in order, reply and session etype preference (client or server), and the ticket etype choice. Optional `tgs_etypes` (types the ticket-granting keys accept) and `session_etypes` (types a session key may have), with `session_assumed` for services that list none. |
| `names` | Case, enterprise names, service lookup by account name, `unknown_client: distinguishable \| indistinguishable` plus the `phantom` (etypes and iterations shown for names that do not exist), `reply_cname`, and the krbtgt name type. Optional `tgt_sname_as_requested`, `tgt_sname_canonical_if_requested` (with the canonicalize option, the krbtgt name type all the same), `issue_trust_tickets` (`krbtgt/<other realm>` held by the directory is served like a service) and `ignore_name_type` (an enterprise-typed name is looked up as it is written). |
| `accounts` (optional) | `client_state_first` (a client's state shown before pre-authentication answers before a refusing service does) and `expired_password_services` (a service whose password has expired still gets tickets). |
| `clock_skew_secs` | Tolerance for pre-authentication and authenticator times. |
| `as_exchange` | `state_check: before_preauth \| after_preauth`, the outcome for unsupported pre-authentication (and optionally `fast` and `pkinit` outcomes for FAST-armored and PKINIT requests), whether the AS issues service tickets, and the padata hints in replies and in the encrypted part (`encrypted_pa_data_on_request`: only when asked with PA-REQ-ENC-PA-REP). `no_client_key: refuse \| after_preauth` says when a client without a key of a requested type is turned away. Hints include `empty_if_key` and `etype_info2` with `salt: all_types`. Optional `invalid_options` (KDC option bits refused before the account is looked at), `anonymous_needs_anonymous_name`, `postdate_after_preauth`, `preauth_attempts` (timestamps tried in one request, 1 to 65535), `max_reported_preauth` (how many of them are reported as credentials, default 64; the one that verifies always is, the rest are counted in a `preauth_unreported` anomaly, and an account without planted keys is judged for no more than these) and `challenge_without_fast`. `encrypted_pa_data` may hold `pac_options`, which answers PA-PAC-OPTIONS. |
| `tickets` | TGT and service lifetimes, maximum renewal, flag rules (`always`, `on_request`, `on_preauth`, `on_canonicalize`), starttime, caddr, opaque authorization-data blobs, transited, last-req, and key expiration (`omit`, `!after_secs N`, `!fixed T`). Optional `tgs_tgt_flags` and `tgs_service_flags` (flag rules of TGS replies), `starttime_if_later`, `renew_policy: at_least_endtime \| as_requested`, `past_endtime`, `time32` (request times are 32-bit values that wrap, one second before 1970 does not decode, and skews are compared modulo 2^32), `service_max_life`, `client_max_life` (the same entries also bound tickets whose client is the account). Optional `pac`: `in_tgt`, `in_service_tickets`, `honour_pac_request`, `version`, `buffers` (`logon_info`, `client_info`, `upn_dns_info`, `attributes`, `requestor`, `server_checksum`, `kdc_checksum`, `ticket_checksum`, `full_checksum`, `!raw {ul_type, hex}`; the last two signatures are written in service tickets only), `domain_sid`, `logon_domain_name`, `logon_server`, `dns_domain_name`, `upn_dns_flags`, `logon: {user_flags, group_attributes, extra_sid_attributes, logoff_time, kickoff_time, password_must_change, password_can_change_after_secs?}`. |
| `tgs_exchange` | `renew`/`forward`: `refuse \| allow`; whether a checksum is required; whether an unverifiable one is accepted; padata hints. Optional `renew_flags`, `option_server_rules` (a forward, proxy or renewal must name the ticket's server and a ticket-granting ticket is not proxied; the request's realm is checked, the server looked up and S4U faults found before any option is judged; a forward, proxy, renewal, validation or user-to-user request is never referred), `initial_only` (services only the AS may issue) and `name_client_of_service_tickets`. `referrals: [{domain, realm}]` (default none): a service of `domain` asked with canonicalize, or `krbtgt/<realm>`, gets a ticket for `krbtgt/<realm>` under the planted key of that directory principal. Optional, all off by default: `require_preauth` (a TGT got without pre-authentication buys nothing from an account that requires it), `extra_checksums` (2, 14, -138), `other_key_checksums`, `ignore_unasked_tickets`, `renew_service_tickets`, `renewable_only_on_request`, `reply_addresses_only_when_changed`, `forward_service_tickets` (a service ticket can be forwarded or proxied to its own server, like a renewal), `copied_flags` (ticket flag bits a new ticket takes from the presented one), `renew_copies_ticket` (a renewal keeps the presented ticket's flags and server name whatever the options say), `lone_netbios_unbound` (a ticket whose only address is a NetBIOS name is bound to nothing), `issue_from_ended_ticket` (a ticket past its end time by less than the clock skew still buys tickets that end when it does; without it that is `never_valid`), `authorization_data: {drop_types, refuse_types}` (copied from the request and the ticket into the new ticket) and `encrypted_pa_data_on_request` (`req_enc_pa_rep`, `empty`, `pac_options` with a `mask`). |
| `fast` (absent by default) | Serves FX-FAST. `error_padata` (one `{kind: fx_error}` entry marks PA-FX-ERROR), `preauth_padata`, `reply_padata` (with `preauth_padata_first` and `challenge_first` for their order), `strengthen_key`, `tgs` (serve armoured TGS requests), `invalid_armor` and `unsupported_option` (fallback outcomes; `errors.cases` `fast_*` tell the faults apart), `hide_client_names` (serve that FAST option: the client is named `WELLKNOWN/ANONYMOUS` outside the armor; without it the option is an unsupported critical one). MIT only uses FAST when the armor ticket was issued with `as_exchange.encrypted_pa_data: [{kind: req_enc_pa_rep, pa_type: 149}, {kind: empty, pa_type: 136}]`, and picks the encrypted challenge when `preauth_padata` offers type 138. |
| `errors` | A default `layout` (echo ctime, crealm, cname, the sname and realm sources) and an `outcomes` table with **one entry per `Outcome`** (`validate()` refuses a missing one). Each entry gives the code, optional e-text, e-data (`none`, method data from hints, typed data, a DER template or raw hex), an `action` (`reply`, `reply_close`, `close`, `silence`), and an optional layout override. Optional `tgs` (entries that differ at the TGS) and `cases` (narrower conditions: missing names, message type, checksum and option faults; see `persona::ErrorCase`). Several TGS checks exist only where `cases` names them (AP options, ticket kvno and etype, ticket addresses, DISABLE-TRANSITED-CHECK, ALLOW-POSTDATE, a missing second ticket, unreadable authorization data or armor). |
| `transport` | Optional `lookaside: {ttl_secs, max_entries, max_bytes}`: a request repeated octet for octet gets the same reply, reported as an `Extension` of kind `retransmission`. Stream: maximum record, idle and session timeouts, `max_requests`, `close_after_reply`, `empty_record: malformed \| ignore \| close_on_next_octet`, `close: shutdown \| plain` (`plain` drops the stream without shutting it down, so that a client whose input was not read sees a TCP reset, as from a server that just closes; the caller's `io` wrapper must not add a shutdown of its own). Datagram: maximum request and reply, `max_amplification_percent`, rate buckets (`per_source`, `global`, `max_sources`, `over_budget: silence \| error`, `event_window_ms`: one `RateLimited` event per window and budget, the rest counted in a `rate_limited_summary` anomaly; 0 = one per datagram). |
| `pacing` | Delay ranges per outcome, drawn from `Env`. |
| `lockout` | Optional threshold, window and duration, applied to failed pre-authentication. |
| `kpasswd` | Framed or bare replies, the result code and text. Optional `change: {result, reply: priv \| error, s_address, undecryptable}` for requests whose ticket verifies: a ticket for `kadmin/changepw`, under the TGS key or that principal's planted key. The AS issues that ticket whenever kpasswd is served, whatever `as_exchange.service_tickets` says. `s_address` defaults to true; RFC 4120 requires the field and MIT rejects a reply without it. Optional `ticket` (each part off by default): `tgs` (outcome of a TGS request for `kadmin/changepw`; renewal of the ticket itself is not concerned), `expired_password` (the AS issues it to a principal whose password has expired), `lifetime_secs` (its longest lifetime; 0 is refused), `expired_key_expiration`. For the protocol's edges: `sname_type`, `susec`, `accepted_versions`, `strict_length`, `unreadable_ap_req_is_auth_error` (an AP-REQ that does not decode, in a frame with a KRB-PRIV, gets `auth_error` rather than `malformed`), `malformed_action`, and in `change` `echo_subkey`, `always_seq_number`, `no_priv_timestamp`, and `rules` (what makes the server refuse a change: `bad_priv`, `require_s_address`, `check_sequence`, `empty_priv_unread`, `bad_data`, `target_required`, `not_self`, `empty_password`). MIT 1.22.5 is `{tgs: policy, expired_password: true, lifetime_secs: 300}`. An authenticator outside the clock skew always gets `auth_error`; the new password in the KRB-PRIV is still recorded. |

There are 41 outcomes, listed in the `persona::Outcome` docs. Among them are `client_unknown`, `preauth_required`, `preauth_failed`, `client_without_key`, `ticket_invalid`, `response_too_big`, `rate_limited` and `length_high_bit`.

RC4 (RFC 4757) derives key usage 3 as 8 and 23 as 13, and no other (the RFC's errata; MIT and impacket do the same).

A ticket with the INVALID flag, or a start time later than now plus the clock skew, is refused: at the TGS as `ticket_invalid`, by kpasswd (anomaly), and as FAST armor. A client's name echoed in a reply or an error is rewritten with the persona's string tag and without the unknown fields the request carried.

**YAML note.** serde_yaml_ng expects enum variants that carry data as YAML tags, for example `key_expiration: !after_secs 31536000`. A map such as `{ after_secs: … }` is rejected.

**Directory descriptor** (`MemoryPrincipalStore::from_yaml`). The format is `realm` plus `principals`. Each principal has a name, name type, kind (`user`, `service`, `machine`, `ticket_granting`), state (`active`, `disabled`, `locked`, `expired`, `password_expired`), `preauth_required`, SPNs, etypes, an optional salt and iterations, and a kvno. Its `bait` is either `{ role: honey_account | roastable, honeytoken_id, password | password_from_auth_policy }` or nothing. Its optional `pac` gives the PAC identity: `user_rid`, `primary_group_rid`, `group_rids`, `extra_sids`, `full_name`, `sam_account_name`, `upn`, `logon_script`, `profile_path`, `home_directory`, `home_directory_drive`, `user_account_control`, `logon_count`, `bad_password_count`, `password_last_set`. A principal without bait exists, so it answers realistically, but it never gets a key. The debug output redacts planted passwords and keys.

**Heuristics descriptor** (`descriptors/heuristics.yaml`, marked `heuristic: true`, embedded as `HeuristicTable::shipped()`). It defines per-source counting windows over signals, for example `user_enumeration`, `preauth_spraying`, `bulk_service_tickets`, `weak_etype_only`, `foreign_or_forged_ticket` and `delegation_extensions`. The resulting facts are neutral observations, not verdicts. The thresholds are judgement calls, not measured values.

## Telemetry (`KdcEventKind`)

The event kinds are `SessionStart`, `Request`, `Credential`, `Honeytoken`, `TicketIssued`, `TicketPresented`, `Extension`, `Reply`, `Anomaly`, `Fact`, `RateLimited`, `Kpasswd` and `SessionEnd`.

- **`Request`** carries the raw request bytes, a tool-fingerprint `shape` string (options, etype order, padata types, name types, string tag, till format, nonce length, …) and the decoded fields.
- **`Credential`** embeds a `rsh_base::CapturedCredential`. For pre-authentication it uses `ChallengeResponse { scheme: "kerberos-pa-enc-timestamp-<etype>", challenge: salt, response: cipher, crackable }`. The verdict is one of `Verified`, `Wrong`, `PolicyRejected`, `PolicyAcceptedWithoutKey`, `UnknownPrincipal`, `Probe` or `Skewed`.
- New credential verdicts: `PasswordChange` (the new password of a kpasswd request, `kpasswd-new-password`, clear text) and `CertificateOffered` (each PKINIT certificate, at most 8 of one request, as `PublicKey { algorithm: "x509:<oid>", fingerprint_sha256, blob }`).
- `Extension` also reports `retransmission`, `fast` (each armoured request; `honoured` says whether the armor opened), `cross_realm_referral`, and `pkinit` (subject, issuer, serial, UPNs and addresses of each certificate offered). `TicketIssued` can be of kind `Referral`. Inside FAST, pre-authentication is captured as `kerberos-pa-encrypted-challenge` (no crackable line: its key is mixed with the armor key).
- Names and strings in events are cut after 1 KiB and marked with `…`; `Request` keeps the raw request and every component of the client name.
- `TicketPresented` is emitted once for a request; for an armoured TGS request once the armor is open, since the armoured body decides whether the ticket serves it.
- `TicketIssued` carries the ticket `fingerprint`; `TicketPresented` (also emitted for FAST armor tickets) and `Kpasswd` carry `issued`, the store's record of the issuing session. `Kpasswd` also has `client`, `target`, `password_captured`, `answered_with_priv`. A rejected ticket says why (`TicketRejection`, `NotYetValid` included). Request padata details include `fast_armored` and `pk_as_req` (certificate subjects, issuers, serials, UPNs, AuthPack fields).
- **`Honeytoken`** reports `AsRepIssued`, `ServiceTicketIssued` or `PasswordUsed`, with the token id. It is emitted only when the bytes were actually sent.

Crackable lines use the hashcat-style families `$krb5pa$`, `$krb5asrep$` and `$krb5tgs$`, for RC4 and AES. Fields are escaped as `\xNN` for `$ : * @ \` and non-printable characters.

## What is verified, and what is assumed

**Verified against a captured MIT Kerberos 1.21.3 KDC** (Debian 13 `krb5-kdc` 1.21.3-5+deb13u2, stock `kdc.conf`; reference `lab/refs/krb5-kdc-1.21.3`, persona and provenance in `tests/fixtures/captured-krb5-1.21.3/`):

- `tests/captured_mit.rs` replays the captured requests, UDP and TCP, with the engine's clock at the capture time and the reference's ticket-granting keys. Replies are compared as DER trees in order, encrypted parts, tickets and PAC included; KRB-ERRORs octet for octet outside `stime`/`susec` and FAST. 1072 exchanges of the request scenarios, 110 exchanges of the client tools and two password changes match. 11 exchanges differ on purpose and are listed in the test with the engine's answer. Not replayed, also listed there: the SPAKE variant and five tool runs. Silence and closing are compared too, the step of `susec` between answers of one second, and, over real loopback sockets, whether a connection ends in order or with a reset.
- `tests/captured_mit_tools.rs` runs the capture's client commands (MIT `kinit`, `kvno`, `klist`, `kpasswd`, impacket 0.13.1, nmap `krb5-enum-users`) against the engine: 47 of 53 print the reference's verdict, the other 6 differ exactly in the listed lines.
- What this covers is what the scenarios send. A request unlike all of them may be answered differently from the reference.

**Verified against published vectors** (`tests/crypto_vectors.rs`): RFC 3961 n-fold, RFC 3962 string-to-key and AES-CTS, RFC 8009, RFC 4757. The pseudo-random function and KRB-FX-CF2 of all five types match answers generated by MIT libkrb5 1.22.5 (`tests/fixtures/mit-1.22.5-prf-cf2.json`).

**Verified against MIT Kerberos 1.22.5 client tools** (`tests/docker_mit.rs`, alpine 3.23): wrong password refused; `kinit`, `klist`, `kvno` with the honey account over UDP and TCP; the planted password's keytab opens the service ticket and no other does; a keyless SPN is refused; `response_too_big` makes MIT fall back to TCP.

**Verified against the reference container** (`tests/docker_ref.rs`, alpine 3.24.4: MIT 1.22.5, Samba 4.23.14 `ndrdump`, OpenSSL 3.5):

- PAC: MIT libkrb5 (`krb5_kdc_verify_ticket`, `krb5_pac_verify`) accepts the server, KDC, ticket and full signatures of a TGS-issued and an AS-issued service ticket, and the TGT's two signatures; with a wrong KDC key it refuses. `ndrdump krb5pac` decodes logon info, client info, UPN and DNS information, attributes, requestor SID and the four signatures with the expected values. `kinit --no-request-pac` gets no PAC.
- FAST: `kinit -T` with an armor cache of this decoy succeeds (encrypted challenge, cookie, strengthen key, finished checksum), a wrong password is refused, and `kvno` armours its TGS request.
- kpasswd: `kpasswd` reports "Password changed." for the persona's success and prints the persona's text for a failure; `krb5_set_password` (version 0xFF80) is accepted. The new password and the set target are captured.
- PKINIT: `kinit -X X509_user_identity=…` offers its certificate, which is captured (its digest equals OpenSSL's) with its subject, issuer and UPN, and refused.
- Referrals: MIT follows the referral ticket to the second realm; a keytab of the planted trust key opens it.
- The password-change ticket: a MIT 1.22.5 KDC and the engine (with the `kpasswd.ticket` values above) give the same eight results to the same MIT client steps: the AS issues it for 300 s; a TGS request for it is refused with error 12; a user with an expired password gets it, changes the password with `kpasswd`, and is told "expired" for a TGT.

**Verified without a reference** (`tests/protocol.rs`, `tests/transport.rs`): armor refusals; every altered bit of a PAC is noticed, and the full signature is checked by itself (outer signatures remade after the alteration); tickets and the TGT's PAC survive a restart through a `TicketStore`; an altered sealed blob is replaced; a ticket-granting ticket is refused by kpasswd; the last window of a flood is reported by `handle_timeout`.

**Assumed (not checked against a real KDC)**
- The authenticator skew check of kpasswd applies to every persona; it was captured from MIT only.
- Of PA-S4U-X509-USER only the outer shape is read (to tell MIT's decode error from the refusal).
- The personas `tests/fixtures/illustrative-*` are invented. Only the MIT 1.21.3 persona comes from a capture; its own assumed values are listed in its `PROVENANCE.md`.
- No Windows client has been tried: PAC contents, the KDC signature key choice (the first supported type's key) and the referral behaviour follow the specifications and MIT.
- The crackable line formats are believed to match hashcat and john. No cracker was run against them.
- These engine choices are fixed in code: postdating is `bad_option`; pre-authentication with an etype the principal lacks is `preauth_failed`; renewal issues a fresh session key; the TGS-REP enc-part kvno is the TGS principal's; a `till` of 0 or less means infinite; an end time at or before now is `never_valid` unless `tickets.past_endtime` or `tgs_exchange.issue_from_ended_ticket` allows it.
- The TGS refuses a ticket past its end time plus the clock skew as `ticket_expired`, a renewal included, whatever its renew-till (RFC 4120; captured from MIT only).
- Faults of a TGS request are answered in an order fixed in code, the one captured from MIT: a missing flag for forwarding, then for proxying, postdating, validation and renewal, then the server name, then the refusal of user-to-user or S4U. The place of the S4U refusal is the engine's own: MIT looks the server up first.

## Known gaps

- Referrals are issued, but a referral ticket from another realm is not accepted: there is no inbound cross-realm trust. No postdated tickets.
- PKINIT is recorded and answered with a persona outcome, never completed (no PA-PK-AS-REP). FAST is completed only with an armor ticket of this decoy; anonymous PKINIT armor is not.
- The PAC has no claims buffers built by the engine (claims can be planted as `raw`).
- No persona is captured from Active Directory, a Samba AD DC or Heimdal; no Samba AD DC KDC reference is built for this crate. The MIT one does not make the decoy look like a Windows domain controller.
- Differences from the captured MIT KDC that the captured scenarios showed: no per-account lockout policy (only the persona-wide `lockout`), no postdated tickets, S4U2self and user-to-user refused (MIT serves them), no password ever changed, no SPAKE (MIT offers it only with `spake_preauth_groups` set), and a stream record of length zero followed by exactly one octet ends in order rather than with a reset (the engine has to read the octet to learn that it arrived). The list is not a claim about requests no scenario sends.
- S4U2proxy is refused too. A request whose only fault is S4U gets the engine's S4U error (36 or 13) also where MIT names an unknown server (7), a refused delegation (12), a ticket that does not match (26) or a wrong checksum (41).
- A renewable ticket issued with an end time already past can be renewed at MIT within the clock skew; the engine answers 11.
- Persistence needs a durable `TicketStore` from the caller; the shipped `MemoryTicketStore` keeps nothing across restarts.

## Tests

Run `cargo test` in this directory. The suites are unit, `codec`, `crypto_vectors`, `persona`, `exchanges`, `outcomes`, `protocol`, `safety`, `transport`, `fuzz` (property tests on both transports and on the inner parsers), `captured_mit` (replays of the captures; also the retransmission cache bound and damaged captured requests), `captured_mit_tools`, `docker_mit` and `docker_ref`.

`captured_mit_tools` prints `SKIPPED:` without Docker or the capture client image `rsh-proto-kerberos-capture:1`, which `lab/refs/krb5-kdc-1.21.3/capture/run.sh` builds. It runs that container with `--network host` on Linux.

The `docker_*` suites skip without Docker or their image; they need no internet at test time. Build the images once (rebuild an older `rsh-proto-kerberos-ref:1`: the KDC comparison needs `krb5-server`, and skips without it):

```sh
docker build -t rsh-proto-kerberos-mitkrb5:1 crates/rsh-proto-kerberos/tests/docker
docker build -t rsh-proto-kerberos-ref:1 crates/rsh-proto-kerberos/tests/docker/ref
```

Containers are named `rsh-proto-kerberos-<test>-<pid>` and run with `--rm`, a memory limit and, on Linux, `--network host` so that they reach the loopback listeners (the container holding the MIT KDC has `--network none`). One runs at a time.
