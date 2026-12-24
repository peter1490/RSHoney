//! The KDC persona: every code, text, ordering, limit and timing an attacker could
//! fingerprint.
//!
//! The engine contains no product text and no product defaults. Everything it sends is
//! built from a [`KdcPersona`], which deserialises from YAML or JSON and is checked by
//! [`KdcPersona::validate`]. Fields are required unless documented otherwise, so a persona
//! always states the product's behaviour instead of inheriting one.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::crypto::Etype;
use crate::der::{DecodeLimits, Tolerances, caps};
use crate::time::TimePrecision;

/// Error raised by an inconsistent persona.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid KDC persona at `{path}`: {reason}")]
pub struct PersonaError {
    /// Dotted path of the offending field.
    pub path: String,
    /// What is wrong with it.
    pub reason: String,
}

fn perr(path: impl Into<String>, reason: impl Into<String>) -> PersonaError {
    PersonaError {
        path: path.into(),
        reason: reason.into(),
    }
}

/// Every outcome the façade can answer with an error. The persona's error table must map
/// each one to the exact KRB-ERROR (or silence) the real system produces.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// AS-REQ for a client name the directory does not hold (distinguishable mode).
    ClientUnknown,
    /// Request for a service name the directory does not hold.
    ServerUnknown,
    /// AS-REQ without (usable) pre-authentication for a principal that requires it.
    PreauthRequired,
    /// Wrong pre-authentication.
    PreauthFailed,
    /// Client account disabled.
    ClientDisabled,
    /// Client account locked (statically or by the lockout policy).
    ClientLocked,
    /// Client account expired.
    ClientExpired,
    /// Client password expired.
    PasswordExpired,
    /// Client or authenticator time outside the skew tolerance.
    ClockSkew,
    /// Requested end time already in the past.
    NeverValid,
    /// Request for a realm this KDC does not serve.
    WrongRealm,
    /// Request for a realm with a configured client referral.
    WrongRealmReferral,
    /// Generic policy refusal (for example an AS request for a service ticket).
    Policy,
    /// Option combination refused.
    BadOption,
    /// No common encryption type.
    EtypeUnsupported,
    /// Only pre-authentication types the façade does not implement were offered.
    PadataUnsupported,
    /// The request could not be decoded.
    Malformed,
    /// Protocol version other than 5.
    BadPvno,
    /// A message that is not a KDC request.
    MsgTypeUnsupported,
    /// Datagram reply larger than the persona's limit.
    ResponseTooBig,
    /// Datagram rate budget exhausted (used when the persona answers instead of staying silent).
    RateLimited,
    /// Stream record larger than the persona's limit.
    RequestTooLarge,
    /// Stream record length with the reserved high bit set.
    LengthHighBit,
    /// This request type is not served (persona `served`).
    ServiceNotServed,
    /// The principal exists but has no planted key: nothing can be issued for it.
    ClientWithoutKey,
    /// The service exists but has no planted key.
    ServiceWithoutKey,
    /// The service account is disabled.
    ServiceDisabled,
    /// A presented ticket does not verify (foreign, forged or corrupt).
    TicketInvalid,
    /// A presented ticket has expired.
    TicketExpired,
    /// A presented ticket is not a ticket-granting ticket of this realm.
    TicketNotTgt,
    /// The authenticator does not decrypt or does not parse.
    AuthenticatorInvalid,
    /// The authenticator names a different client than the ticket.
    ClientMismatch,
    /// The request-body checksum does not verify.
    ChecksumInvalid,
    /// The request-body checksum type is not supported.
    ChecksumUnsupported,
    /// Renewal refused.
    RenewRefused,
    /// Validation refused.
    ValidateRefused,
    /// Forwarding or proxying refused.
    ForwardRefused,
    /// Service-for-user (S4U2self) refused.
    S4uRefused,
    /// Constrained delegation (S4U2proxy, cname-in-addl-tkt) refused.
    DelegationRefused,
    /// User-to-user (enc-tkt-in-skey) refused.
    UserToUserRefused,
    /// Service in another realm (no cross-realm trust is emulated).
    CrossRealmRefused,
}

impl Outcome {
    /// Every outcome.
    pub const ALL: [Outcome; 41] = [
        Outcome::ClientUnknown,
        Outcome::ServerUnknown,
        Outcome::PreauthRequired,
        Outcome::PreauthFailed,
        Outcome::ClientDisabled,
        Outcome::ClientLocked,
        Outcome::ClientExpired,
        Outcome::PasswordExpired,
        Outcome::ClockSkew,
        Outcome::NeverValid,
        Outcome::WrongRealm,
        Outcome::WrongRealmReferral,
        Outcome::Policy,
        Outcome::BadOption,
        Outcome::EtypeUnsupported,
        Outcome::PadataUnsupported,
        Outcome::Malformed,
        Outcome::BadPvno,
        Outcome::MsgTypeUnsupported,
        Outcome::ResponseTooBig,
        Outcome::RateLimited,
        Outcome::RequestTooLarge,
        Outcome::LengthHighBit,
        Outcome::ServiceNotServed,
        Outcome::ClientWithoutKey,
        Outcome::ServiceWithoutKey,
        Outcome::ServiceDisabled,
        Outcome::TicketInvalid,
        Outcome::TicketExpired,
        Outcome::TicketNotTgt,
        Outcome::AuthenticatorInvalid,
        Outcome::ClientMismatch,
        Outcome::ChecksumInvalid,
        Outcome::ChecksumUnsupported,
        Outcome::RenewRefused,
        Outcome::ValidateRefused,
        Outcome::ForwardRefused,
        Outcome::S4uRefused,
        Outcome::DelegationRefused,
        Outcome::UserToUserRefused,
        Outcome::CrossRealmRefused,
    ];

    /// The serialised name.
    pub fn name(self) -> String {
        serde_json_name(self)
    }
}

fn serde_json_name(o: Outcome) -> String {
    serde_yaml_ng::to_string(&o)
        .map(|s| s.trim().to_owned())
        .unwrap_or_default()
}

/// Complete description of one KDC as served by one decoy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KdcPersona {
    /// The realm and how requests may spell it.
    pub realm: RealmConfig,
    /// Which request types are served at all.
    pub served: Served,
    /// How replies are encoded.
    pub encoding: EncodingConfig,
    /// How requests are decoded.
    pub decoding: DecodingConfig,
    /// Encryption types and selection rules.
    pub encryption: EncryptionConfig,
    /// Name matching, canonicalisation and user-enumeration behaviour.
    pub names: NameConfig,
    /// Clock-skew tolerance, in seconds.
    pub clock_skew_secs: u32,
    /// Authentication-service behaviour.
    pub as_exchange: AsConfig,
    /// Ticket contents.
    pub tickets: TicketConfig,
    /// Ticket-granting-service behaviour.
    pub tgs_exchange: TgsConfig,
    /// Error replies for every outcome.
    pub errors: ErrorTable,
    /// Stream and datagram transport limits.
    pub transport: TransportConfig,
    /// Delays before replies.
    pub pacing: Pacing,
    /// Automatic lockout after failed pre-authentication. Absent: never.
    #[serde(default)]
    pub lockout: Option<Lockout>,
    /// Password-change service (port 464).
    pub kpasswd: KpasswdConfig,
    /// FX-FAST with an armor key (RFC 6113). Absent: FAST requests are captured and answered
    /// with `as_exchange.fast` (or `unsupported_preauth`), and TGS armor is ignored.
    #[serde(default)]
    pub fast: Option<FastConfig>,
    /// Which account states count first.
    #[serde(default)]
    pub accounts: AccountRules,
}

/// How the states of client and service accounts combine.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountRules {
    /// The client's state is answered before the service's (except that an expired service
    /// comes before a disabled or locked client). False: the service's first.
    #[serde(default)]
    pub client_state_first: bool,
    /// Tickets are issued for services whose password has expired.
    #[serde(default)]
    pub expired_password_services: bool,
}

/// How armored (FAST) requests are served.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FastConfig {
    /// PA-DATA inside the armor of every armored error, in order. Exactly one `fx_error` entry
    /// marks where PA-FX-ERROR goes.
    pub error_padata: Vec<PaHint>,
    /// Appended to `error_padata` for `preauth_required` and `preauth_failed`.
    pub preauth_padata: Vec<PaHint>,
    /// Appended to `as_exchange.reply_padata` inside the armor of a successful AS-REP (the
    /// KDC's encrypted challenge is added after it when the client answered one).
    pub reply_padata: Vec<PaHint>,
    /// Mix a fresh strengthen-key into the reply key.
    pub strengthen_key: bool,
    /// Serve armored TGS requests (implicit armor).
    pub tgs: bool,
    /// Outcome when the armor cannot be used (foreign or expired armor ticket, no subkey, bad
    /// request checksum, undecryptable request).
    pub invalid_armor: Outcome,
    /// Outcome for a critical FAST option the façade does not implement.
    pub unsupported_option: Outcome,
    /// Write `preauth_padata` before `error_padata` instead of after it.
    #[serde(default)]
    pub preauth_padata_first: bool,
    /// Write the KDC's encrypted challenge before the reply padata instead of after it.
    #[serde(default)]
    pub challenge_first: bool,
    /// Serve the hide-client-names option (RFC 6113 §5.4.2): the reply and the KRB-ERROR
    /// outside the armor name the anonymous principal. Absent: it is a critical option that
    /// is not implemented (`unsupported_option`).
    #[serde(default)]
    pub hide_client_names: bool,
}

/// Realm configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmConfig {
    /// The realm as written in replies.
    pub name: String,
    /// Other spellings accepted in requests (compared exactly, or ignoring ASCII case when
    /// `case_insensitive`).
    pub accepted: Vec<String>,
    /// Whether realm comparison ignores ASCII case.
    pub case_insensitive: bool,
    /// Client referrals: requests naming `realm` get the `wrong_realm_referral` outcome with
    /// `target` as the error's crealm.
    #[serde(default)]
    pub referrals: Vec<RealmReferral>,
}

/// One client referral.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmReferral {
    /// Realm named in the request.
    pub realm: String,
    /// Realm the client is referred to.
    pub target: String,
}

/// Which request types are served.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Served {
    /// AS-REQ.
    pub as_req: bool,
    /// TGS-REQ.
    pub tgs_req: bool,
    /// Password change (port 464).
    pub kpasswd: bool,
}

/// How the microsecond fields of replies are filled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsecMode {
    /// Always 0.
    Zero,
    /// Random from `Env`.
    Random,
    /// The sub-second part of the `Env` clock.
    Clock,
    /// MIT's: the clock at the first stamp of a second, one more for each further stamp of
    /// that second. One counter per [`DecoyState`](crate::state::DecoyState), shared by every
    /// transport; it also stamps the FAST finished message and the KDC's encrypted challenge.
    ClockCount,
}

/// Encoding choices.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncodingConfig {
    /// Tag octet of every KerberosString written (0x1B GeneralString per RFC 4120).
    pub string_tag: u8,
    /// KerberosTime precision.
    pub time_precision: TimePrecision,
    /// `susec` in KRB-ERROR.
    pub susec: UsecMode,
    /// Application tag of the AS-REP encrypted part: 25 (EncASRepPart) or 26 (EncTGSRepPart).
    pub enc_as_rep_part_tag: u32,
    /// Include the kvno in a ticket's enc-part.
    pub ticket_kvno: bool,
    /// Include the client key's kvno in the AS-REP enc-part.
    pub as_rep_enc_part_kvno: bool,
    /// Include a kvno in the TGS-REP enc-part (it is a session key: real servers omit it).
    pub tgs_rep_enc_part_kvno: bool,
    /// Leave an empty address list of a request out of the ticket and the reply, instead of
    /// writing an empty sequence.
    #[serde(default)]
    pub omit_empty_addresses: bool,
    /// Write a nonce above 2³¹−1 back as the negative number it was sent as (the nonce is a
    /// signed integer to such a server). False: as an unsigned number.
    #[serde(default)]
    pub signed_nonce: bool,
}

/// Decoding limits and tolerances.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecodingConfig {
    /// Structural limits.
    pub limits: DecodeLimits,
    /// Which non-DER forms are accepted.
    pub tolerances: Tolerances,
}

/// Choice between the client's order and the server's order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Preference {
    /// First type in the client's list that qualifies.
    Client,
    /// First type in the persona's `supported` list that the client offered.
    Server,
}

/// How the encryption type of a ticket is chosen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TicketEtypeChoice {
    /// The first of the persona's `supported` types the service has a key for (the client's
    /// list is ignored).
    ServiceStrongest,
    /// The first type of the client's list the service has a key for; falls back to
    /// `service_strongest`.
    ClientPreference,
}

/// Encryption types.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptionConfig {
    /// Supported types, in server preference order. Ticket-granting keys are generated per
    /// decoy for each of them.
    pub supported: Vec<Etype>,
    /// Choice of the AS-REP enc-part type (among types the client offered and the client
    /// principal has).
    pub reply_etype: Preference,
    /// Choice of the session key type.
    pub session_etype: Preference,
    /// Choice of the ticket type.
    pub ticket_etype: TicketEtypeChoice,
    /// Types the ticket-granting service has keys for: ticket-granting tickets and their
    /// session keys use these. Absent: every supported type.
    #[serde(default)]
    pub tgs_etypes: Option<Vec<Etype>>,
    /// Types permitted as a session key, whatever keys the service has. Absent: the supported
    /// types.
    #[serde(default)]
    pub session_etypes: Option<Vec<Etype>>,
    /// Types every service is taken to accept as a session key even without a key of that type.
    #[serde(default)]
    pub session_assumed: Vec<Etype>,
}

/// How an AS-REQ for an unknown client name is answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnknownClient {
    /// `client_unknown`: the name can be told apart from existing ones.
    Distinguishable,
    /// As if the name existed and required pre-authentication (hints from `phantom`), and
    /// `preauth_failed` for any pre-authentication.
    Indistinguishable,
}

/// The client name written in replies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplyName {
    /// Exactly as requested.
    AsRequested,
    /// The directory's canonical name.
    Canonical,
    /// Canonical when the request set the canonicalize option, as requested otherwise.
    CanonicalIfRequested,
}

/// Name handling.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NameConfig {
    /// Principal names compared ignoring ASCII case.
    pub case_insensitive: bool,
    /// Accept NT-ENTERPRISE names (`user@suffix`, name-type 10) whose suffix is an accepted
    /// realm spelling.
    pub enterprise_names: bool,
    /// Without `enterprise_names`, look an NT-ENTERPRISE name up like any other, by its
    /// components: the name-type changes nothing.
    #[serde(default)]
    pub ignore_name_type: bool,
    /// Resolve a service name by its account name as well as by its SPNs.
    pub service_by_account_name: bool,
    /// Unknown client behaviour.
    pub unknown_client: UnknownClient,
    /// Hint material for unknown clients in indistinguishable mode.
    pub phantom: Phantom,
    /// Client name in replies.
    pub reply_cname: ReplyName,
    /// name-type of the ticket-granting service name in tickets this KDC issues.
    pub krbtgt_name_type: i32,
    /// Name the ticket-granting service of an AS-REP and its ticket as the request did
    /// (name-type and spelling), instead of with `krbtgt_name_type`.
    #[serde(default)]
    pub tgt_sname_as_requested: bool,
    /// With `tgt_sname_as_requested`: an AS-REQ with the canonicalize option gets the
    /// `krbtgt_name_type` name all the same.
    #[serde(default)]
    pub tgt_sname_canonical_if_requested: bool,
    /// Issue tickets for `krbtgt/<other realm>` when the directory holds it (a trust), like for
    /// any service; otherwise `cross_realm_refused`.
    #[serde(default)]
    pub issue_trust_tickets: bool,
}

/// Hint material for a name that does not exist (indistinguishable mode).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Phantom {
    /// Types the phantom claims to have keys for.
    pub etypes: Vec<Etype>,
    /// String-to-key iterations it claims for AES types. Absent: each type's default.
    #[serde(default)]
    pub iterations: Option<u32>,
}

/// When account state (disabled, locked, expired) is revealed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StateCheck {
    /// Before pre-authentication: any request for the name reveals the state.
    BeforePreauth,
    /// Only after correct pre-authentication; wrong or missing pre-authentication gets the
    /// usual answers.
    AfterPreauth,
}

/// When an AS-REQ whose client has no key of any requested type is refused.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoClientKey {
    /// At once, with `etype_unsupported`.
    #[default]
    Refuse,
    /// Only once a session key type has been found and pre-authentication (when required) has
    /// passed: the client is first asked to pre-authenticate, with no encryption hint. The
    /// refusal is the `as_no_client_key` case.
    AfterPreauth,
}

/// Authentication service.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AsConfig {
    /// When account state is revealed.
    pub state_check: StateCheck,
    /// Answer when the request carries only pre-authentication types the façade does not
    /// implement (PKINIT, FAST, encrypted challenge…).
    pub unsupported_preauth: Outcome,
    /// Answer to a request armored with FAST (PA-FX-FAST) and no encrypted timestamp.
    /// Absent: `unsupported_preauth`.
    #[serde(default)]
    pub fast: Option<Outcome>,
    /// Answer to a PKINIT request (PA-PK-AS-REQ, either form) and no encrypted timestamp.
    /// Absent: `unsupported_preauth`. The certificate is captured either way.
    #[serde(default)]
    pub pkinit: Option<Outcome>,
    /// Whether an AS-REQ may obtain a ticket for a service other than the ticket-granting
    /// service (refused with `policy` otherwise). `kadmin/changepw` is exempt when kpasswd
    /// is served: password-change clients get that ticket from the AS.
    pub service_tickets: bool,
    /// PA-DATA of the AS-REP, in order.
    pub reply_padata: Vec<PaHint>,
    /// encrypted-pa-data of the AS-REP enc-part. Absent: field omitted.
    #[serde(default)]
    pub encrypted_pa_data: Option<Vec<PaHint>>,
    /// Write `encrypted_pa_data` only when the request asked for the request checksum
    /// (PA-REQ-ENC-PA-REP). False: whenever it is configured.
    #[serde(default)]
    pub encrypted_pa_data_on_request: bool,
    /// When a client without a key of a requested type is refused.
    #[serde(default)]
    pub no_client_key: NoClientKey,
    /// KDC option bit numbers that only a TGS-REQ may set: an AS-REQ with one is refused
    /// (case `as_invalid_options`) before the account states are judged.
    #[serde(default)]
    pub invalid_options: Vec<u32>,
    /// Refuse request-anonymous for any client name but `WELLKNOWN/ANONYMOUS` (case
    /// `as_anonymous_name`).
    #[serde(default)]
    pub anonymous_needs_anonymous_name: bool,
    /// Refuse the postdated option only once pre-authentication has passed, and not at once.
    #[serde(default)]
    pub postdate_after_preauth: bool,
    /// How many PA-ENC-TIMESTAMPs (or encrypted challenges) of one request are tried until
    /// one succeeds; the last tried one's error counts. Absent: 1 (the first).
    #[serde(default)]
    pub preauth_attempts: Option<u16>,
    /// Most of the timestamps of one request reported as credentials, one event each; the one
    /// that verifies is always reported, and an anomaly counts the others. Absent: 64.
    #[serde(default)]
    pub max_reported_preauth: Option<u16>,
    /// Answer to PA-ENCRYPTED-CHALLENGE outside FAST and no encrypted timestamp. Absent:
    /// `unsupported_preauth`.
    #[serde(default)]
    pub challenge_without_fast: Option<Outcome>,
}

/// One flag rule set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlagRules {
    /// Flag bit numbers always set.
    pub always: Vec<u32>,
    /// Flag bit numbers set when the request asked for them (forwardable 1, proxiable 3,
    /// renewable 8…).
    pub on_request: Vec<u32>,
    /// Flag bit numbers set when the client pre-authenticated (pre-authent 10).
    pub on_preauth: Vec<u32>,
    /// Flag bit numbers set when the request had canonicalize and the name was canonicalised.
    pub on_canonicalize: Vec<u32>,
}

/// What `lr-value` holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LastReqValue {
    /// The authentication time.
    Now,
    /// A fixed Unix time.
    Fixed(i64),
}

/// One last-req entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LastReq {
    /// lr-type.
    pub lr_type: i32,
    /// lr-value.
    pub value: LastReqValue,
}

/// key-expiration in the reply's encrypted part.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyExpiration {
    /// Omitted.
    Omit,
    /// A fixed Unix time.
    Fixed(i64),
    /// Authentication time plus a number of seconds.
    AfterSecs(u32),
}

/// One authorization-data element copied verbatim into tickets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthDataBlob {
    /// ad-type.
    pub ad_type: i32,
    /// ad-data, hex.
    pub hex: String,
}

/// How renewable-ok and renew-till are treated.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RenewPolicy {
    /// renewable-ok counts as renewable; renew-till (the request's rtime, else till) is never
    /// before the end time.
    #[default]
    AtLeastEndtime,
    /// renewable: renew-till is the request's rtime (absent or zero: the longest allowed), even
    /// before the end time. renewable-ok alone takes effect only when till is after the end
    /// time, and renew-till is then till.
    AsRequested,
}

/// Ticket contents.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TicketConfig {
    /// Lifetime of ticket-granting tickets, seconds.
    pub tgt_lifetime_secs: u32,
    /// Lifetime of service tickets, seconds.
    pub service_lifetime_secs: u32,
    /// Longest renewable life, seconds (0: tickets are never renewable).
    pub max_renew_secs: u32,
    /// Flags of ticket-granting tickets issued by the AS.
    pub tgt_flags: FlagRules,
    /// Flags of service tickets.
    pub service_flags: FlagRules,
    /// Include starttime in tickets and replies.
    pub starttime: bool,
    /// Copy the request's addresses into tickets and replies.
    pub caddr: bool,
    /// Authorization data copied verbatim into tickets. Empty: the field is omitted. The
    /// façade never builds a privilege certificate of its own.
    pub authorization_data: Vec<AuthDataBlob>,
    /// Transited encoding: tr-type.
    pub transited_type: i32,
    /// Transited encoding: contents, hex.
    pub transited_hex: String,
    /// last-req entries.
    pub last_req: Vec<LastReq>,
    /// key-expiration.
    pub key_expiration: KeyExpiration,
    /// A PAC built from this section and the directory, signed with the decoy's keys.
    /// Absent: no PAC (only `authorization_data`).
    #[serde(default)]
    pub pac: Option<PacConfig>,
    /// Flags of ticket-granting tickets issued by the TGS. Absent: `tgt_flags`.
    #[serde(default)]
    pub tgs_tgt_flags: Option<FlagRules>,
    /// Flags of service tickets issued by the TGS. Absent: `service_flags`.
    #[serde(default)]
    pub tgs_service_flags: Option<FlagRules>,
    /// With `starttime` off, still write starttime when it is later than authtime.
    #[serde(default)]
    pub starttime_if_later: bool,
    /// Renewable life rules.
    #[serde(default)]
    pub renew_policy: RenewPolicy,
    /// Issue a ticket whose requested end time is already past (with that end time) instead of
    /// answering `never_valid`.
    #[serde(default)]
    pub past_endtime: bool,
    /// Read the times of requests and their timestamps as 32-bit values that wrap, as MIT
    /// does: 0 means no limit, clock skew is measured modulo 2^32 seconds, and a time one
    /// second before 1970 makes the request undecodable.
    #[serde(default)]
    pub time32: bool,
    /// Services (`name/instance`) with a shorter longest ticket life than the others,
    /// seconds.
    #[serde(default)]
    pub service_max_life: BTreeMap<String, u32>,
    /// The entry of `service_max_life` for the client's own name also bounds the tickets it
    /// obtains from the AS.
    #[serde(default)]
    pub client_max_life: bool,
}

/// One buffer of a built PAC, in emission order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PacBuffer {
    /// `KERB_VALIDATION_INFO` (type 1), from the directory's `pac` identity.
    LogonInfo,
    /// `PAC_CLIENT_INFO` (type 10).
    ClientInfo,
    /// `UPN_DNS_INFO` (type 12), with the SAM name and SID when `upn_dns_flags` has 0x2.
    UpnDnsInfo,
    /// `PAC_ATTRIBUTES_INFO` (type 17): whether the client asked for the PAC.
    Attributes,
    /// `PAC_REQUESTOR` (type 18): the account SID.
    Requestor,
    /// Server signature (type 6), keyed with the ticket's key.
    ServerChecksum,
    /// KDC signature (type 7), keyed with the decoy's ticket-granting key.
    KdcChecksum,
    /// Ticket signature (type 16) over the ticket without its PAC, keyed with the decoy's
    /// ticket-granting key. Written in service tickets only (not for `krbtgt` or
    /// `kadmin/changepw`).
    TicketChecksum,
    /// Full PAC signature (type 19), keyed with the decoy's ticket-granting key. Written in
    /// service tickets only.
    FullChecksum,
    /// Any buffer, verbatim (for example captured claims).
    Raw {
        /// ulType.
        ul_type: u32,
        /// Contents, hex.
        hex: String,
    },
}

/// Fixed `KERB_VALIDATION_INFO` values that are not per account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PacLogonConfig {
    /// `UserFlags` (`LOGON_EXTRA_SIDS` is added when extra SIDs are present).
    pub user_flags: u32,
    /// Attributes of every group membership.
    pub group_attributes: u32,
    /// Attributes of every extra SID.
    pub extra_sid_attributes: u32,
    /// `LogoffTime` and `KickOffTime`, as FILETIME values.
    pub logoff_time: u64,
    pub kickoff_time: u64,
    /// `PasswordMustChange`, as a FILETIME value.
    pub password_must_change: u64,
    /// `PasswordCanChange` = `PasswordLastSet` plus this many seconds (absent: zero).
    #[serde(default)]
    pub password_can_change_after_secs: Option<u64>,
}

/// How tickets carry a PAC.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PacConfig {
    /// Put a PAC in ticket-granting tickets.
    pub in_tgt: bool,
    /// Put a PAC in service tickets (from the AS, or from the TGS when the TGT had one).
    pub in_service_tickets: bool,
    /// A PA-PAC-REQUEST with `include-pac` false suppresses the PAC.
    pub honour_pac_request: bool,
    /// PACTYPE `Version`.
    pub version: u32,
    /// Buffers, in order.
    pub buffers: Vec<PacBuffer>,
    /// The account domain SID (`S-1-5-21-…`).
    pub domain_sid: String,
    /// `LogonDomainName` (NetBIOS).
    pub logon_domain_name: String,
    /// `LogonServer`.
    pub logon_server: String,
    /// The DNS domain name of `UPN_DNS_INFO`.
    pub dns_domain_name: String,
    /// `UPN_DNS_INFO` flags.
    pub upn_dns_flags: u32,
    /// Fixed logon values.
    pub logon: PacLogonConfig,
}

/// Allow or refuse an option.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Allow {
    /// Honour it.
    Allow,
    /// Refuse with the option's outcome.
    Refuse,
}

/// Ticket-granting service.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TgsConfig {
    /// Renewal of renewable tickets this decoy issued.
    pub renew: Allow,
    /// Forwarded and proxy ticket-granting tickets.
    pub forward: Allow,
    /// Refuse TGS requests whose authenticator carries no checksum.
    pub require_checksum: bool,
    /// Accept a request-body checksum of a type the façade cannot verify.
    pub accept_unverifiable_checksum: bool,
    /// PA-DATA of the TGS-REP, in order (empty: omitted).
    pub reply_padata: Vec<PaHint>,
    /// encrypted-pa-data of the TGS-REP enc-part. Absent: omitted.
    #[serde(default)]
    pub encrypted_pa_data: Option<Vec<PaHint>>,
    /// Cross-realm referrals: requests for hosts of `domain` (with the canonicalize option), or
    /// for `krbtgt/<realm>`, get a referral ticket for `realm`, encrypted with the planted key
    /// of the directory principal `krbtgt/<realm>`.
    #[serde(default)]
    pub referrals: Vec<ServiceReferral>,
    /// Flag bit numbers added to the flags copied into a renewed ticket.
    #[serde(default)]
    pub renew_flags: Vec<u32>,
    /// Forwarded, proxy and renew requests must name the server of the presented ticket (case
    /// `tgs_server_mismatch`), and proxy never applies to a ticket-granting ticket (case
    /// `tgs_proxy_tgt`). Such a request is judged in this order: the server asked for is
    /// looked up, the S4U faults are found, then the ticket's flags, the server's name and
    /// the proxy of a ticket-granting ticket.
    #[serde(default)]
    pub option_server_rules: bool,
    /// Services (`name/instance`) that no ticket-granting ticket can obtain (case
    /// `tgs_initial_only`).
    #[serde(default)]
    pub initial_only: Vec<String>,
    /// Decrypt a presented ticket that is not a ticket-granting ticket with the service's
    /// planted key, so that the `ticket_not_tgt` answer names its client.
    #[serde(default)]
    pub name_client_of_service_tickets: bool,
    /// Refuse a ticket-granting ticket obtained without pre-authentication for a server that
    /// requires it (case `tgs_no_preauth`), the ticket-granting service included.
    #[serde(default)]
    pub require_preauth: bool,
    /// Checksum types verified besides RSA-MD5 and the session key's own: 2 (RSA-MD4), 14
    /// (SHA-1), -138 (HMAC-MD5).
    #[serde(default)]
    pub extra_checksums: Vec<i32>,
    /// Keyed checksum types that need another kind of key: one that is not the session key's
    /// type is answered as case `tgs_checksum_key_mismatch`.
    #[serde(default)]
    pub other_key_checksums: Vec<i32>,
    /// Ignore additional-tickets no option asks for, instead of refusing the request.
    #[serde(default)]
    pub ignore_unasked_tickets: bool,
    /// Renew service tickets this decoy issued, not only ticket-granting tickets.
    #[serde(default)]
    pub renew_service_tickets: bool,
    /// Forwarded and proxy requests naming the server of a presented service ticket are
    /// served with that service's key, like a renewal with `renew_service_tickets`.
    #[serde(default)]
    pub forward_service_tickets: bool,
    /// Flag bit numbers copied from the presented ticket into a new one, whatever the request
    /// asks (forwarded 2, proxy 4, hw-authent 11).
    #[serde(default)]
    pub copied_flags: Vec<u32>,
    /// A renewal copies the presented ticket: its server name and its flags (the forwarded
    /// and proxy options of the request add none).
    #[serde(default)]
    pub renew_copies_ticket: bool,
    /// A ticket whose address list holds one NetBIOS address is not bound to any address
    /// (case `tgs_bad_address`).
    #[serde(default)]
    pub lone_netbios_unbound: bool,
    /// A renewed ticket is renewable only when the renewal asked for it (with the request's
    /// renew-till rules), not because the renewed ticket was.
    #[serde(default)]
    pub renewable_only_on_request: bool,
    /// Write caddr into the reply only for forwarded and proxy requests; the ticket keeps the
    /// presented ticket's addresses either way.
    #[serde(default)]
    pub reply_addresses_only_when_changed: bool,
    /// A ticket whose end time has passed, but by less than the clock skew, is still answered
    /// with tickets that end when it does. Without this such a request is `NEVER_VALID`.
    #[serde(default)]
    pub issue_from_ended_ticket: bool,
    /// Copy the request's enc-authorization-data and the presented ticket's authorization data
    /// into the new ticket. Absent: request authorization data is ignored.
    #[serde(default)]
    pub authorization_data: Option<TgsAuthData>,
    /// encrypted-pa-data that answers the request's PA-DATA, each hint only when the request
    /// carried what it answers (`req_enc_pa_rep`: PA-REQ-ENC-PA-REP; `empty`: the same;
    /// `pac_options`: PA-PAC-OPTIONS). Written after `encrypted_pa_data`.
    #[serde(default)]
    pub encrypted_pa_data_on_request: Vec<PaHint>,
}

/// Which authorization data the TGS copies.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TgsAuthData {
    /// ad-types dropped, also inside AD-IF-RELEVANT (which then goes as a whole).
    #[serde(default)]
    pub drop_types: Vec<i32>,
    /// ad-types that make the request fail (case `tgs_auth_data_refused`).
    #[serde(default)]
    pub refuse_types: Vec<i32>,
}

/// One trusted realm the KDC refers clients to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceReferral {
    /// DNS domain whose hosts belong to the realm (matched ignoring ASCII case, on label
    /// boundaries).
    pub domain: String,
    /// The trusted realm.
    pub realm: String,
}

/// Fields of KRB-ERROR that are present or not.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorLayout {
    /// Echo ctime/cusec from the request's timestamp (pre-authentication or authenticator)
    /// when one was decrypted.
    pub echo_ctime: bool,
    /// Include crealm.
    pub crealm: bool,
    /// Include cname (when the request had one).
    pub cname: bool,
    /// sname: from the request (`request`), or always the ticket-granting service (`krbtgt`).
    pub sname: SnameSource,
    /// realm: the persona's canonical name or the request's spelling.
    pub realm: RealmSource,
}

/// Source of the KRB-ERROR sname.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnameSource {
    /// The request's sname (the ticket-granting service when absent).
    Request,
    /// Always the ticket-granting service.
    Krbtgt,
}

/// Source of a realm written in a reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RealmSource {
    /// The persona's canonical realm.
    Canonical,
    /// The request's spelling.
    Request,
}

/// What happens instead of, or along with, an error.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorAction {
    /// Send the KRB-ERROR.
    #[default]
    Reply,
    /// Send nothing (stream: keep reading).
    Silence,
    /// Send nothing and close the stream.
    Close,
    /// Send the KRB-ERROR, then close the stream.
    ReplyClose,
}

/// The error answer of one outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorSpec {
    /// error-code.
    pub code: i32,
    /// e-text. Absent: omitted.
    #[serde(default)]
    pub text: Option<String>,
    /// e-data. Absent: omitted.
    #[serde(default)]
    pub e_data: EData,
    /// Reply, silence or close.
    #[serde(default)]
    pub action: ErrorAction,
    /// Field layout for this outcome. Absent: the table's layout.
    #[serde(default)]
    pub layout: Option<ErrorLayout>,
}

/// The error table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorTable {
    /// Default KRB-ERROR field layout.
    pub layout: ErrorLayout,
    /// Every [`Outcome`] mapped to its answer.
    pub outcomes: BTreeMap<Outcome, ErrorSpec>,
    /// Answers that replace those of `outcomes` for TGS-REQs.
    #[serde(default)]
    pub tgs: BTreeMap<Outcome, ErrorSpec>,
    /// Answers for conditions a product tells apart within one outcome. They win over `tgs`
    /// and `outcomes`; telemetry reports the outcome.
    #[serde(default)]
    pub cases: BTreeMap<ErrorCase, ErrorSpec>,
}

/// A condition that shares an [`Outcome`] with others but that a product may answer in its own
/// way ([`ErrorTable::cases`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCase {
    /// AS-REQ without cname (`malformed`).
    AsMissingCname,
    /// AS-REQ without sname (`malformed`).
    AsMissingSname,
    /// AS-REQ whose msg-type does not match its application tag, when the decoder tolerates it.
    /// Without this entry such a request is served.
    AsMsgType,
    /// The client has no key of a requested type, with `no_client_key: after_preauth`
    /// (`etype_unsupported`).
    AsNoClientKey,
    /// TGS-REQ whose msg-type does not match its application tag, when tolerated.
    TgsMsgType,
    /// TGS-REQ body names another realm (`cross_realm_refused`).
    TgsWrongRealm,
    /// TGS-REQ without PA-TGS-REQ (`malformed`).
    TgsNoApReq,
    /// PA-TGS-REQ that is not an AP-REQ (`malformed`).
    TgsBadApReq,
    /// Authenticator without a checksum (`checksum_invalid`).
    TgsChecksumMissing,
    /// Checksum of the wrong length for its type (`checksum_invalid`).
    TgsChecksumLength,
    /// Forwarded ticket asked with a ticket that is not forwardable (`forward_refused`).
    TgsNotForwardable,
    /// Proxy ticket asked with a ticket that is not proxiable (`forward_refused`).
    TgsNotProxiable,
    /// Proxy asked for a ticket-granting ticket (`forward_refused`).
    TgsProxyTgt,
    /// Forwarded, proxy or renew naming another server than the presented ticket's
    /// (`bad_option`).
    TgsServerMismatch,
    /// A service that only the AS issues tickets for (`policy`).
    TgsInitialOnly,
    /// AS-REQ with one of `as_exchange.invalid_options` (`bad_option`).
    AsInvalidOptions,
    /// AS-REQ with request-anonymous for another name than the anonymous principal, with
    /// `as_exchange.anonymous_needs_anonymous_name` (`bad_option`).
    AsAnonymousName,
    /// PA-FX-FAST that is not an armored request (`malformed`). Without this entry it is
    /// answered as `malformed`.
    FastUnreadable,
    /// The presented ticket-granting ticket was obtained without pre-authentication and the
    /// server requires it, with `tgs_exchange.require_preauth` (`policy`).
    TgsNoPreauth,
    /// The service account has expired (`service_disabled`). Without this entry an expired
    /// service is answered like a disabled one.
    ServiceExpired,
    /// PA-TGS-REQ whose ap-options ask for user-to-user or mutual authentication (`policy`).
    TgsApOptions,
    /// AP-REQ or ticket of another protocol version (`bad_pvno`).
    TgsBadVersion,
    /// A presented ticket naming a server this realm does not hold (`ticket_invalid`).
    TgsTicketUnknownServer,
    /// A ticket-granting ticket with a key version this decoy does not have
    /// (`ticket_invalid`).
    TgsTicketKvno,
    /// A ticket-granting ticket claiming another encryption type than the one this decoy
    /// seals them with (`ticket_invalid`).
    TgsTicketEtype,
    /// A ticket bound to addresses other than the sender's (`ticket_invalid`).
    TgsBadAddress,
    /// Request authorization data that does not decrypt or decode, with
    /// `tgs_exchange.authorization_data` (`ticket_invalid`).
    TgsAuthDataUndecryptable,
    /// Authorization data of one of `tgs_exchange.authorization_data.refuse_types`
    /// (`policy`).
    TgsAuthDataRefused,
    /// disable-transited-check asked for (`policy`).
    TgsTransitCheckDisabled,
    /// allow-postdate asked with a ticket that may not be postdated (`bad_option`).
    TgsAllowPostdate,
    /// enc-tkt-in-skey or cname-in-addl-tkt without a second ticket (`bad_option`).
    TgsNoSecondTicket,
    /// A checksum of one of `tgs_exchange.other_key_checksums` that is not the session key's
    /// type (`checksum_invalid`).
    TgsChecksumKeyMismatch,
    /// cname-in-addl-tkt without a second ticket, when it is answered apart from
    /// `tgs_no_second_ticket` (`delegation_refused`).
    TgsCnameNoTicket,
    /// PA-FOR-USER that does not decode (`s4u_refused`). Without this entry it is answered
    /// as a readable one.
    TgsForUserUndecodable,
    /// PA-S4U-X509-USER that does not decode (`s4u_refused`). Without this entry it is
    /// answered as a readable one.
    TgsX509UserUndecodable,
    /// PA-PAC-OPTIONS of a TGS-REQ that does not decode (`malformed`). Without this entry it
    /// is left unanswered.
    TgsPacOptionsUndecodable,
    /// The same in an AS-REQ (`malformed`). Without this entry it is left unanswered.
    AsPacOptionsUndecodable,
    /// A ticket of the ticket-granting service of another realm, sealed with a key this decoy
    /// holds, presented for a ticket of this one (`ticket_not_tgt`).
    TgsServerInstance,
    /// FAST armor of another type than an AP-REQ (`fast.invalid_armor`, as are the other
    /// `fast_*` cases below unless noted).
    FastArmorType,
    /// A FAST request with neither armor nor a TGS subkey.
    FastArmorMissing,
    /// AP-REQ armor in a TGS-REQ whose authenticator has a subkey.
    FastArmorWithTgs,
    /// Armor that is not an AP-REQ.
    FastArmorUnreadable,
    /// Armor AP-REQ of another protocol version.
    FastArmorVersion,
    /// Armor ticket naming a server this realm does not hold.
    FastArmorUnknownServer,
    /// Armor ticket of a key version this decoy does not have.
    FastArmorKvno,
    /// Armor ticket of an encryption type the server's keys do not have.
    FastArmorEtype,
    /// Armor ticket or authenticator that does not decrypt or decode.
    FastArmorTicket,
    /// Armor authenticator naming another client than the ticket.
    FastArmorClient,
    /// Expired armor ticket.
    FastArmorExpired,
    /// Armor authenticator outside the clock skew.
    FastArmorSkew,
    /// Armor ticket for another server than the ticket-granting service.
    FastArmorNotTgt,
    /// Armor authenticator without a subkey.
    FastArmorNoSubkey,
    /// Armored request that does not decrypt with the armor key.
    FastRequestUndecryptable,
    /// Armored request labelled with another encryption type than the armor key's. Without
    /// this entry it is answered as `fast_request_undecryptable`.
    FastRequestEtype,
    /// Armored request that decrypts to something else than a KrbFastReq.
    FastRequestUndecodable,
    /// Request checksum that does not verify.
    FastChecksum,
    /// Request checksum of a type or length the armor key cannot be checked against.
    FastChecksumType,
    /// Request checksum of an unkeyed type that matches.
    FastChecksumUnkeyed,
    /// A critical FAST option that is not implemented (`fast.unsupported_option`).
    FastCriticalOption,
}

/// e-data of a KRB-ERROR.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum EData {
    /// No e-data.
    #[default]
    None,
    /// METHOD-DATA built from hints, in order.
    MethodData {
        /// The PA-DATA entries.
        entries: Vec<PaHint>,
    },
    /// TYPED-DATA.
    TypedData {
        /// The entries.
        entries: Vec<TypedHint>,
    },
    /// Arbitrary DER from a template (for example a vendor's extended error structure).
    Der {
        /// The template.
        value: DerTemplate,
    },
    /// Raw octets, hex.
    Raw {
        /// The octets.
        hex: String,
    },
}

/// One TYPED-DATA element.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypedHint {
    /// data-type.
    pub data_type: i32,
    /// data-value, hex. Absent: omitted.
    #[serde(default)]
    pub hex: Option<String>,
}

/// Which encryption types a hint lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HintEtypes {
    /// The principal's types the client also offered, in the persona's order.
    ServerOrder,
    /// The principal's types the client also offered, in the client's order.
    ClientOrder,
    /// All the principal's types, in the persona's order, whatever the client offered.
    AllServerOrder,
    /// Only the type chosen for the reply (AS-REP padata).
    Reply,
}

/// Presence of an optional hint field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Presence {
    /// Always included (where the type has one).
    Always,
    /// Never included.
    Never,
    /// Included only when different from the type's default (salt: the realm-and-name
    /// default salt; s2kparams: the default iteration count).
    NonDefault,
    /// As `always`, and also for types whose string-to-key ignores the salt (such as RC4).
    AllTypes,
}

/// One PA-DATA entry the façade writes (in an error's METHOD-DATA or in a reply).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PaHint {
    /// ETYPE-INFO2 for the principal.
    EtypeInfo2 {
        /// padata-type.
        pa_type: i32,
        /// Which types.
        etypes: HintEtypes,
        /// Salt presence (types without salt never get one).
        salt: Presence,
        /// s2kparams presence (types without parameters never get one).
        s2kparams: Presence,
        /// Skip the whole entry when no type qualifies.
        #[serde(default)]
        omit_if_empty: bool,
    },
    /// ETYPE-INFO for the principal.
    EtypeInfo {
        /// padata-type.
        pa_type: i32,
        /// Which types.
        etypes: HintEtypes,
        /// Salt presence.
        salt: Presence,
        /// Skip the whole entry when no type qualifies.
        #[serde(default)]
        omit_if_empty: bool,
    },
    /// PA-PAC-OPTIONS answering the request's: its flags masked with `mask`. Nothing when the
    /// request had none or nothing is left.
    PacOptions {
        /// padata-type.
        pa_type: i32,
        /// The option bits this KDC answers.
        mask: u32,
    },
    /// The principal's salt as raw octets (PA-PW-SALT).
    PwSalt {
        /// padata-type.
        pa_type: i32,
    },
    /// An empty padata-value.
    Empty {
        /// padata-type.
        pa_type: i32,
    },
    /// An empty padata-value, written only when the principal has a key of a requested type.
    EmptyIfKey {
        /// padata-type.
        pa_type: i32,
    },
    /// Where an armored error carries PA-FX-ERROR (only in `fast.error_padata`).
    FxError {
        /// padata-type.
        pa_type: i32,
    },
    /// The checksum of the AS-REQ with the reply key (RFC 6806 §11), written when the client
    /// sent this padata type; the ticket then carries the enc-pa-rep flag (only in
    /// `as_exchange.encrypted_pa_data`). Clients use it to learn that FAST is available.
    ReqEncPaRep {
        /// padata-type.
        pa_type: i32,
    },
    /// A fixed padata-value, hex.
    Raw {
        /// padata-type.
        pa_type: i32,
        /// The value.
        hex: String,
    },
    /// A padata-value from a DER template.
    Der {
        /// padata-type.
        pa_type: i32,
        /// The value.
        value: DerTemplate,
    },
}

/// A small DER description, for vendor structures the persona must reproduce.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case", deny_unknown_fields)]
pub enum DerTemplate {
    /// INTEGER.
    Int {
        /// Value.
        v: i64,
    },
    /// BOOLEAN.
    Bool {
        /// Value.
        v: bool,
    },
    /// OCTET STRING, hex.
    Octets {
        /// Value.
        hex: String,
    },
    /// A string with a universal tag octet.
    Str {
        /// Tag octet.
        tag: u8,
        /// Text.
        text: String,
    },
    /// SEQUENCE of items.
    Seq {
        /// Items in order.
        items: Vec<DerTemplate>,
    },
    /// EXPLICIT context tag `[n]`.
    Ctx {
        /// Tag number.
        n: u32,
        /// Content.
        inner: Box<DerTemplate>,
    },
    /// OCTET STRING containing the encoding of `inner`.
    Wrap {
        /// Content.
        inner: Box<DerTemplate>,
    },
    /// Raw octets inserted verbatim, hex.
    Raw {
        /// Octets.
        hex: String,
    },
}

impl DerTemplate {
    /// Encodes the template. Hex was checked by [`KdcPersona::validate`]; invalid hex
    /// encodes as nothing.
    pub fn encode(&self) -> Vec<u8> {
        use crate::der;
        match self {
            Self::Int { v } => der::integer(*v),
            Self::Bool { v } => der::boolean(*v),
            Self::Octets { hex } => der::octet_string(&hex::decode(hex).unwrap_or_default()),
            Self::Str { tag, text } => der::string(*tag, text.as_bytes()),
            Self::Seq { items } => der::sequence_of(items.iter().map(DerTemplate::encode)),
            Self::Ctx { n, inner } => der::tlv(der::Tag::context(*n), &inner.encode()),
            Self::Wrap { inner } => der::octet_string(&inner.encode()),
            Self::Raw { hex } => hex::decode(hex).unwrap_or_default(),
        }
    }

    fn check(&self, path: &str, depth: u32) -> Result<(), PersonaError> {
        if depth > 8 {
            return Err(perr(path, "template nested deeper than 8"));
        }
        match self {
            Self::Octets { hex } | Self::Raw { hex } => check_hex(path, hex, 4096),
            Self::Str { tag, text } => {
                check_string_tag(path, *tag)?;
                if text.len() > 1024 {
                    return Err(perr(path, "string longer than 1024"));
                }
                Ok(())
            }
            Self::Seq { items } => {
                if items.len() > 32 {
                    return Err(perr(path, "more than 32 items"));
                }
                for (i, it) in items.iter().enumerate() {
                    it.check(&format!("{path}.items[{i}]"), depth + 1)?;
                }
                Ok(())
            }
            Self::Ctx { n, inner } => {
                if *n > 30 {
                    return Err(perr(path, "context tag above 30"));
                }
                inner.check(&format!("{path}.inner"), depth + 1)
            }
            Self::Wrap { inner } => inner.check(&format!("{path}.inner"), depth + 1),
            Self::Int { .. } | Self::Bool { .. } => Ok(()),
        }
    }
}

/// Stream and datagram transports.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransportConfig {
    /// Stream (TCP) transport.
    pub stream: StreamConfig,
    /// Datagram (UDP) transport.
    pub datagram: DatagramConfig,
    /// Replay of replies to repeated requests. Absent: every request is processed anew.
    #[serde(default)]
    pub lookaside: Option<Lookaside>,
}

/// Stream transport.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamConfig {
    /// Largest record accepted (larger: `request_too_large`).
    pub max_request_bytes: u32,
    /// Idle time before the connection is closed, milliseconds.
    pub idle_timeout_ms: u64,
    /// Longest connection, milliseconds.
    pub max_session_ms: u64,
    /// Most requests on one connection (then the connection is closed).
    pub max_requests: u32,
    /// Close the connection after each reply.
    pub close_after_reply: bool,
    /// What a record of length zero gets.
    #[serde(default)]
    pub empty_record: EmptyRecord,
    /// How the server ends a connection.
    #[serde(default)]
    pub close: CloseStyle,
}

/// How a stream connection is ended.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloseStyle {
    /// Shut the sending side down, then close.
    #[default]
    Shutdown,
    /// Close at once (the stream is dropped): with input the server never read, the client
    /// gets a reset instead of an orderly end.
    Plain,
}

/// What a stream record of length zero gets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmptyRecord {
    /// The `malformed` answer.
    #[default]
    Malformed,
    /// Nothing: the next record is read.
    Ignore,
    /// Nothing, and the connection is closed as soon as another octet arrives.
    CloseOnNextOctet,
}

/// A replay cache: a KDC request repeated octet for octet gets the same reply octet for octet,
/// over either transport.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lookaside {
    /// How long a reply is kept, seconds.
    pub ttl_secs: u32,
    /// Most replies kept (the oldest are forgotten).
    pub max_entries: usize,
    /// Most reply octets kept in total.
    pub max_bytes: usize,
}

/// Datagram transport.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatagramConfig {
    /// Largest datagram processed (larger: dropped silently and reported).
    pub max_request_bytes: usize,
    /// Largest reply; a larger reply is replaced by the `response_too_big` outcome.
    pub max_reply_bytes: usize,
    /// Most reply octets per request octet, in percent (amplification bound). Absent: only
    /// `max_reply_bytes` applies. A reply that would exceed it is replaced by the
    /// `response_too_big` outcome, or dropped if that too would exceed it.
    #[serde(default)]
    pub max_amplification_percent: Option<u32>,
    /// Rate budgets.
    pub rate: RateConfig,
}

/// Token bucket.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bucket {
    /// Capacity, in requests.
    pub burst: u32,
    /// Refill, requests per second.
    pub per_second: u32,
}

/// What happens to a datagram over budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverBudget {
    /// Drop it.
    Silence,
    /// Answer with the `rate_limited` outcome (still subject to the amplification bound).
    Error,
}

/// Datagram rate budgets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateConfig {
    /// Per source address.
    pub per_source: Bucket,
    /// For the whole decoy.
    pub global: Bucket,
    /// Most source addresses tracked (least recently seen are forgotten).
    pub max_sources: usize,
    /// Over-budget behaviour.
    pub over_budget: OverBudget,
    /// Aggregation window of `RateLimited` events, ms: the first over-budget datagram of a
    /// window (per budget and answer) gets its event, the others are counted and reported
    /// once as a `rate_limited_summary` anomaly when the window ends. 0: one event per
    /// datagram.
    #[serde(default)]
    pub event_window_ms: u64,
}

/// A delay range.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Delay {
    /// Lower bound, ms.
    pub min_ms: u32,
    /// Upper bound, ms (uniform between the two, from `Env` randomness).
    pub max_ms: u32,
}

/// Delays before replies.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pacing {
    /// Before successful replies.
    pub success: Delay,
    /// Before errors without a specific entry.
    pub error: Delay,
    /// Per-outcome delays.
    #[serde(default)]
    pub outcomes: BTreeMap<Outcome, Delay>,
}

/// Automatic lockout.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lockout {
    /// Failures within `window_secs` that lock the account.
    pub threshold: u32,
    /// Observation window, seconds.
    pub window_secs: u32,
    /// Lock duration, seconds.
    pub duration_secs: u32,
    /// Most principals tracked.
    pub max_tracked: usize,
}

/// A password-change result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KpasswdResult {
    /// Result code.
    pub code: u16,
    /// Result string (raw octets, written as given).
    pub text: String,
}

/// How a password-change KRB-ERROR is framed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KpasswdErrorFraming {
    /// Inside the reply framing with a zero AP-REP length.
    Framed,
    /// The bare KRB-ERROR.
    Bare,
}

/// Password-change service.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KpasswdConfig {
    /// Version field of replies.
    pub reply_version: u16,
    /// KRB-ERROR error-code used to carry a failure result.
    pub error_code: i32,
    /// e-text of that KRB-ERROR. Absent: omitted.
    #[serde(default)]
    pub error_text: Option<String>,
    /// Framing of the KRB-ERROR.
    pub error_framing: KpasswdErrorFraming,
    /// Result when the request cannot be decoded.
    pub malformed: KpasswdResult,
    /// Result when the AP-REQ does not verify.
    pub auth_error: KpasswdResult,
    /// Requests whose ticket verifies: decrypted, the new password captured, and answered
    /// per this section (the password is never changed). Absent: they get `auth_error`.
    #[serde(default)]
    pub change: Option<KpasswdChange>,
    /// What the KDC does differently for the `kadmin/changepw` ticket. Absent: nothing, it is
    /// a service ticket like any other.
    #[serde(default)]
    pub ticket: ChangepwTicket,
    /// name-type of the `kadmin/changepw` sname in every KRB-ERROR of this port, the
    /// transport's included. Absent: type 2, and the transport's errors name the
    /// ticket-granting service.
    #[serde(default)]
    pub sname_type: Option<i32>,
    /// `susec` of this port's KRB-ERRORs. Absent: `encoding.susec`.
    #[serde(default)]
    pub susec: Option<UsecMode>,
    /// Request versions served (RFC 3244 uses 1 and 0xff80). Any other is `malformed`.
    /// Absent: every version.
    #[serde(default)]
    pub accepted_versions: Option<Vec<u16>>,
    /// A request whose declared length differs from the received one is `malformed`.
    #[serde(default)]
    pub strict_length: bool,
    /// A request with a KRB-PRIV whose AP-REQ cannot be decoded (or has another protocol
    /// version) gets `auth_error`, not `malformed`.
    #[serde(default)]
    pub unreadable_ap_req_is_auth_error: bool,
    /// What a request that cannot be decoded gets: the KRB-ERROR with `malformed` (`reply`),
    /// nothing (`silence`), or nothing and a closed stream (`close`).
    #[serde(default)]
    pub malformed_action: ErrorAction,
}

/// The KDC's rules for the `kadmin/changepw` ticket, each off by default.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ChangepwTicket {
    /// Outcome of a TGS request for it (a renewal of the ticket itself is not concerned).
    /// Absent: issued like any service ticket. MIT refuses it with its policy error.
    pub tgs: Option<Outcome>,
    /// An AS request for it succeeds, after pre-authentication, for a principal whose
    /// password has expired: that is how such a user changes it. `false`: the principal
    /// gets `password_expired` like for any other service.
    pub expired_password: bool,
    /// Longest lifetime of the ticket, seconds. Absent: `tickets.service_lifetime_secs`.
    pub lifetime_secs: Option<u32>,
    /// key-expiration (Unix seconds) of the AS reply that grants the ticket to a principal
    /// whose password has expired. Absent: `tickets.key_expiration` applies.
    pub expired_key_expiration: Option<i64>,
}

/// How the result of an authenticated password change is carried.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KpasswdReplyForm {
    /// AP-REP and KRB-PRIV, keyed like a real answer (RFC 3244).
    Priv,
    /// KRB-ERROR, like the failure results.
    Error,
}

/// Answers to authenticated password-change requests.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KpasswdChange {
    /// Result of a decrypted request.
    pub result: KpasswdResult,
    /// How it is carried.
    pub reply: KpasswdReplyForm,
    /// Write the decoy's address as the KRB-PRIV `s-address`. RFC 4120 requires the field;
    /// `false` omits it, and MIT clients then reject the whole reply. Absent: `true`.
    #[serde(default = "yes")]
    pub s_address: bool,
    /// Result when the ticket verifies but the authenticator or KRB-PRIV does not decrypt or
    /// decode.
    pub undecryptable: KpasswdResult,
    /// Put the authenticator's subkey into the AP-REP.
    #[serde(default)]
    pub echo_subkey: bool,
    /// Write a sequence number in the AP-REP and KRB-PRIV even when the authenticator had none.
    #[serde(default)]
    pub always_seq_number: bool,
    /// Leave timestamp and usec out of the KRB-PRIV.
    #[serde(default)]
    pub no_priv_timestamp: bool,
    /// How a decrypted request is judged. Absent: every request that decrypts gets `result`.
    #[serde(default)]
    pub rules: Option<KpasswdRules>,
}

/// The judgement of a password-change request. No password is changed either way.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KpasswdRules {
    /// Result, in a KRB-PRIV, when the authenticator verifies but the KRB-PRIV does not.
    pub bad_priv: KpasswdResult,
    /// The KRB-PRIV must carry an s-address.
    pub require_s_address: bool,
    /// The KRB-PRIV's seq-number must be the authenticator's.
    pub check_sequence: bool,
    /// A request whose KRB-PRIV is empty is not read (`malformed_action`).
    pub empty_priv_unread: bool,
    /// Result when the ChangePasswdData of a set-password request does not decode.
    pub bad_data: KpasswdResult,
    /// Set-password data must name both target name and realm.
    pub target_required: bool,
    /// Result when the target is not the ticket's client.
    pub not_self: KpasswdResult,
    /// Result for an empty new password.
    pub empty_password: KpasswdResult,
}

fn yes() -> bool {
    true
}

fn check_error_spec(path: &str, spec: &ErrorSpec) -> Result<(), PersonaError> {
    if let Some(text) = &spec.text
        && text.len() > 1024
    {
        return Err(perr(format!("{path}.text"), "longer than 1024"));
    }
    match &spec.e_data {
        EData::None => {}
        EData::MethodData { entries } => check_hints(&format!("{path}.e_data"), entries)?,
        EData::TypedData { entries } => {
            for (i, en) in entries.iter().enumerate() {
                if let Some(h) = &en.hex {
                    check_hex(&format!("{path}.e_data.entries[{i}]"), h, 4096)?;
                }
            }
        }
        EData::Der { value } => value.check(&format!("{path}.e_data"), 0)?,
        EData::Raw { hex } => check_hex(&format!("{path}.e_data"), hex, 4096)?,
    }
    Ok(())
}

fn check_hex(path: &str, hex: &str, max: usize) -> Result<(), PersonaError> {
    match hex::decode(hex) {
        Ok(v) if v.len() <= max => Ok(()),
        Ok(_) => Err(perr(path, format!("longer than {max} octets"))),
        Err(e) => Err(perr(path, format!("invalid hex: {e}"))),
    }
}

fn check_string_tag(path: &str, tag: u8) -> Result<(), PersonaError> {
    // GeneralString, UTF8String, PrintableString, IA5String, VisibleString, OCTET STRING.
    if [0x1b, 0x0c, 0x13, 0x16, 0x1a, 0x04].contains(&tag) {
        Ok(())
    } else {
        Err(perr(path, format!("{tag:#04x} is not a string tag")))
    }
}

fn check_delay(path: &str, d: &Delay) -> Result<(), PersonaError> {
    if d.min_ms > d.max_ms || d.max_ms > 60_000 {
        return Err(perr(path, "need min_ms <= max_ms <= 60000"));
    }
    Ok(())
}

/// Where a list of hints is used (some entries exist only in one place).
#[derive(Clone, Copy, PartialEq, Eq)]
enum HintPlace {
    Ordinary,
    FastError,
    AsEncryptedPaData,
    TgsOnRequest,
}

fn check_hints_in(path: &str, hints: &[PaHint], place: HintPlace) -> Result<(), PersonaError> {
    if hints.len() > 32 {
        return Err(perr(path, "more than 32 entries"));
    }
    for (i, h) in hints.iter().enumerate() {
        let p = format!("{path}[{i}]");
        match h {
            PaHint::Raw { hex, .. } => check_hex(&p, hex, 4096)?,
            PaHint::Der { value, .. } => value.check(&p, 0)?,
            PaHint::FxError { .. } if place != HintPlace::FastError => {
                return Err(perr(p, "fx_error belongs in fast.error_padata"));
            }
            PaHint::ReqEncPaRep { .. }
                if !matches!(
                    place,
                    HintPlace::AsEncryptedPaData | HintPlace::TgsOnRequest
                ) =>
            {
                return Err(perr(
                    p,
                    "req_enc_pa_rep belongs in as_exchange.encrypted_pa_data or \
                     tgs_exchange.encrypted_pa_data_on_request",
                ));
            }
            PaHint::PacOptions { .. }
                if !matches!(
                    place,
                    HintPlace::AsEncryptedPaData | HintPlace::TgsOnRequest
                ) =>
            {
                return Err(perr(
                    p,
                    "pac_options belongs in as_exchange.encrypted_pa_data or \
                     tgs_exchange.encrypted_pa_data_on_request",
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

fn check_hints(path: &str, hints: &[PaHint]) -> Result<(), PersonaError> {
    check_hints_in(path, hints, HintPlace::Ordinary)
}

impl KdcPersona {
    /// Parses YAML (or JSON) and validates.
    pub fn from_yaml(text: &str) -> Result<Self, PersonaError> {
        let p: Self = serde_yaml_ng::from_str(text).map_err(|e| perr("", e.to_string()))?;
        p.validate()?;
        Ok(p)
    }

    /// The error answer for `o` (validated to exist).
    pub fn error(&self, o: Outcome) -> Option<&ErrorSpec> {
        self.errors.outcomes.get(&o)
    }

    /// The delay range before an answer.
    pub fn delay(&self, outcome: Option<Outcome>) -> &Delay {
        match outcome {
            None => &self.pacing.success,
            Some(o) => self.pacing.outcomes.get(&o).unwrap_or(&self.pacing.error),
        }
    }

    /// Whether `realm` (request spelling) is this KDC's realm.
    pub fn realm_matches(&self, realm: &[u8]) -> bool {
        let eq = |s: &str| {
            if self.realm.case_insensitive {
                s.as_bytes().eq_ignore_ascii_case(realm)
            } else {
                s.as_bytes() == realm
            }
        };
        eq(&self.realm.name) || self.realm.accepted.iter().any(|a| eq(a))
    }

    /// The referral target for `realm`, if one is configured.
    pub fn referral_for(&self, realm: &[u8]) -> Option<&str> {
        self.realm
            .referrals
            .iter()
            .find(|r| r.realm.as_bytes().eq_ignore_ascii_case(realm))
            .map(|r| r.target.as_str())
    }

    /// Checks internal consistency and bounds.
    pub fn validate(&self) -> Result<(), PersonaError> {
        let r = &self.realm;
        if r.name.is_empty()
            || r.name.len() > 255
            || !r.name.bytes().all(|b| (0x21..0x7f).contains(&b))
        {
            return Err(perr("realm.name", "1..255 printable ASCII characters"));
        }
        for (i, a) in r.accepted.iter().enumerate() {
            if a.is_empty() || a.len() > 255 {
                return Err(perr(format!("realm.accepted[{i}]"), "1..255 characters"));
            }
        }
        for (i, rr) in r.referrals.iter().enumerate() {
            if rr.realm.is_empty() || rr.target.is_empty() {
                return Err(perr(
                    format!("realm.referrals[{i}]"),
                    "realm and target required",
                ));
            }
        }
        check_string_tag("encoding.string_tag", self.encoding.string_tag)?;
        if ![25, 26].contains(&self.encoding.enc_as_rep_part_tag) {
            return Err(perr("encoding.enc_as_rep_part_tag", "25 or 26"));
        }
        let l = &self.decoding.limits;
        if l.max_depth == 0 || l.max_depth > caps::MAX_DEPTH {
            return Err(perr(
                "decoding.limits.max_depth",
                format!("1..={}", caps::MAX_DEPTH),
            ));
        }
        if l.max_elements == 0 || l.max_elements > caps::MAX_ELEMENTS {
            return Err(perr(
                "decoding.limits.max_elements",
                format!("1..={}", caps::MAX_ELEMENTS),
            ));
        }
        if l.max_length_octets == 0 || l.max_length_octets > caps::MAX_LENGTH_OCTETS {
            return Err(perr("decoding.limits.max_length_octets", "1..=4"));
        }
        if l.max_string_octets == 0 || l.max_string_octets > 1 << 20 {
            return Err(perr("decoding.limits.max_string_octets", "1..=1048576"));
        }
        if l.max_octet_string == 0 || l.max_octet_string > 1 << 20 {
            return Err(perr("decoding.limits.max_octet_string", "1..=1048576"));
        }
        let e = &self.encryption;
        if e.supported.is_empty() {
            return Err(perr("encryption.supported", "at least one type"));
        }
        for (i, t) in e.supported.iter().enumerate() {
            if e.supported.iter().skip(i + 1).any(|u| u == t) {
                return Err(perr("encryption.supported", "duplicate type"));
            }
        }
        if self.names.phantom.etypes.is_empty() {
            return Err(perr("names.phantom.etypes", "at least one type"));
        }
        if let Some(n) = self.names.phantom.iterations
            && (n == 0 || n > crate::crypto::MAX_ITERATIONS)
        {
            return Err(perr("names.phantom.iterations", "1..=10000000"));
        }
        if self.clock_skew_secs > 86_400 {
            return Err(perr("clock_skew_secs", "at most 86400"));
        }
        check_hints("as_exchange.reply_padata", &self.as_exchange.reply_padata)?;
        if let Some(h) = &self.as_exchange.encrypted_pa_data {
            check_hints_in(
                "as_exchange.encrypted_pa_data",
                h,
                HintPlace::AsEncryptedPaData,
            )?;
        }
        check_hints("tgs_exchange.reply_padata", &self.tgs_exchange.reply_padata)?;
        if let Some(h) = &self.tgs_exchange.encrypted_pa_data {
            check_hints("tgs_exchange.encrypted_pa_data", h)?;
        }
        check_hints_in(
            "tgs_exchange.encrypted_pa_data_on_request",
            &self.tgs_exchange.encrypted_pa_data_on_request,
            HintPlace::TgsOnRequest,
        )?;
        let tgs = &self.tgs_exchange;
        if tgs
            .extra_checksums
            .iter()
            .any(|c| ![2, 14, -138].contains(c))
        {
            return Err(perr(
                "tgs_exchange.extra_checksums",
                "only 2 (RSA-MD4), 14 (SHA-1) and -138 (HMAC-MD5) can be verified",
            ));
        }
        if tgs.other_key_checksums.len() > 32 {
            return Err(perr("tgs_exchange.other_key_checksums", "at most 32"));
        }
        if let Some(a) = &tgs.authorization_data
            && (a.drop_types.len() > 32 || a.refuse_types.len() > 32)
        {
            return Err(perr("tgs_exchange.authorization_data", "at most 32 types"));
        }
        if self.as_exchange.invalid_options.iter().any(|b| *b > 31) {
            return Err(perr("as_exchange.invalid_options", "bit numbers 0..=31"));
        }
        if self.as_exchange.preauth_attempts == Some(0) {
            return Err(perr("as_exchange.preauth_attempts", "at least 1"));
        }
        if let Some(f) = &self.fast {
            check_hints_in("fast.error_padata", &f.error_padata, HintPlace::FastError)?;
            let errors = f
                .error_padata
                .iter()
                .filter(|h| matches!(h, PaHint::FxError { .. }))
                .count();
            if errors != 1 {
                return Err(perr("fast.error_padata", "exactly one fx_error entry"));
            }
            check_hints("fast.preauth_padata", &f.preauth_padata)?;
            check_hints("fast.reply_padata", &f.reply_padata)?;
            for (path, o) in [
                ("fast.invalid_armor", f.invalid_armor),
                ("fast.unsupported_option", f.unsupported_option),
            ] {
                if matches!(
                    o,
                    Outcome::ResponseTooBig
                        | Outcome::RateLimited
                        | Outcome::RequestTooLarge
                        | Outcome::LengthHighBit
                ) {
                    return Err(perr(path, "not a request outcome"));
                }
            }
        }
        if self.tgs_exchange.referrals.len() > 32 {
            return Err(perr("tgs_exchange.referrals", "more than 32 entries"));
        }
        for (i, r) in self.tgs_exchange.referrals.iter().enumerate() {
            let path = format!("tgs_exchange.referrals[{i}]");
            if r.domain.is_empty() || r.domain.len() > 255 || r.domain.starts_with('.') {
                return Err(perr(
                    format!("{path}.domain"),
                    "1..255 characters, no leading dot",
                ));
            }
            if r.realm.is_empty()
                || r.realm.len() > 255
                || !r
                    .realm
                    .bytes()
                    .all(|b| (0x21..0x7f).contains(&b) && b != b'/')
                || r.realm == self.realm.name
            {
                return Err(perr(
                    format!("{path}.realm"),
                    "another realm, 1..255 printable ASCII characters",
                ));
            }
        }
        let t = &self.tickets;
        if t.tgt_lifetime_secs == 0 || t.service_lifetime_secs == 0 {
            return Err(perr("tickets", "lifetimes must be positive"));
        }
        let mut ad_total = 0usize;
        for (i, a) in t.authorization_data.iter().enumerate() {
            check_hex(
                &format!("tickets.authorization_data[{i}].hex"),
                &a.hex,
                16_384,
            )?;
            ad_total = ad_total.saturating_add(a.hex.len() / 2);
        }
        if ad_total > 16_384 {
            return Err(perr(
                "tickets.authorization_data",
                "more than 16384 octets in total",
            ));
        }
        check_hex("tickets.transited_hex", &t.transited_hex, 1024)?;
        if let Some(pac) = &t.pac {
            crate::pac::Sid::parse(&pac.domain_sid)
                .map_err(|e| perr("tickets.pac.domain_sid", e.to_string()))?;
            if pac.buffers.len() > 32 {
                return Err(perr("tickets.pac.buffers", "more than 32 buffers"));
            }
            let count = |b: &PacBuffer| pac.buffers.iter().filter(|x| *x == b).count();
            if count(&PacBuffer::ServerChecksum) != 1 || count(&PacBuffer::KdcChecksum) != 1 {
                return Err(perr(
                    "tickets.pac.buffers",
                    "exactly one server_checksum and one kdc_checksum",
                ));
            }
            if count(&PacBuffer::TicketChecksum) > 1 || count(&PacBuffer::FullChecksum) > 1 {
                return Err(perr(
                    "tickets.pac.buffers",
                    "at most one ticket_checksum and one full_checksum",
                ));
            }
            for (i, b) in pac.buffers.iter().enumerate() {
                if let PacBuffer::Raw { hex, .. } = b {
                    check_hex(&format!("tickets.pac.buffers[{i}].hex"), hex, 16_384)?;
                }
            }
            for (field, v) in [
                ("logon_domain_name", &pac.logon_domain_name),
                ("logon_server", &pac.logon_server),
                ("dns_domain_name", &pac.dns_domain_name),
            ] {
                if v.len() > 256 {
                    return Err(perr("tickets.pac", format!("{field} longer than 256")));
                }
            }
        }
        for (name, rules) in [
            ("tickets.tgt_flags", &t.tgt_flags),
            ("tickets.service_flags", &t.service_flags),
        ] {
            for b in rules
                .always
                .iter()
                .chain(&rules.on_request)
                .chain(&rules.on_preauth)
                .chain(&rules.on_canonicalize)
            {
                if *b > 31 {
                    return Err(perr(name, "flag bits are 0..=31"));
                }
            }
        }
        for o in Outcome::ALL {
            let Some(spec) = self.errors.outcomes.get(&o) else {
                return Err(perr(format!("errors.outcomes.{}", o.name()), "missing"));
            };
            check_error_spec(&format!("errors.outcomes.{}", o.name()), spec)?;
        }
        for (o, spec) in &self.errors.tgs {
            check_error_spec(&format!("errors.tgs.{}", o.name()), spec)?;
        }
        for (c, spec) in &self.errors.cases {
            check_error_spec(&format!("errors.cases.{c:?}"), spec)?;
        }
        for (name, list) in [
            (
                "encryption.tgs_etypes",
                self.encryption.tgs_etypes.as_deref(),
            ),
            (
                "encryption.session_etypes",
                self.encryption.session_etypes.as_deref(),
            ),
        ] {
            if let Some(list) = list
                && (list.is_empty() || list.len() > 16)
            {
                return Err(perr(name, "1..=16 types"));
            }
        }
        if let Some(list) = &self.encryption.tgs_etypes
            && list.iter().any(|t| !self.encryption.supported.contains(t))
        {
            return Err(perr(
                "encryption.tgs_etypes",
                "types of encryption.supported",
            ));
        }
        if self.encryption.session_assumed.len() > 16 {
            return Err(perr("encryption.session_assumed", "at most 16 types"));
        }
        for rules in [&t.tgs_tgt_flags, &t.tgs_service_flags]
            .into_iter()
            .flatten()
        {
            if rules
                .always
                .iter()
                .chain(&rules.on_request)
                .chain(&rules.on_preauth)
                .chain(&rules.on_canonicalize)
                .any(|b| *b > 31)
            {
                return Err(perr("tickets.tgs_flags", "flag bits are 0..=31"));
            }
        }
        if self.tgs_exchange.copied_flags.iter().any(|b| *b > 31) {
            return Err(perr("tgs_exchange.copied_flags", "flag bits are 0..=31"));
        }
        if self.tgs_exchange.renew_flags.iter().any(|b| *b > 31) {
            return Err(perr("tgs_exchange.renew_flags", "flag bits are 0..=31"));
        }
        if self.tgs_exchange.initial_only.len() > 32
            || self.tgs_exchange.initial_only.iter().any(|n| n.len() > 255)
        {
            return Err(perr(
                "tgs_exchange.initial_only",
                "at most 32 names of at most 255 characters",
            ));
        }
        if let Some(l) = &self.transport.lookaside
            && !((1..=3600).contains(&l.ttl_secs)
                && (1..=65_536).contains(&l.max_entries)
                && (1..=64 << 20).contains(&l.max_bytes))
        {
            return Err(perr(
                "transport.lookaside",
                "ttl_secs 1..=3600, max_entries 1..=65536, max_bytes 1..=67108864",
            ));
        }
        if self
            .kpasswd
            .accepted_versions
            .as_ref()
            .is_some_and(|v| v.len() > 16)
        {
            return Err(perr("kpasswd.accepted_versions", "at most 16 versions"));
        }
        for (path, o) in [
            (
                "as_exchange.unsupported_preauth",
                Some(self.as_exchange.unsupported_preauth),
            ),
            ("as_exchange.fast", self.as_exchange.fast),
            ("as_exchange.pkinit", self.as_exchange.pkinit),
        ] {
            if matches!(
                o,
                Some(
                    Outcome::ResponseTooBig
                        | Outcome::RateLimited
                        | Outcome::RequestTooLarge
                        | Outcome::LengthHighBit
                )
            ) {
                return Err(perr(path, "not a request outcome"));
            }
        }
        check_delay("pacing.success", &self.pacing.success)?;
        check_delay("pacing.error", &self.pacing.error)?;
        for (o, d) in &self.pacing.outcomes {
            check_delay(&format!("pacing.outcomes.{}", o.name()), d)?;
        }
        let s = &self.transport.stream;
        if s.max_request_bytes < 64 || s.max_request_bytes > 1 << 20 {
            return Err(perr("transport.stream.max_request_bytes", "64..=1048576"));
        }
        if s.idle_timeout_ms == 0 || s.max_session_ms == 0 || s.max_requests == 0 {
            return Err(perr(
                "transport.stream",
                "timeouts and max_requests must be positive",
            ));
        }
        let d = &self.transport.datagram;
        if d.max_request_bytes < 64 || d.max_request_bytes > 65_507 {
            return Err(perr("transport.datagram.max_request_bytes", "64..=65507"));
        }
        if d.max_reply_bytes < 64 || d.max_reply_bytes > 65_507 {
            return Err(perr("transport.datagram.max_reply_bytes", "64..=65507"));
        }
        if d.max_amplification_percent == Some(0) {
            return Err(perr(
                "transport.datagram.max_amplification_percent",
                "positive",
            ));
        }
        if d.rate.per_source.burst == 0 || d.rate.global.burst == 0 {
            return Err(perr("transport.datagram.rate", "bursts must be positive"));
        }
        if d.rate.max_sources == 0 || d.rate.max_sources > 1_000_000 {
            return Err(perr("transport.datagram.rate.max_sources", "1..=1000000"));
        }
        if let Some(lo) = &self.lockout
            && (lo.threshold == 0
                || lo.window_secs == 0
                || lo.max_tracked == 0
                || lo.max_tracked > 1_000_000)
        {
            return Err(perr(
                "lockout",
                "threshold, window and max_tracked must be positive (max_tracked <= 1000000)",
            ));
        }
        if let Some(text) = &self.kpasswd.error_text
            && text.len() > 1024
        {
            return Err(perr("kpasswd.error_text", "longer than 1024"));
        }
        if t.service_max_life.len() > 64
            || t.service_max_life
                .iter()
                .any(|(n, l)| n.len() > 255 || *l == 0)
        {
            return Err(perr(
                "tickets.service_max_life",
                "at most 64 names of at most 255 characters with positive lifetimes",
            ));
        }
        if self.kpasswd.ticket.lifetime_secs == Some(0) {
            return Err(perr("kpasswd.ticket.lifetime_secs", "must be positive"));
        }
        Ok(())
    }
}
