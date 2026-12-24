//! Typed, serialisable telemetry.

use rsh_base::{CapturedCredential, Transport};
use serde::Serialize;

use crate::der::{DecodeAnomaly, DecodeError};
use crate::msg::{KString, PrincipalName};
use crate::persona::Outcome;
use crate::time::KerberosTime;

/// One event, with the wall-clock time it was produced at.
#[derive(Clone, Debug, Serialize)]
pub struct KdcEvent {
    /// Unix time in milliseconds (from `Env`).
    pub at_unix_ms: i64,
    /// What happened.
    #[serde(flatten)]
    pub kind: KdcEventKind,
}

/// What happened.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum KdcEventKind {
    /// A stream connection started.
    SessionStart {
        /// Transport.
        transport: Transport,
    },
    /// A request, with everything a later stage needs to identify the client tool.
    Request(Box<RequestRecord>),
    /// An authentication attempt.
    Credential(Box<CredentialRecord>),
    /// Bait was handed out or a honey password was used: the token identity is attached.
    Honeytoken(HoneytokenRecord),
    /// A ticket was issued.
    TicketIssued(TicketRecord),
    /// A ticket was presented to the ticket-granting service.
    TicketPresented(PresentedRecord),
    /// A delegation-related or special option was requested.
    Extension(ExtensionRecord),
    /// The answer.
    Reply(ReplyRecord),
    /// A protocol anomaly.
    Anomaly(AnomalyRecord),
    /// A heuristic observation from the facts table.
    Fact(FactRecord),
    /// A datagram over budget.
    RateLimited {
        /// `source` or `global`.
        scope: &'static str,
        /// Whether an error was sent instead of silence.
        answered: bool,
    },
    /// A password-change request.
    Kpasswd(KpasswdRecord),
    /// A stream connection ended.
    SessionEnd(SessionSummary),
}

/// Kind of request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestKind {
    /// AS-REQ.
    AsReq,
    /// TGS-REQ.
    TgsReq,
    /// Another Kerberos message sent to the KDC.
    Other,
    /// Could not be decoded.
    Undecodable,
    /// Password change.
    Kpasswd,
}

/// Summary of one PA-DATA element.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PadataSummary {
    /// padata-type.
    pub padata_type: i32,
    /// Registry name.
    pub name: &'static str,
    /// Value length.
    pub len: usize,
    /// Decoded detail, for the types the façade understands.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<PadataDetail>,
}

/// Decoded PA-DATA detail.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PadataDetail {
    /// PA-ENC-TIMESTAMP.
    EncTimestamp {
        /// etype.
        etype: i32,
        /// kvno.
        kvno: Option<u32>,
        /// cipher length.
        cipher_len: usize,
    },
    /// PA-PAC-REQUEST.
    PacRequest {
        /// include-pac.
        include_pac: bool,
    },
    /// PA-PAC-OPTIONS.
    PacOptions {
        /// Flags, hex.
        flags: String,
    },
    /// PA-FOR-USER.
    ForUser {
        /// userName.
        user: String,
        /// userRealm.
        realm: String,
        /// auth-package.
        auth_package: String,
        /// cksumtype.
        cksumtype: i32,
    },
    /// PA-FX-FAST (armored request).
    FastArmored {
        /// armor-type, when an armor is present.
        armor_type: Option<i32>,
        /// The armor ticket (realm, sname, etype, kvno), when it decodes.
        armor_ticket: Option<String>,
        armor_ticket_etype: Option<i32>,
        armor_ticket_kvno: Option<u32>,
        /// req-checksum type.
        req_checksum_type: i32,
        /// enc-fast-req etype and cipher length.
        enc_fast_req_etype: i32,
        enc_fast_req_len: usize,
    },
    /// PA-PK-AS-REQ or its Windows 2000 form (certificates are in the credential events).
    PkAsReq {
        /// Decoded outer layers.
        summary: Box<crate::msg::fast::PkAsReqSummary>,
    },
    /// PA-TGS-REQ.
    TgsReq {
        /// Ticket realm.
        ticket_realm: String,
        /// Ticket sname.
        ticket_sname: String,
        /// Ticket etype.
        ticket_etype: i32,
        /// Ticket kvno.
        ticket_kvno: Option<u32>,
        /// Authenticator etype.
        authenticator_etype: i32,
        /// AP options, hex.
        ap_options: String,
    },
    /// Present but not decodable.
    Undecodable {
        /// Why.
        error: String,
    },
}

/// Everything about one request.
#[derive(Clone, Debug, Serialize)]
pub struct RequestRecord {
    /// Transport it came on.
    pub transport: Transport,
    /// Kind.
    pub kind: RequestKind,
    /// The message octets (without stream framing), hex.
    #[serde(with = "crate::serde_hex")]
    pub raw: Vec<u8>,
    /// pvno.
    pub pvno: Option<i64>,
    /// msg-type.
    pub msg_type: Option<i64>,
    /// cname.
    pub client: Option<PrincipalName>,
    /// realm.
    pub realm: Option<KString>,
    /// sname.
    pub service: Option<PrincipalName>,
    /// Encryption types, in the client's order (the first 1024; `raw` holds all).
    pub etypes: Vec<i32>,
    /// KDC options, hex.
    pub kdc_options: Option<String>,
    /// Names of the set options.
    pub kdc_option_names: Vec<&'static str>,
    /// PA-DATA, in order.
    pub padata: Vec<PadataSummary>,
    /// Addresses.
    pub addresses: Vec<String>,
    /// from.
    pub from: Option<KerberosTime>,
    /// till.
    pub till: Option<KerberosTime>,
    /// rtime.
    pub rtime: Option<KerberosTime>,
    /// nonce.
    pub nonce: Option<u32>,
    /// Number of additional tickets.
    pub additional_tickets: usize,
    /// Whether enc-authorization-data is present.
    pub enc_authorization_data: bool,
    /// Unknown fields seen.
    pub unknown_fields: usize,
    /// Deviations tolerated or rejected while decoding.
    pub deviations: Vec<DecodeAnomaly>,
    /// Decode failure.
    pub decode_error: Option<DecodeError>,
    /// A compact structural description for tool identification: message kind, options,
    /// etype order, padata order, which optional fields are present and their shape.
    pub shape: String,
}

/// Verdict on an authentication attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialVerdict {
    /// The planted password: decrypted and verified.
    Verified,
    /// Decryption with the planted key failed.
    Wrong,
    /// No key to verify with; the persona's policy rejected it.
    PolicyRejected,
    /// No key to verify with; the policy accepted it, but nothing can be issued.
    PolicyAcceptedWithoutKey,
    /// The name does not exist.
    UnknownPrincipal,
    /// A user-name probe without secret material.
    Probe,
    /// Verified but the timestamp is outside the skew tolerance.
    Skewed,
    /// The new password of an authenticated password-change request (not an
    /// authentication; the password is never applied).
    PasswordChange,
    /// A PKINIT certificate: recorded, never verified or accepted.
    CertificateOffered,
}

/// One authentication attempt.
#[derive(Clone, Debug, Serialize)]
pub struct CredentialRecord {
    /// The credential, in the platform's shared form.
    pub credential: CapturedCredential,
    /// The verdict.
    pub verdict: CredentialVerdict,
    /// Whether the name exists in the directory.
    pub principal_known: bool,
    /// The honeytoken identity of the account, when it is bait.
    pub honeytoken_id: Option<String>,
    /// Encryption type of the pre-authentication.
    pub etype: Option<i32>,
}

/// How a honeytoken was involved.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HoneytokenUsage {
    /// An AS-REP for an account without pre-authentication was issued (AS-REP roasting).
    AsRepIssued,
    /// A service ticket under a planted service key was issued (Kerberoasting).
    ServiceTicketIssued,
    /// A honey account's planted password was used successfully.
    PasswordUsed,
}

/// A honeytoken event.
#[derive(Clone, Debug, Serialize)]
pub struct HoneytokenRecord {
    /// Token identity.
    pub token_id: String,
    /// The principal.
    pub principal: String,
    /// How.
    pub usage: HoneytokenUsage,
    /// Encryption type of the material handed out or used.
    pub etype: i32,
}

/// Kind of ticket issued.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IssuedKind {
    /// Ticket-granting ticket from the AS.
    Tgt,
    /// Service ticket (AS or TGS).
    Service,
    /// Renewed ticket.
    Renewed,
    /// Forwarded or proxy ticket-granting ticket.
    Forwarded,
    /// A referral ticket for a trusted realm.
    Referral,
}

/// A ticket issued.
#[derive(Clone, Debug, Serialize)]
pub struct TicketRecord {
    /// Kind.
    pub kind: IssuedKind,
    /// Client.
    pub client: String,
    /// Service.
    pub service: String,
    /// Ticket encryption type.
    pub ticket_etype: i32,
    /// Session key type.
    pub session_etype: i32,
    /// Reply encryption type.
    pub reply_etype: i32,
    /// End time (Unix).
    pub endtime: i64,
    /// Fingerprint of the ticket's cipher text (matches [`PresentedRecord::issued`]).
    pub fingerprint: String,
}

/// Why a presented ticket was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TicketRejection {
    /// Does not decrypt with this decoy's keys: foreign or forged.
    ForeignOrForged,
    /// Encrypted with a type this decoy has no key for.
    UnknownEtype,
    /// Not for this realm's ticket-granting service.
    NotTgt,
    /// Decrypts but does not parse.
    Corrupt,
    /// Expired.
    Expired,
    /// Flagged INVALID, or not started yet.
    NotYetValid,
}

/// A ticket presented to the TGS.
#[derive(Clone, Debug, Serialize)]
pub struct PresentedRecord {
    /// Verified as issued by this decoy.
    pub verified: bool,
    /// Why not.
    pub rejection: Option<TicketRejection>,
    /// Ticket realm.
    pub realm: String,
    /// Ticket sname.
    pub sname: String,
    /// etype.
    pub etype: i32,
    /// kvno.
    pub kvno: Option<u32>,
    /// Client inside the ticket, when it decrypted.
    pub client: Option<String>,
    /// The decoy's record of issuing this ticket (session, time), from its ticket store.
    pub issued: Option<crate::state::IssuedTicket>,
}

/// An extension or special option.
#[derive(Clone, Debug, Serialize)]
pub struct ExtensionRecord {
    /// `s4u2self`, `s4u2proxy`, `user_to_user`, `renew`, `validate`, `forward`, `postdate`,
    /// `referral`, `enterprise_name`, `fast` (an armored request; `honoured` says whether the
    /// armor opened), `cross_realm_referral`, `pkinit` (who an offered certificate names).
    pub kind: &'static str,
    /// Detail (escaped names, flags).
    pub detail: String,
    /// Whether the persona honoured it.
    pub honoured: bool,
}

/// The answer to one request.
#[derive(Clone, Debug, Serialize)]
pub struct ReplyRecord {
    /// `None` for a successful reply.
    pub outcome: Option<Outcome>,
    /// `as_rep`, `tgs_rep`, `krb_error`, `kpasswd_reply` or `none`.
    pub message: &'static str,
    /// error-code sent.
    pub error_code: Option<i32>,
    /// Reply size.
    pub bytes: usize,
    /// Delay applied before it.
    pub delay_ms: u64,
    /// The original reply was too big for the datagram and was replaced.
    pub too_big: bool,
    /// The reply was dropped by the amplification bound.
    pub dropped_amplification: bool,
}

/// Kind of protocol anomaly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyKind {
    /// Undecodable request.
    Malformed,
    /// A tolerated decoding deviation.
    Deviation,
    /// A non-KDC message.
    UnexpectedMessage,
    /// Time outside skew.
    ClockSkew,
    /// Only unsupported pre-authentication types.
    UnsupportedPreauth,
    /// Pre-authentication with a type the principal has no key for.
    PreauthEtype,
    /// Pre-authentication value that does not decode.
    PreauthUndecodable,
    /// Timestamps of one request beyond the number reported as credentials.
    PreauthUnreported,
    /// The policy accepted a principal without key material.
    AcceptedWithoutKey,
    /// Request-body checksum unverifiable.
    UnverifiableChecksum,
    /// Stream record with the reserved high bit.
    LengthHighBit,
    /// Stream record or datagram over the size limit.
    Oversize,
    /// Over-budget datagrams folded into one aggregation window.
    RateLimitedSummary,
    /// Password-change framing inconsistency.
    KpasswdFraming,
    /// A non-empty buffer when the connection ended.
    TruncatedRecord,
}

/// A protocol anomaly.
#[derive(Clone, Debug, Serialize)]
pub struct AnomalyRecord {
    /// Kind.
    pub kind: AnomalyKind,
    /// Detail (bounded, escaped).
    pub detail: String,
}

/// A heuristic fact from the facts table. These are observations for a later attribution
/// stage, not conclusions.
#[derive(Clone, Debug, Serialize)]
pub struct FactRecord {
    /// Rule identifier from the table.
    pub rule: String,
    /// Always true: facts are heuristics.
    pub heuristic: bool,
    /// The table's description.
    pub description: String,
    /// Source address the fact is about.
    pub source: String,
    /// Matching requests in the window.
    pub count: u32,
    /// Distinct values in the window.
    pub distinct: u32,
    /// Window, seconds.
    pub window_secs: u32,
    /// A few of the distinct values (escaped).
    pub sample: Vec<String>,
}

/// A password-change request.
#[derive(Clone, Debug, Serialize)]
pub struct KpasswdRecord {
    /// Version field.
    pub version: Option<u16>,
    /// AP-REQ length.
    pub ap_req_len: usize,
    /// Body length.
    pub body_len: usize,
    /// Ticket realm/sname when the AP-REQ decoded.
    pub ticket_service: Option<String>,
    /// Whether the ticket verified against this decoy's keys.
    pub verified: bool,
    /// Result code sent.
    pub result_code: u16,
    /// The ticket's client, when it decrypted.
    pub client: Option<String>,
    /// The account whose password a set-password request (version 0xFF80) targets.
    pub target: Option<String>,
    /// Whether a new password was decrypted (it is in the credential event).
    pub password_captured: bool,
    /// Whether the answer was AP-REP and KRB-PRIV (otherwise KRB-ERROR).
    pub answered_with_priv: bool,
    /// The decoy's record of issuing the presented ticket.
    pub issued: Option<crate::state::IssuedTicket>,
}

/// Why a stream connection ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EndReason {
    /// The client closed.
    ClientClosed,
    /// Idle timeout.
    IdleTimeout,
    /// Session time limit.
    SessionLimit,
    /// Request count limit.
    RequestLimit,
    /// Closed after a reply per persona.
    ClosedAfterReply,
    /// Closed by an error action.
    ClosedByPolicy,
    /// I/O error.
    Io,
    /// Shutdown requested.
    Shutdown,
}

/// Per-connection summary (also the return value of `serve_connection`).
#[derive(Clone, Debug, Serialize)]
pub struct SessionSummary {
    /// Why it ended.
    pub reason: EndReason,
    /// Requests processed.
    pub requests: u32,
    /// Octets received.
    pub bytes_in: u64,
    /// Octets sent.
    pub bytes_out: u64,
    /// Successful replies.
    pub tickets_issued: u32,
    /// Error replies.
    pub errors: u32,
    /// Credentials captured.
    pub credentials: u32,
}
