//! Typed telemetry: events delivered through [`IkeObserver`], and drop counters.

use std::collections::BTreeMap;
use std::sync::Mutex;

use rsh_base::{CapturedCredential, ConnInfo};
use serde::{Deserialize, Serialize};

use crate::codec::{Anomaly, CpPayload, IkeVersion, ProposalV1, ProposalV2, hex_bytes};
use crate::fingerprint::ClientFingerprint;

/// Receives every event. Called synchronously from the state machine: keep it cheap
/// (queue the event) and never block.
pub trait IkeObserver: Send + Sync + 'static {
    fn on_event(&self, event: &IkeEvent);
}

/// Discards events.
#[derive(Clone, Copy, Debug, Default)]
pub struct NullObserver;

impl IkeObserver for NullObserver {
    fn on_event(&self, _event: &IkeEvent) {}
}

/// Keeps events in memory (tests, small tools).
#[derive(Debug, Default)]
pub struct CollectingObserver {
    events: Mutex<Vec<IkeEvent>>,
}

impl CollectingObserver {
    pub fn new() -> Self {
        Self::default()
    }

    /// Removes and returns the events seen so far.
    pub fn take(&self) -> Vec<IkeEvent> {
        match self.events.lock() {
            Ok(mut g) => std::mem::take(&mut *g),
            Err(p) => std::mem::take(&mut *p.into_inner()),
        }
    }
}

impl IkeObserver for CollectingObserver {
    fn on_event(&self, event: &IkeEvent) {
        match self.events.lock() {
            Ok(mut g) => g.push(event.clone()),
            Err(p) => p.into_inner().push(event.clone()),
        }
    }
}

/// One event.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum IkeEvent {
    /// One request and what the responder sent back (possibly nothing).
    Exchange(ExchangeEvent),
    /// What the client offered in its first message.
    ClientOffer(ClientOffer),
    /// An identity the client revealed.
    Identity(IdentityEvent),
    /// An authentication attempt.
    Credential(CredentialEvent),
    /// A configuration (mode-config) request.
    ConfigRequest(ConfigRequestEvent),
    /// Malformed or unexpected input.
    Anomaly(AnomalyEvent),
    /// Scanner-shaped behaviour of one source.
    Scanner(ScannerEvent),
    /// A response or retransmission withheld by the amplification bound.
    Amplification(AmplificationEvent),
    /// The responder retransmitted its last message.
    Retransmission(RetransmissionEvent),
    /// A half-open exchange ended.
    SaClosed(SaClosedEvent),
}

impl IkeEvent {
    /// Connection the event belongs to.
    pub fn conn(&self) -> &ConnInfo {
        match self {
            Self::Exchange(e) => &e.conn,
            Self::ClientOffer(e) => &e.conn,
            Self::Identity(e) => &e.conn,
            Self::Credential(e) => &e.conn,
            Self::ConfigRequest(e) => &e.conn,
            Self::Anomaly(e) => &e.conn,
            Self::Scanner(e) => &e.conn,
            Self::Amplification(e) => &e.conn,
            Self::Retransmission(e) => &e.conn,
            Self::SaClosed(e) => &e.conn,
        }
    }
}

/// A request and the responses decided for it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExchangeEvent {
    pub conn: ConnInfo,
    pub version: Option<IkeVersion>,
    pub exchange_type: Option<u8>,
    pub message_id: Option<u32>,
    /// Whether the request arrived after a non-ESP marker.
    pub nat_t_port: bool,
    /// The datagram as received.
    #[serde(with = "hex_bytes")]
    pub request: Vec<u8>,
    /// Datagrams sent (or scheduled) in answer, as they go on the wire.
    pub responses: Vec<HexBytes>,
    /// What the responder did, for example `main_sa_sent` or `reaction:no_proposal_chosen`.
    pub outcome: String,
}

/// Bytes serialised as hex.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HexBytes(#[serde(with = "hex_bytes")] pub Vec<u8>);

/// The client's offer.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ClientOffer {
    pub conn: ConnInfo,
    pub version: IkeVersion,
    pub exchange_type: u8,
    /// Payload types in wire order.
    pub payload_order: Vec<u8>,
    /// Proposals in wire order, every field preserved.
    pub proposals: OfferedProposals,
    pub vendor_ids: Vec<VendorIdSeen>,
    pub notify_types: Vec<u16>,
    pub ke_group: Option<u16>,
    pub ke_len: Option<usize>,
    pub nonce_len: Option<usize>,
    pub fingerprint: ClientFingerprint,
}

/// Proposals of either version.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "version", content = "proposals", rename_all = "lowercase")]
pub enum OfferedProposals {
    V1(Vec<ProposalV1>),
    V2(Vec<ProposalV2>),
}

/// A vendor identifier, with its informational label when the table knows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VendorIdSeen {
    #[serde(with = "hex_bytes")]
    pub data: Vec<u8>,
    pub label: Option<String>,
}

/// Where an identity came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentitySource {
    V1Aggressive,
    V1Main,
    V2Initiator,
    /// The responder identity the client asked for.
    V2RequestedResponder,
    Eap,
    /// The user name of an IKEv1 XAUTH reply.
    Xauth,
}

/// An identity.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct IdentityEvent {
    pub conn: ConnInfo,
    pub source: IdentitySource,
    pub id_type: u8,
    /// Printable form (addresses in text, other values as lossy UTF-8).
    pub value: String,
    #[serde(with = "hex_bytes")]
    pub raw: Vec<u8>,
}

/// A captured credential.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CredentialEvent {
    pub conn: ConnInfo,
    pub credential: CapturedCredential,
    /// Whether the client's proof matches the key the persona holds for this identity
    /// (`None` when there is nothing to check against).
    pub matches_persona_key: Option<bool>,
    /// Certificates sent with the attempt.
    pub certificates: Vec<HexBytes>,
    /// Verification of a signature attempt, when the persona asks for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<SignatureCheck>,
}

/// Outcome of verifying a signature authentication.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureCheck {
    /// Authentication method of the attempt (IKEv1 attribute value or IKEv2 AUTH method).
    pub method: u64,
    /// Signature scheme used, for example `rsa-pkcs1-sha1`, `ecdsa-p256-sha256`,
    /// `rsa-pss-sha256`; `unknown` when it could not be determined.
    pub algorithm: String,
    pub verdict: SignatureVerdict,
    /// The presented certificates examined, end entity first, as credential material.
    pub chain: Vec<CertificateInfo>,
    /// Why the verdict is not `valid`, in words.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Verdict on a signature authentication.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureVerdict {
    /// Verified with the end-entity key, chain anchored and in its validity period.
    Valid,
    /// Verified, but the chain does not end at a trust anchor.
    Untrusted,
    /// Verified, but a certificate is outside its validity period.
    Expired,
    /// The signature does not verify with the end-entity key.
    BadSignature,
    /// No certificate was presented.
    NoCertificate,
    /// A certificate, key or signature could not be decoded.
    Malformed,
    /// The method, key type or algorithm is not served.
    Unsupported,
}

/// One presented certificate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateInfo {
    /// RFC 4514 subject.
    pub subject: String,
    pub issuer: String,
    /// Serial number, hex.
    pub serial: String,
    pub not_before_unix: u64,
    pub not_after_unix: u64,
    /// Public key type: `rsa-<bits>`, `ec-p256`, `ec-p384`, `ec-p521` or `other`.
    pub public_key: String,
    /// SHA-256 of the DER certificate, hex.
    pub sha256: String,
}

/// A configuration request.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ConfigRequestEvent {
    pub conn: ConnInfo,
    pub request: CpPayload,
}

/// Protocol-level anomalies (above the codec).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolAnomaly {
    /// A message with the response flag sent to the responder.
    UnexpectedResponse,
    /// An exchange type the responder does not handle.
    UnsupportedExchange { exchange_type: u8 },
    /// A required payload is missing.
    MissingPayload { payload_type: u8 },
    /// An unknown payload with the critical bit.
    UnsupportedCriticalPayload { payload_type: u8 },
    /// Key exchange data of the wrong length or not a valid group element.
    InvalidKeyExchange { group: u16, len: usize },
    /// Encrypted content that does not decrypt to a valid chain (wrong key or garbage).
    DecryptionFailed,
    /// Encrypted payload checksum mismatch.
    IntegrityFailed,
    /// A request for an exchange that does not exist.
    UnknownSa,
    /// A cookie that does not verify.
    BadCookie,
    /// A fragment that cannot be reassembled.
    BadFragment,
    /// A message out of sequence for its exchange.
    OutOfSequence,
    /// A datagram on the NAT-traversal port that is neither IKE nor a keepalive.
    NotIkeOnNatTPort,
    /// An encrypted IKEv1 message after phase 1 whose HASH(1) does not verify.
    HashMismatch,
}

/// Where an anomaly came from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "layer", rename_all = "snake_case")]
pub enum AnomalyDetail {
    Codec(Anomaly),
    Protocol { anomaly: ProtocolAnomaly },
}

/// Anomaly event.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AnomalyEvent {
    pub conn: ConnInfo,
    pub version: Option<IkeVersion>,
    pub detail: AnomalyDetail,
}

/// Scanner-shaped behaviour.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScannerBehaviour {
    /// One first message and nothing else until the exchange expired.
    SingleProbe,
    /// Several distinct proposal sets from one source.
    TransformEnumeration,
    /// Several distinct aggressive-mode identities from one source.
    IdentityEnumeration,
    /// Both versions, or an unknown version, from one source.
    VersionProbing,
}

/// Scanner event.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ScannerEvent {
    pub conn: ConnInfo,
    pub behaviour: ScannerBehaviour,
    /// Distinct items seen (proposal sets, identities, versions) when relevant.
    pub count: u32,
}

/// Amplification bound hit.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AmplificationEvent {
    pub conn: ConnInfo,
    pub request_len: usize,
    /// Bytes already sent for this request.
    pub already_sent: usize,
    /// Bytes the withheld datagram would have added.
    pub withheld: usize,
    pub limit: usize,
}

/// Retransmission.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RetransmissionEvent {
    pub conn: ConnInfo,
    /// 1 for the first retransmission.
    pub number: u32,
    pub len: usize,
}

/// Why an exchange ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloseReason {
    /// Half-open lifetime elapsed.
    Expired,
    /// Evicted to make room (table cap).
    Evicted,
    /// The persona's final answer was sent.
    Finished,
    /// The client deleted it.
    Deleted,
}

/// Exchange closed.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SaClosedEvent {
    pub conn: ConnInfo,
    pub reason: CloseReason,
    /// Requests received in this exchange.
    pub requests: u32,
}

/// Reasons a datagram or a piece of work was dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DropReason {
    /// Per-source datagram budget exhausted.
    SourceRate,
    /// Larger than the codec's maximum.
    TooLong,
    /// Shorter than a header.
    TooShort,
    /// ESP on the NAT-traversal port.
    Esp,
    /// Unclassifiable datagram on the NAT-traversal port.
    NatTPortMalformed,
    /// A response-flagged message.
    UnexpectedResponse,
    /// Global expensive-work budget exhausted.
    ExpensiveBudget,
    /// Per-source half-open cap reached.
    SourceHalfOpenCap,
    /// Withheld by the amplification bound.
    Amplification,
    /// Delayed-send queue full.
    PendingSendsFull,
    /// Duplicate request ignored by persona policy.
    Duplicate,
    /// Request for an unknown exchange.
    UnknownSa,
    /// Integrity check failed.
    Integrity,
    /// Fragment rejected (limits, inconsistency).
    Fragment,
    /// Message out of sequence.
    OutOfSequence,
    /// Authorization answer for an exchange that no longer exists.
    StaleAuthorization,
}

/// Counters for everything received, sent and dropped.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counters {
    pub datagrams: u64,
    pub keepalives: u64,
    pub responses: u64,
    pub response_bytes: u64,
    pub retransmissions: u64,
    pub exchanges_created: u64,
    pub exchanges_expired: u64,
    pub exchanges_evicted: u64,
    pub expensive_operations: u64,
    pub dropped: BTreeMap<DropReason, u64>,
}

impl Counters {
    pub(crate) fn drop(&mut self, reason: DropReason) {
        let c = self.dropped.entry(reason).or_insert(0);
        *c = c.saturating_add(1);
    }

    /// Count for one reason.
    pub fn dropped(&self, reason: DropReason) -> u64 {
        self.dropped.get(&reason).copied().unwrap_or(0)
    }
}
