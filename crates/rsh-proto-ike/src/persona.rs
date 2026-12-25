//! The IKE persona: everything an attacker can observe about the responder.
//!
//! Deserialisation is strict (`deny_unknown_fields`), and no field has a hidden default: an
//! optional behaviour is written out as `null`. A persona is checked with
//! [`IkePersona::validate`] before use; it fails when it names an algorithm or group this
//! crate cannot compute, so that nothing misbehaves on the wire later.

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize};
use thiserror::Error;

use crate::codec::hex_bytes;
use crate::crypto::{DhGroup, EncrAlg, HashAlg, Integ};

/// Deserialises an `Option` field that must be present (possibly as `null`).
fn explicit<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(d)
}

/// The persona.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IkePersona {
    /// Name used in logs and events.
    pub name: String,
    /// Exchange types for which a request with an unknown major version gets
    /// `reactions.unknown_major_version`. Absent: any.
    #[serde(default)]
    pub version_reply_exchanges: Option<Vec<u8>>,
    /// IKEv1 behaviour, or `null` when the product does not answer IKEv1.
    #[serde(deserialize_with = "explicit")]
    pub ikev1: Option<V1Persona>,
    /// IKEv2 behaviour, or `null` when the product does not answer IKEv2.
    #[serde(deserialize_with = "explicit")]
    pub ikev2: Option<V2Persona>,
    /// How responder SPIs (IKEv1 responder cookies) are generated.
    pub responder_spi: SpiRule,
    /// Retransmission of the responder's last message while it waits for the next request.
    pub retransmission: Retransmission,
    /// Lifetime of a half-open exchange, refreshed by each accepted request.
    pub half_open_lifetime_ms: u64,
    /// Response delays.
    pub delays: Delays,
    /// NAT-traversal behaviour.
    pub nat_traversal: NatTraversal,
    /// Upper bound on bytes sent in answer to one datagram (initial response and all of its
    /// retransmissions) as a multiple of that datagram's size. A response or retransmission
    /// that would exceed it is not sent, and an event is emitted.
    pub max_amplification: f64,
    /// What happens when a request identical to the last one is received again.
    pub duplicate_request: DuplicatePolicy,
    /// Reactions to unacceptable or malformed input.
    pub reactions: Reactions,
    /// The header's length field is not compared with the datagram, which is parsed to its
    /// end. Absent: `false`, a mismatch is a malformed message.
    #[serde(default)]
    pub ignore_header_length: bool,
    /// Most half-open exchanges one source address may have before its further first
    /// messages (both versions) are dropped without an answer. It is checked after the
    /// IKEv2 cookie demand. Absent: no such limit beyond [`crate::Limits`].
    #[serde(default)]
    pub block_half_open_per_source: Option<usize>,
    /// A repeated first message is recognised whatever source port it comes from, and the
    /// stored response goes to that port. Absent: `false`, another port is another exchange.
    #[serde(default)]
    pub duplicate_first_any_port: bool,
    /// An IKE message longer than this (the receive buffer of the product) gets no answer.
    /// Absent: no bound beyond [`crate::codec::CodecLimits::max_message_len`].
    #[serde(default)]
    pub max_message_bytes: Option<usize>,
}

// ---------------------------------------------------------------------------------------------
// Shared building blocks
// ---------------------------------------------------------------------------------------------

/// Which side's order wins when several proposals or transforms are acceptable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelectionOrder {
    /// The first client proposal (wire order) acceptable to the persona.
    InitiatorOrder,
    /// The persona's most preferred proposal that the client offers.
    ResponderOrder,
}

/// A value taken from the request or replaced.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EchoOrZero {
    /// Copy the client's value.
    Echo,
    /// Send zero.
    Zero,
}

/// Responder SPI to put in a header.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpiChoice {
    /// Eight zero bytes.
    Zero,
    /// The value in the request header.
    Echo,
    /// A freshly generated responder SPI (per [`SpiRule`]).
    Generated,
    /// The value in the request header, or a generated one when that is zero.
    EchoOrGenerated,
}

/// Message identifier to put in a header.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageIdRule {
    Zero,
    Echo,
    Random,
}

/// A secret value (pre-shared key).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum SecretValue {
    Text(String),
    Hex(#[serde(with = "hex_bytes")] Vec<u8>),
}

impl SecretValue {
    /// Raw bytes.
    pub fn bytes(&self) -> Vec<u8> {
        match self {
            Self::Text(s) => s.as_bytes().to_vec(),
            Self::Hex(b) => b.clone(),
        }
    }
}

/// Value of an identification payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum IdValue {
    /// Text (FQDN, user FQDN, key identifier as text).
    Text(String),
    /// Raw bytes.
    Hex(#[serde(with = "hex_bytes")] Vec<u8>),
    /// The address the client contacted, as 4 or 16 bytes.
    LocalAddress,
}

/// Pre-shared keys known to the persona. The farm's [`rsh_base::AuthPolicy::known_password`]
/// (service `ike`) is consulted first; then `per_identity`; then `default`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PskConfig {
    #[serde(deserialize_with = "explicit")]
    pub default: Option<SecretValue>,
    pub per_identity: Vec<PskEntry>,
}

/// One identity with its key. For IKEv1 main mode the identity is the peer's IP address in
/// text form, since the key must be chosen before the identity is revealed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PskEntry {
    pub identity: String,
    pub psk: SecretValue,
    /// Identification type the identity must be given with (IKEv1 aggressive mode, IKEv2).
    /// Absent: any type.
    #[serde(default)]
    pub id_type: Option<u8>,
    /// `identity` is how the identity must end (`@example.test`), with something before it.
    /// Absent: `false`, the whole identity.
    #[serde(default)]
    pub suffix: bool,
    /// Letters of either case are the same. Absent: `false`, the bytes must be equal.
    #[serde(default)]
    pub ignore_case: bool,
}

impl PskEntry {
    /// Whether this entry is the key of `identity`, given with type `id_type`.
    pub(crate) fn covers(&self, identity: &[u8], id_type: Option<u8>) -> bool {
        let mine = self.identity.as_bytes();
        let tail = if self.suffix {
            // Something has to stand before the suffix.
            identity
                .len()
                .checked_sub(mine.len())
                .filter(|n| *n > 0)
                .and_then(|n| identity.get(n..))
        } else {
            Some(identity)
        };
        let name = tail.is_some_and(|t| {
            if self.ignore_case {
                t.eq_ignore_ascii_case(mine)
            } else {
                t == mine
            }
        });
        name && self.id_type.is_none_or(|t| id_type.is_none_or(|u| u == t))
    }
}

/// Bytes of padding added to an encrypted message, beyond what alignment requires.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaddingRule {
    /// Extra whole cipher blocks of padding.
    pub extra_blocks: u8,
    /// Content of the padding bytes.
    pub fill: PaddingFill,
    /// IKEv1 only: whether the last padding byte holds the padding length (IKEv2 always has a
    /// pad-length byte).
    pub v1_last_byte_is_length: bool,
    /// IKEv1 only: a plaintext that is already aligned still gets a whole block of padding.
    /// Absent: `false`, it gets none (implied when the last byte holds the length).
    #[serde(default)]
    pub v1_pad_when_aligned: bool,
}

/// Content of padding bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaddingFill {
    Zeros,
    /// 1, 2, 3, ...
    Incrementing,
    Random,
}

/// A condition on the request that decides whether an element is sent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Condition {
    /// IKEv1: a NAT-traversal variant was selected. IKEv2: the client sent NAT detection.
    NatT,
    /// The client's first message carried this vendor identifier.
    ClientVendorId(#[serde(with = "hex_bytes")] Vec<u8>),
    /// The client's first message carried a vendor identifier that starts with these bytes.
    ClientVendorIdPrefix(#[serde(with = "hex_bytes")] Vec<u8>),
    /// The client's request carried a notification of this type.
    ClientNotify(u16),
    /// The client's request carried a certificate request.
    ClientCertReq,
    /// The client's `IKE_AUTH` asked for a child SA (it carried an SA payload).
    ChildSaRequested,
    /// The client's `IKE_AUTH` carried a notification of this type.
    AuthNotify(u16),
    /// The client's `IKE_AUTH` carried a configuration request (`CFG_REQUEST`) with at least one
    /// of these attribute types.
    ConfigRequest(Vec<u16>),
    /// IKEv2: `SIGNATURE_HASH_ALGORITHMS` of the client's request lists one of these hash
    /// algorithms (RFC 7427 §4).
    ClientHashAlgorithm(Vec<u16>),
    /// IKEv1: the authentication method of the chosen transform, as the client wrote it, is one
    /// of these.
    AuthMethod(Vec<u64>),
    /// None of these conditions holds. (Unlike `not`, this can be written around a condition
    /// with a value: YAML allows one tag per node.)
    NoneOf(Vec<Condition>),
    Not(Box<Condition>),
    All(Vec<Condition>),
    Any(Vec<Condition>),
}

/// Data of a notification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum NotifyData {
    Empty,
    Hex(#[serde(with = "hex_bytes")] Vec<u8>),
    /// IKEv2 `NAT_DETECTION_SOURCE_IP` hash of the responder's address.
    NatDetectionSource,
    /// IKEv2 `NAT_DETECTION_DESTINATION_IP` hash of the client's address.
    NatDetectionDestination,
    /// The cookie computed per [`CookiePolicy`].
    Cookie,
    /// The selected Diffie-Hellman group as two bytes (`INVALID_KE_PAYLOAD`).
    PreferredGroup,
    /// The offending payload type as one byte (`UNSUPPORTED_CRITICAL_PAYLOAD`).
    OffendingPayloadType,
}

/// Retransmission schedule of one protocol version.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum RetransmitSchedule {
    None,
    /// Explicit intervals between consecutive transmissions.
    Intervals {
        intervals_ms: Vec<u64>,
        jitter_ms: u64,
    },
    /// `initial_ms`, then each interval multiplied by `factor`, capped at `max_interval_ms`.
    Exponential {
        initial_ms: u64,
        factor: f64,
        count: u32,
        max_interval_ms: u64,
        jitter_ms: u64,
    },
}

impl RetransmitSchedule {
    /// Interval before retransmission number `n` (0-based), without jitter.
    pub fn interval(&self, n: u32) -> Option<u64> {
        match self {
            Self::None => None,
            Self::Intervals { intervals_ms, .. } => {
                intervals_ms.get(usize::try_from(n).ok()?).copied()
            }
            Self::Exponential {
                initial_ms,
                factor,
                count,
                max_interval_ms,
                ..
            } => {
                if n >= *count {
                    return None;
                }
                let mut v = *initial_ms as f64;
                for _ in 0..n {
                    v *= *factor;
                    if v >= *max_interval_ms as f64 {
                        break;
                    }
                }
                Some((v.min(*max_interval_ms as f64)) as u64)
            }
        }
    }

    /// Jitter bound.
    pub fn jitter_ms(&self) -> u64 {
        match self {
            Self::None => 0,
            Self::Intervals { jitter_ms, .. } | Self::Exponential { jitter_ms, .. } => *jitter_ms,
        }
    }
}

/// Retransmission schedules per version.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Retransmission {
    pub v1: RetransmitSchedule,
    pub v2: RetransmitSchedule,
    /// The IKEv1 response kinds that are retransmitted. Absent: all of them.
    #[serde(default)]
    pub v1_kinds: Option<Vec<ResponseKind>>,
    /// Of an IKEv1 response made of several datagrams only the last one is retransmitted (a
    /// repeated request still gets all of them). Absent: `false`, all of them.
    #[serde(default)]
    pub v1_last_datagram_only: bool,
}

/// A delay drawn uniformly in `[min_ms, max_ms]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelayRange {
    pub min_ms: u64,
    pub max_ms: u64,
}

/// Kinds of response, for per-kind delays.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseKind {
    V1MainSa,
    V1MainKe,
    V1Aggressive,
    V1AuthResult,
    /// IKEv1 XAUTH and mode-config messages (transaction exchanges) and the final main-mode
    /// message that precedes them.
    V1Xauth,
    V2SaInit,
    V2Cookie,
    V2Auth,
    V2Informational,
    /// Any error notification from the reaction table.
    Reaction,
}

/// Response delays.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Delays {
    pub default: DelayRange,
    /// Overrides by response kind (may be empty).
    pub per_kind: BTreeMap<ResponseKind, DelayRange>,
}

impl Delays {
    /// Range for a kind.
    pub fn range(&self, kind: ResponseKind) -> DelayRange {
        self.per_kind.get(&kind).copied().unwrap_or(self.default)
    }
}

/// Behaviour on a repeated request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DuplicatePolicy {
    /// Send the last response again (counts against the amplification budget).
    ResendLastResponse,
    Ignore,
}

/// One input to the keyed-hash SPI rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpiInput {
    PeerAddress,
    PeerPort,
    LocalAddress,
    InitiatorSpi,
    /// Wall-clock time divided by `secs` (eight bytes, big-endian).
    TimeBucket {
        secs: u64,
    },
    /// Eight random bytes drawn for this SPI.
    Random,
}

/// Responder SPI generation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpiRule {
    pub method: SpiMethod,
    /// Bytes that overwrite the start of every generated SPI (may be empty).
    #[serde(with = "hex_bytes")]
    pub fixed_prefix: Vec<u8>,
}

/// How the variable part of a responder SPI is made.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum SpiMethod {
    /// Eight random bytes.
    Random,
    /// First eight bytes of `hash(inputs... | secret)`, with a per-process random secret.
    KeyedHash {
        hash: HashAlg,
        inputs: Vec<SpiInput>,
    },
}

/// NAT-traversal behaviour.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NatTraversal {
    /// IKEv1 NAT-traversal variants recognised from client vendor identifiers, in the
    /// persona's order of preference.
    pub v1_variants: Vec<V1NatTVariant>,
    pub v1_selection: SelectionOrder,
    /// Accept the exchange continuing from a new client port, or on the NAT-traversal port,
    /// and answer there.
    pub port_float: bool,
}

/// One IKEv1 NAT-traversal variant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1NatTVariant {
    /// The vendor identifier that announces it.
    #[serde(with = "hex_bytes")]
    pub client_vendor_id: Vec<u8>,
    /// Payload type used for NAT discovery with this variant.
    pub natd_payload_type: u8,
    /// Vendor identifier the responder sends back (by the `nat_t_vendor_id` element).
    #[serde(with = "hex_bytes")]
    pub response_vendor_id: Vec<u8>,
}

/// An accepted length in bytes, both ends included.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LengthRange {
    pub min: usize,
    pub max: usize,
}

impl LengthRange {
    /// Whether `len` is within the range.
    pub fn contains(&self, len: usize) -> bool {
        (self.min..=self.max).contains(&len)
    }
}

// ---------------------------------------------------------------------------------------------
// Message templates
// ---------------------------------------------------------------------------------------------

/// Which NAT discovery hash an IKEv1 NAT-D element carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NatDTarget {
    /// The client's address and port as seen by the responder.
    Remote,
    /// The responder's own address and port.
    Local,
}

/// One payload of a response template, in wire order, sent when `when` holds (always when
/// absent).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1Element {
    pub payload: V1Payload,
    #[serde(default)]
    pub when: Option<Condition>,
}

/// An IKEv1 payload kind. In YAML: `sa`, `!vendor_id "<hex>"`, `!nat_d remote`, ...
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum V1Payload {
    /// The selected security association (per [`V1SaResponse`]).
    Sa,
    KeyExchange,
    Nonce,
    /// The responder's identification (per [`V1Persona::identity`]).
    Identification,
    /// `HASH_R`.
    Hash,
    /// NAT discovery, with the selected variant's payload type and the negotiated hash.
    NatD(NatDTarget),
    /// The selected NAT-traversal variant's response vendor identifier.
    NatTVendorId,
    VendorId(#[serde(with = "hex_bytes")] Vec<u8>),
    CertRequest {
        encoding: u8,
        #[serde(with = "hex_bytes")]
        authority: Vec<u8>,
    },
    /// A certificate of the responder, as captured from the product (encoding 4 is X.509).
    Certificate {
        encoding: u8,
        #[serde(with = "hex_bytes")]
        data: Vec<u8>,
    },
    Notify {
        doi: u32,
        protocol_id: u8,
        notify_type: u16,
        #[serde(with = "hex_bytes")]
        spi: Vec<u8>,
        data: NotifyData,
    },
    /// Any payload, as raw bytes.
    Raw {
        payload_type: u8,
        #[serde(with = "hex_bytes")]
        body: Vec<u8>,
    },
}

/// An IKEv1 response message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1Template {
    /// Header version byte (0x10 for ISAKMP 1.0).
    pub version: u8,
    pub flags: u8,
    /// Byte after next-payload in every generic payload header.
    pub payload_header_byte: u8,
    pub payloads: Vec<V1Element>,
}

/// One payload of an IKEv2 response template, sent when `when` holds (always when absent).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V2Element {
    pub payload: V2Payload,
    #[serde(default)]
    pub when: Option<Condition>,
}

/// An IKEv2 payload kind.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum V2Payload {
    Sa,
    KeyExchange,
    Nonce,
    Notify {
        protocol_id: u8,
        notify_type: u16,
        #[serde(with = "hex_bytes")]
        spi: Vec<u8>,
        data: NotifyData,
    },
    VendorId(#[serde(with = "hex_bytes")] Vec<u8>),
    CertRequest {
        encoding: u8,
        #[serde(with = "hex_bytes")]
        authority: Vec<u8>,
    },
    /// A certificate of the responder, as captured from the product (encoding 4 is X.509).
    Certificate {
        encoding: u8,
        #[serde(with = "hex_bytes")]
        data: Vec<u8>,
    },
    /// The responder's identification (per [`V2AuthPersona::responder_id`]).
    IdentificationR,
    /// Responder AUTH computed with the persona's pre-shared key (method 2).
    AuthSharedKey,
    /// An EAP message. The identifier is drawn from the environment's randomness.
    Eap {
        code: u8,
        #[serde(deserialize_with = "explicit")]
        eap_type: Option<u8>,
        #[serde(with = "hex_bytes")]
        data: Vec<u8>,
    },
    Raw {
        payload_type: u8,
        #[serde(with = "hex_bytes")]
        body: Vec<u8>,
    },
}

/// An IKEv2 response message. Inside an IKE SA the payloads are carried in an encrypted
/// payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V2Template {
    /// Header version byte (0x20 for 2.0).
    pub version: u8,
    pub flags: u8,
    /// Byte after next-payload in every generic payload header (critical bit and reserved).
    pub payload_header_byte: u8,
    pub payloads: Vec<V2Element>,
}

// ---------------------------------------------------------------------------------------------
// IKEv1
// ---------------------------------------------------------------------------------------------

/// IKEv1 behaviour.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1Persona {
    pub main_mode: bool,
    pub aggressive_mode: bool,
    /// Acceptable phase-1 transforms, most preferred first.
    pub transforms: Vec<V1TransformPolicy>,
    pub selection: SelectionOrder,
    pub sa_response: V1SaResponse,
    /// Main mode, answer to the first message (SA).
    pub main_sa_response: V1Template,
    /// Main mode, answer to the second message (KE, nonce).
    pub main_ke_response: V1Template,
    /// Aggressive mode, answer to the first message.
    pub aggressive_response: V1Template,
    /// Length of the responder nonce.
    pub nonce_len: usize,
    pub identity: V1Identity,
    pub psk: PskConfig,
    /// Aggressive mode with an identity for which no key is known.
    pub unknown_identity: UnknownIdentity,
    /// Padding of encrypted responses.
    pub padding: PaddingRule,
    /// Fragmented messages (the IKEv1 fragmentation extension); absent or `null`: fragments
    /// are not reassembled.
    #[serde(default)]
    pub fragmentation: Option<V1Fragmentation>,
    /// How main mode chooses the pre-shared key; absent: by the peer's address.
    #[serde(default)]
    pub main_mode_psk: MainModePsk,
    /// XAUTH and mode-config after phase 1; absent or `null`: none, the persona's refusal
    /// follows phase 1.
    #[serde(default)]
    pub xauth: Option<V1Xauth>,
    /// Verification of main-mode signature authentication (RSA signatures, method 3, and
    /// ECDSA, methods 9 to 11) against the presented certificates. Absent: captured, never
    /// verified (the earlier behaviour).
    #[serde(default)]
    pub main_mode_signature: Option<SignatureAuth>,
    /// A first message with a non-zero message identifier or the encryption flag gets no
    /// answer. Absent: `false`, it is processed (or rejected as malformed).
    #[serde(default)]
    pub require_plain_first_message: bool,
    /// Allow group 31 (Curve25519) in IKEv1 transforms: no RFC defines it there, and
    /// products accept it under its IKEv2 number. Absent: `false`, it is refused at load.
    #[serde(default)]
    pub curve25519_group: bool,
    /// Accepted length of the initiator's nonce; another length is a malformed message.
    /// Absent: not checked.
    #[serde(default)]
    pub nonce_i_len: Option<LengthRange>,
    /// Authentication methods served in aggressive mode. A selected transform with another
    /// one is answered like an identity with no key (`unknown_identity`). Absent: every
    /// method of the transform policies.
    #[serde(default)]
    pub aggressive_auth_methods: Option<Vec<u64>>,
    /// Keys by identity for aggressive mode, in place of `psk` (which main mode, choosing its
    /// key before the identity is known, still uses). Absent: `psk`.
    #[serde(default)]
    pub aggressive_psk: Option<PskConfig>,
    /// A main-mode authentication message that cannot be decrypted leaves the exchange in
    /// place, and a repeat of it is answered again (with a fresh message identifier when the
    /// reaction uses one). Absent: `false`, the exchange is discarded.
    #[serde(default)]
    pub repeat_after_decryption_failure: bool,
    /// Answer a dead-peer-detection probe (RFC 3706 `R-U-THERE`) of a peer that proved its
    /// key. Absent: `false`, no answer.
    #[serde(default)]
    pub answer_dpd: bool,
    /// After an accepted phase 1 with no XAUTH to follow, the SA stays this long for probes
    /// and deletion, and no longer counts as half-open. Absent: discarded at once.
    #[serde(default)]
    pub established_lifetime_ms: Option<u64>,
    /// Overrides the persona's `duplicate_first_any_port` for IKEv1. Absent: that one.
    #[serde(default)]
    pub duplicate_first_any_port: Option<bool>,
    /// Methods, as the client wrote them in the chosen transform, with which main mode goes on
    /// after the key exchange message; another gets `unsupported_auth_method`. Absent: every
    /// method.
    #[serde(default)]
    pub key_exchange_auth_methods: Option<Vec<u64>>,
    /// Payloads looked at in the first main-mode message. Absent: none is refused or counted.
    #[serde(default)]
    pub first_message_rules: Option<PayloadRules>,
    /// As `first_message_rules`, for the second main-mode message from the initiator.
    #[serde(default)]
    pub key_exchange_rules: Option<PayloadRules>,
    /// As `first_message_rules`, for the first aggressive-mode message.
    #[serde(default)]
    pub aggressive_rules: Option<PayloadRules>,
    /// A first message whose initiator cookie is zero gets no answer. Absent: `false`.
    #[serde(default)]
    pub ignore_zero_initiator_cookie: bool,
    /// A security association whose proposals are all for protocol 0 (reserved), or which has
    /// none, is `no_proposal_chosen` and not `wrong_protocol`. Absent: `false`.
    #[serde(default)]
    pub reserved_protocol_is_no_proposal: bool,
    /// A first message with a proposal whose transform count is not the number of its
    /// transforms is malformed. Absent: `false`, the count is only reported.
    #[serde(default)]
    pub reject_transform_count_mismatch: bool,
    /// A main-mode message of a known exchange whose message identifier is not zero gets no
    /// answer and changes nothing. Absent: `false`, the identifier is not looked at.
    #[serde(default)]
    pub ignore_phase_1_message_id: bool,
    /// A DELETE sent in the clear does nothing, also before keys exist. Absent: `false`,
    /// before keys it is taken as it comes.
    #[serde(default)]
    pub ignore_clear_delete: bool,
    /// What the peer of an SA kept after phase 1 (see `established_lifetime_ms`) gets for
    /// requests other than informational ones. Absent: nothing.
    #[serde(default)]
    pub established: Option<V1Established>,
}

/// Requests in an ISAKMP SA that phase 1 (and XAUTH, where it runs) has completed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1Established {
    /// Answer to a quick mode request in an SA that had no XAUTH (no tunnel is ever built).
    pub quick_mode: Reaction,
    /// Answer to a quick mode or transaction message that does not decrypt to a payload chain
    /// with a right `HASH(1)`, with or without XAUTH before.
    pub unreadable: Reaction,
    /// Answer to a configuration request in an SA that had no XAUTH. Absent: none.
    #[serde(default)]
    pub mode_config: Option<V1ModeConfig>,
}

/// The transaction exchange a configuration request is answered with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1ModeConfig {
    /// Header version byte.
    pub version: u8,
    /// Header flags (the encryption flag is always added).
    pub flags: u8,
    /// Byte after next-payload in the hash and attribute payloads.
    pub payload_header_byte: u8,
    /// The reply.
    pub reply: V1CfgMessage,
}

/// What a product looks at in the payloads of a message beyond the ones it needs. The checks
/// run in the order of the fields.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PayloadRules {
    /// A message holding one of these gets no answer.
    #[serde(default)]
    pub ignored: Vec<u8>,
    /// A message holding an error notification (a type below 16384) gets no answer; status
    /// notifications are looked at like any other payload.
    #[serde(default)]
    pub ignored_errors: bool,
    /// A message holding one of these gets the reaction for an unexpected payload.
    #[serde(default)]
    pub refused: Vec<u8>,
    /// A message with more payloads of a type than this is malformed.
    #[serde(default)]
    pub limits: Vec<PayloadLimit>,
}

/// The most payloads of one type a message may hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PayloadLimit {
    pub payload_type: u8,
    pub max: u16,
}

/// The first payload limit of `limits` that `types` breaks.
pub(crate) fn over_limit(limits: &[PayloadLimit], types: impl Iterator<Item = u8>) -> bool {
    let mut count = [0u16; 256];
    for t in types {
        let n = &mut count[usize::from(t)];
        *n = n.saturating_add(1);
    }
    limits
        .iter()
        .any(|l| count[usize::from(l.payload_type)] > l.max)
}

/// IKEv1 fragmentation: the vendor extension (payload type 132) that splits a message into
/// fragments, each carrying a slice of the whole encoded message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1Fragmentation {
    /// Vendor identifiers by which an initiator announces support, matched as prefixes of the
    /// vendor identifiers of its first message. Fragments from an initiator that announced
    /// none are refused; empty: accepted from any initiator.
    #[serde(default)]
    pub client_vendor_ids: Vec<crate::event::HexBytes>,
    /// Largest fragment number accepted.
    pub max_fragments: u8,
    /// Responses longer than this (bytes of the IKE message) are sent as fragments to an
    /// initiator that announced support with one of `client_vendor_ids` (so never when that
    /// list is empty); `null` or absent: never. Fragments carry the response's header flags
    /// without the encryption bit.
    #[serde(default)]
    pub fragment_responses_over: Option<usize>,
    /// Byte after next-payload in the fragment payloads sent.
    #[serde(default)]
    pub payload_header_byte: u8,
    /// Fragment identifier of the first fragmented response of an exchange (incremented for
    /// the next ones); `null` or absent: random.
    #[serde(default)]
    pub first_fragment_id: Option<u16>,
}

/// How main mode chooses the pre-shared key. Main mode derives its keys before the identity
/// is revealed, so a key by identity can only be found by trying the candidates on the
/// encrypted identity message.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum MainModePsk {
    /// The entry of `psk.per_identity` whose identity is the peer's address in text form,
    /// else the default key.
    #[default]
    ByAddress,
    /// The address key, then the default key, then each `psk.per_identity` key in order, are
    /// tried on the encrypted identity message until one decrypts it to a valid payload chain;
    /// a per-identity key counts only when the identity it reveals is its entry's. At most
    /// `max_keys` keys are tried.
    ByIdentity { max_keys: usize },
}

/// XAUTH (draft-beaulieu-ike-xauth) and mode-config (draft-ietf-ipsec-isakmp-mode-cfg) after
/// phase 1. They run only after the farm's policy accepted the phase-1 proof (so the
/// initiator holds the group key), then the user name and password are captured in clear and
/// judged in turn. No tunnel is ever built: `finally` closes the flow.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1Xauth {
    /// Negotiated phase-1 authentication methods after which XAUTH runs (pre-shared-key
    /// methods only).
    pub auth_methods: Vec<u64>,
    /// Main mode: the responder's final phase-1 message, sent encrypted. Must contain
    /// `identification` and `hash` (`HASH_R`).
    pub main_final_response: V1Template,
    /// Header version byte of the transaction exchanges.
    pub version: u8,
    /// Header flags of the transaction exchanges (the encryption flag is always added).
    pub flags: u8,
    /// Byte after next-payload in the hash and attribute payloads.
    pub payload_header_byte: u8,
    /// The XAUTH request.
    pub request: V1CfgMessage,
    /// The status message after the farm's policy rejected the user's credentials.
    pub on_reject: V1CfgMessage,
    /// The status message after it accepted them.
    pub on_accept: V1CfgMessage,
    /// Answer to the initiator's mode-config request that follows an accepted XAUTH; `null`:
    /// none, `finally` follows the status acknowledgement.
    #[serde(deserialize_with = "explicit")]
    pub mode_config_reply: Option<V1CfgMessage>,
    /// What ends the flow: after a rejected status is acknowledged, and in answer to any
    /// request that follows the mode-config reply (quick mode, typically).
    pub finally: Reaction,
    /// Run XAUTH even when the farm's policy rejected the phase-1 proof, so that the user
    /// name and password are still captured from an initiator that holds the group key;
    /// absent: `false`, such an initiator gets `auth_rejected` at once.
    #[serde(default)]
    pub after_rejected_phase_1: bool,
    /// Answer to the acknowledgement of a rejected status. Absent: `finally`.
    #[serde(default)]
    pub after_rejection: Option<Reaction>,
    /// Addresses handed out to mode-config requests (`!pool_address` in `mode_config_reply`):
    /// the lowest one that no other exchange holds. An exchange keeps its address as long as it
    /// lasts.
    #[serde(default)]
    pub address_pool: Option<AddressPool>,
    /// Attributes of a mode-config request that make the reply carry data. The reply repeats
    /// each attribute of `mode_config_reply` of one of these types once for every time the
    /// request asked for it and holds the others once; a request that asked for none of them is
    /// answered with no attributes. Empty (the default): the reply is as written.
    #[serde(default)]
    pub mode_config_for: Vec<u16>,
    /// Further mode-config requests after the first reply are answered too. Absent: `false`,
    /// the next one gets `finally`.
    #[serde(default)]
    pub repeat_mode_config: bool,
    /// A quick mode request before XAUTH is over; the exchange is discarded. Absent:
    /// `finally`.
    #[serde(default)]
    pub early_quick_mode: Option<Reaction>,
    /// After `finally` answered a request of an accepted user, the SA stays (dead-peer
    /// detection is still answered). Absent: `false`, it is discarded.
    #[serde(default)]
    pub keep_after_finally: bool,
}

/// A range of IPv4 addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressPool {
    pub first: std::net::Ipv4Addr,
    pub count: u16,
}

/// A configuration message of a transaction exchange.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1CfgMessage {
    /// 1 request, 2 reply, 3 set, 4 acknowledge.
    pub cfg_type: u8,
    /// Reserved byte after the message type; absent: zero.
    #[serde(default)]
    pub reserved: u8,
    pub identifier: CfgIdentifier,
    /// Attributes in wire order.
    pub attributes: Vec<V1CfgAttribute>,
}

/// Identifier field of a configuration message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum CfgIdentifier {
    /// Drawn from the environment's randomness.
    Random,
    /// The identifier of the initiator's message being answered.
    Echo,
    Fixed(u16),
}

/// One data attribute of a configuration message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1CfgAttribute {
    pub attr_type: u16,
    pub value: CfgValue,
}

/// Value of a configuration attribute: the short (type/value) form, or the variable form with
/// these bytes (empty in a request).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum CfgValue {
    /// The address of the exchange from `V1Xauth::address_pool` (four bytes).
    PoolAddress,
    Short(u16),
    Hex(#[serde(with = "hex_bytes")] Vec<u8>),
    Text(String),
}

/// IKEv1 responder identification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1Identity {
    pub id_type: u8,
    pub protocol: u8,
    pub port: u16,
    pub value: IdValue,
}

/// Reaction to an aggressive-mode identity with no known key.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum UnknownIdentity {
    /// Answer normally with a hash computed from a random key drawn per exchange.
    RespondWithRandomKey,
    /// React per the given entry.
    React(Reaction),
    /// As `react` with an unencrypted IKEv1 notification, in the form YAML can express
    /// (`!notify_v1 {...}`; a tagged value cannot sit inside `!react`).
    NotifyV1(V1NotifySpec),
}

impl UnknownIdentity {
    /// The reaction to send; `None` when the exchange goes on with a random key.
    pub(crate) fn reaction(&self) -> Option<Reaction> {
        match self {
            Self::RespondWithRandomKey => None,
            Self::React(r) => Some(r.clone()),
            Self::NotifyV1(n) => Some(Reaction::NotifyV1(n.clone())),
        }
    }
}

/// One acceptable IKEv1 phase-1 transform family.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1TransformPolicy {
    /// Transform identifiers (1 = KEY_IKE).
    pub transform_ids: Vec<u8>,
    /// Accept a transform whatever its identifier. Absent: `false`, only `transform_ids`.
    #[serde(default)]
    pub any_transform_id: bool,
    pub encryption: Vec<V1Cipher>,
    /// Hash algorithm attribute values.
    pub hash: Vec<u64>,
    /// Authentication method attribute values.
    pub auth_method: Vec<u64>,
    /// Group description attribute values.
    pub group: Vec<u64>,
    /// Largest acceptable lifetime in seconds, or `null` for any.
    #[serde(deserialize_with = "explicit")]
    pub max_lifetime_s: Option<u64>,
    /// Whether attributes the persona does not know make the transform unacceptable.
    pub reject_unknown_attributes: bool,
}

/// An IKEv1 cipher with its key length attribute (`null` when the attribute must be absent).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1Cipher {
    pub id: u64,
    #[serde(deserialize_with = "explicit")]
    pub key_length: Option<u64>,
}

/// Layout of the IKEv1 SA payload sent back.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1SaResponse {
    /// Situation: the client's, or these bytes.
    pub situation: SituationRule,
    /// Proposal SPI: the client's, or none.
    pub proposal_spi: EchoOrEmpty,
    /// Reserved bytes of the proposal and transform substructures.
    pub reserved: EchoOrZero,
    /// Transform number: the client's, or this value.
    pub transform_number: NumberRule,
    /// A proposal or transform number of 0 that would be echoed is sent as this instead.
    /// Absent: echoed.
    #[serde(default)]
    pub zero_number_as: Option<u8>,
    /// Which proposal SPIs `proposal_spi: echo` sends back, and at what length. Absent: every
    /// SPI, as it came.
    #[serde(default)]
    pub spi_echo: Option<SpiEcho>,
    pub attributes: V1AttributeRule,
    /// Domain of interpretation sent; absent: the client's.
    #[serde(default)]
    pub doi: Option<u32>,
    /// Transform identifier sent; absent: the client's.
    #[serde(default)]
    pub transform_id: Option<u8>,
}

/// Situation field rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum SituationRule {
    Echo,
    Fixed(#[serde(with = "hex_bytes")] Vec<u8>),
}

/// SPI rule for a returned proposal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EchoOrEmpty {
    Echo,
    Empty,
}

/// The SPIs an echo sends back. An SPI of zeros only is dropped like one of another length.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpiEcho {
    /// Lengths of the SPIs sent back; others are dropped.
    pub lengths: Vec<u8>,
    /// Zero bytes are appended up to this length.
    pub pad_to: u8,
}

/// Number rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum NumberRule {
    Echo,
    Fixed(u8),
}

/// Attribute list of the returned transform.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum V1AttributeRule {
    /// The client's attributes verbatim (types, order, forms, values).
    Echo,
    /// The client's attributes of the listed types, in this order; others dropped.
    Rebuild {
        order: Vec<u16>,
        lifetime: LifetimeRule,
    },
    /// The transform is written anew from what was understood of it.
    Canonical(CanonicalTransform),
}

/// A transform written from the values understood: the listed attribute types in this order,
/// each at most once, each number in its shortest form (type/value up to 16 bits, four bytes
/// up to 32) however the client encoded it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalTransform {
    /// Attribute types in the order sent (11 is the life type and 12 the life duration).
    pub order: Vec<u16>,
    /// The lifetime is the client's pair in seconds (life type 1), other kinds are dropped.
    /// Without one, this duration is sent with life type 1; `null`: neither is sent.
    #[serde(deserialize_with = "explicit")]
    pub lifetime_when_absent: Option<u16>,
    /// Key length added for a cipher whose transform has none.
    pub key_length_when_absent: Vec<KeyLengthDefault>,
    /// Authentication method values sent back as they are.
    pub known_auth_methods: Vec<u64>,
    /// What any other authentication method is sent back as.
    pub auth_method_otherwise: u16,
    /// A key length of zero is one that is absent. Absent: `false`.
    #[serde(default)]
    pub key_length_zero_is_absent: bool,
    /// A lifetime written with more than four bytes is read as its last four. Absent: `false`,
    /// it comes back as sent.
    #[serde(default)]
    pub long_lifetime_truncated: bool,
}

/// The key length assumed for one encryption algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyLengthDefault {
    pub cipher: u64,
    pub bits: u16,
}

/// Life-duration attribute in a rebuilt transform.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum LifetimeRule {
    Echo,
    /// Replace the value; `long_form` selects the type/length/value form (four bytes).
    Replace {
        seconds: u32,
        long_form: bool,
    },
}

// ---------------------------------------------------------------------------------------------
// IKEv2
// ---------------------------------------------------------------------------------------------

/// IKEv2 behaviour.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V2Persona {
    /// Acceptable IKE SA proposals, most preferred first.
    pub proposals: Vec<V2ProposalPolicy>,
    pub selection: SelectionOrder,
    /// Use the group of the client's KE payload when the selected proposal also allows it,
    /// instead of answering `INVALID_KE_PAYLOAD`.
    pub accept_client_ke_group: bool,
    pub sa_response: V2SaResponse,
    pub sa_init_response: V2Template,
    /// Length of the responder nonce.
    pub nonce_len: usize,
    pub cookies: CookiePolicy,
    pub fragmentation: V2Fragmentation,
    pub auth: V2AuthPersona,
    /// Answer to an INFORMATIONAL request inside a half-open SA (often empty).
    pub informational_response: V2Template,
    pub padding: PaddingRule,
    /// Reserved field of the key exchange payload sent; absent: zero.
    #[serde(default)]
    pub ke_reserved: u16,
    /// Accepted length of the initiator's nonce; another length is invalid syntax. Absent:
    /// not checked.
    #[serde(default)]
    pub nonce_i_len: Option<LengthRange>,
    /// A second SA, KE or nonce payload in `IKE_SA_INIT` is invalid syntax. Absent: `false`,
    /// the first one counts.
    #[serde(default)]
    pub reject_repeated_payloads: bool,
    /// A proposal with a transform type other than ENCR, PRF, INTEG and KE is unacceptable.
    /// An additional key exchange (types 6 to 12, RFC 9370) is tolerated when the proposal
    /// also offers NONE (identifier 0) of that type. Absent: `false`, other types are
    /// ignored.
    #[serde(default)]
    pub reject_other_transform_types: bool,
    /// An `IKE_SA_INIT` request without the initiator flag, with a non-zero message
    /// identifier or with a zero initiator SPI gets no answer. Absent: `false`.
    #[serde(default)]
    pub require_initial_header: bool,
    /// Payloads inside an encrypted payload that do not parse are invalid syntax, and an
    /// unknown one marked critical is refused as such. Absent: `false`, they are only
    /// reported.
    #[serde(default)]
    pub reject_bad_inner_chain: bool,
    /// Payload types that get an `IKE_SA_INIT` request no answer (a payload that belongs
    /// inside the encrypted payload, found in the clear). Absent: none.
    #[serde(default)]
    pub silent_sa_init_payloads: Vec<u8>,
    /// Payload types that make an `IKE_SA_INIT` request invalid syntax. Absent: none.
    #[serde(default)]
    pub invalid_sa_init_payloads: Vec<u8>,
    /// A proposal whose transform count is not the number of its transforms is invalid
    /// syntax. Absent: `false`, the count is only reported.
    #[serde(default)]
    pub reject_transform_count_mismatch: bool,
    /// A Curve25519 value whose shared secret is all zero (a low-order point) is answered
    /// with that secret. Absent: `false`, the key exchange is refused (RFC 8031).
    #[serde(default)]
    pub accept_zero_shared_secret: bool,
    /// An `IKE_SA_INIT` request with more payloads of a type than this is invalid syntax.
    #[serde(default)]
    pub sa_init_limits: Vec<PayloadLimit>,
    /// Checks on the proposals of `IKE_SA_INIT`. Absent: none.
    #[serde(default)]
    pub proposal_rules: Option<ProposalRules>,
    /// Lengths that the data of some notifications in `IKE_SA_INIT` must have, else invalid
    /// syntax.
    #[serde(default)]
    pub notify_data_rules: Vec<NotifyDataRule>,
    /// A request in an IKE SA without the initiator flag, or with the response flag, gets no
    /// answer. Absent: `false`.
    #[serde(default)]
    pub require_request_flags: bool,
    /// An authentic request whose content is wrong (padding, fragment number, payload chain) is
    /// answered with `invalid_syntax` and the IKE SA ends. Absent: `false`: bad padding and
    /// fragment numbers get no answer, and the SA stays after a bad payload chain.
    #[serde(default)]
    pub close_on_invalid_request: bool,
    /// An encrypted payload with nothing in it, so that there is no checksum to test, is
    /// answered with `invalid_syntax` and the IKE SA ends. Absent: `false`, no answer.
    #[serde(default)]
    pub refuse_empty_encrypted: bool,
    /// Payload types a `CREATE_CHILD_SA` request in an established IKE SA must hold. One
    /// without any of them is an invalid request (see `close_on_invalid_request`). Absent:
    /// none is looked for.
    #[serde(default)]
    pub create_child_sa_required: Vec<u8>,
    /// Notifications of an `INFORMATIONAL` request whose data comes back in the answer (the
    /// last of each type, if it has data), after the payloads of `informational_response`.
    #[serde(default)]
    pub informational_echo: Vec<u16>,
    /// Notifications of an `INFORMATIONAL` request that end the IKE SA after the answer.
    #[serde(default)]
    pub informational_close: Vec<u16>,
    /// Neither a delete of the IKE SA nor an `informational_close` notification ends an SA
    /// that has not completed `IKE_AUTH`. Absent: `false`, it does.
    #[serde(default)]
    pub half_open_survives_delete: bool,
    /// An `INFORMATIONAL` request holding a NAT detection notification is answered with the
    /// responder's own source and destination hashes, before the echoed notifications.
    /// Absent: `false`.
    #[serde(default)]
    pub informational_nat_detection: bool,
    /// `refuse_empty_encrypted` does not apply with an AEAD cipher: no answer, the SA stays.
    #[serde(default)]
    pub ignore_empty_aead: bool,
    /// Nor to an empty encrypted payload that follows another payload in the message.
    #[serde(default)]
    pub ignore_empty_after_payload: bool,
    /// An `IKE_AUTH` request with more payloads of a type than this is invalid syntax.
    #[serde(default)]
    pub auth_limits: Vec<PayloadLimit>,
}

/// Checks on the IKE proposals of `IKE_SA_INIT`, before one is chosen.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposalRules {
    /// Proposal number 0 is invalid syntax.
    #[serde(default)]
    pub refuse_number_zero: bool,
    /// Two proposals with one number: `no_proposal_chosen`.
    #[serde(default)]
    pub refuse_repeated_numbers: bool,
    /// SPI sizes allowed in a proposal for the IKE SA (else invalid syntax). Empty: any.
    #[serde(default)]
    pub spi_sizes: Vec<u8>,
    /// A proposal numbered lower than the one before it is invalid syntax.
    #[serde(default)]
    pub refuse_decreasing_numbers: bool,
    /// A PRF, integrity or group transform with a key length attribute matches nothing.
    /// Absent: `false`, the attribute is not looked at.
    #[serde(default)]
    pub key_length_only_on_encryption: bool,
}

/// The length the data of one notification type must have.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotifyDataRule {
    pub notify_type: u16,
    /// The exact length, when set.
    #[serde(default)]
    pub length: Option<u16>,
    /// The length is a multiple of this, when set.
    #[serde(default)]
    pub multiple_of: Option<u16>,
}

/// One acceptable IKEv2 proposal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V2ProposalPolicy {
    pub encr: Vec<V2Cipher>,
    pub prf: Vec<u16>,
    /// Empty for AEAD ciphers.
    pub integ: Vec<u16>,
    pub dh: Vec<u16>,
}

/// An IKEv2 cipher with its key length attribute (`null` when absent).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V2Cipher {
    pub id: u16,
    #[serde(deserialize_with = "explicit")]
    pub key_length: Option<u64>,
}

/// Layout of the IKEv2 SA payload sent back.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V2SaResponse {
    /// Order of transform types in the response, or the client's order.
    pub transform_order: TransformOrder,
    pub proposal_spi: EchoOrEmpty,
    pub reserved: EchoOrZero,
    /// Key-length attribute: the client's bytes, or rebuilt in short form.
    pub key_length: KeyLengthRule,
}

/// Transform order rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum TransformOrder {
    ClientOrder,
    /// Transform types in this order (1 ENCR, 2 PRF, 3 INTEG, 4 KE).
    Fixed(Vec<u8>),
}

/// Key-length attribute rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyLengthRule {
    /// Every attribute of a chosen transform comes back as sent.
    Echo,
    /// As `echo`, with a key length sent in the long form rewritten short.
    Short,
    /// Only the key length comes back, as sent; other attributes are dropped.
    Only,
    /// Only the first key length comes back, written in the short form.
    OnlyShort,
}

/// When a cookie is demanded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum CookieDemand {
    Never,
    Always,
    /// When at least this many IKEv2 exchanges are half open.
    HalfOpenAtLeast(usize),
}

/// An input to the cookie hash, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CookieInput {
    NonceI,
    PeerAddress,
    PeerPort,
    InitiatorSpi,
    LocalAddress,
}

/// Cookie (anti-clogging) behaviour, RFC 7296 §2.6.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CookiePolicy {
    pub demand: CookieDemand,
    /// Hash over `inputs | secret`.
    pub hash: HashAlg,
    /// Leading bytes identifying the secret's version (0 to 4).
    pub version_id_len: u8,
    /// Total cookie length (version identifier plus truncated hash).
    pub length: usize,
    pub inputs: Vec<CookieInput>,
    /// Secret rotation period.
    pub secret_rotation_s: u64,
    /// Whether a cookie made with the previous secret is still accepted.
    pub accept_previous_secret: bool,
    /// The cookie-demand response (its notify data should be `cookie`).
    pub response: Reaction,
    /// Also demand a cookie from a source that has this many half-open IKEv2 exchanges.
    #[serde(default)]
    pub per_source_at_least: Option<usize>,
    /// The cookie starts with the time it was made (four bytes, little-endian seconds)
    /// instead of the secret's version, and expires. Needs `version_id_len: 4`.
    #[serde(default)]
    pub time_prefix: Option<CookieTime>,
    /// Only the cookie's own length of the presented data is compared, whatever follows it.
    #[serde(default)]
    pub accept_trailing_bytes: bool,
    /// The cookie counts only as the first payload of the request.
    #[serde(default)]
    pub first_payload_only: bool,
    /// Demand (and check) the cookie before the payloads are validated, so that a request the
    /// responder could not use is asked for one too. Absent: `false`, after validation.
    #[serde(default)]
    pub before_validation: bool,
    /// Cookies are still demanded from a source this long after a request of it met a
    /// threshold. Absent: `0`, only while a threshold is met.
    #[serde(default)]
    pub hold_ms: u64,
}

/// The clock of a cookie's time prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CookieTime {
    /// Added to the responder's uptime, so that the value looks like a host that has been up
    /// for a while.
    pub offset_s: u32,
    /// Age up to which a cookie is accepted.
    pub lifetime_s: u32,
}

/// IKEv2 fragmentation (RFC 7383).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V2Fragmentation {
    /// Whether fragmented requests are reassembled (the announcement is an element of
    /// `sa_init_response`).
    pub accept: bool,
    /// Largest total-fragments value accepted.
    pub max_fragments: u16,
    /// Encrypted responses longer than this (bytes of the whole IKE message) are sent as
    /// fragments (RFC 7383 §2.5) to an initiator that sent `IKEV2_FRAGMENTATION_SUPPORTED`;
    /// `null` or absent: never.
    #[serde(default)]
    pub fragment_responses_over: Option<usize>,
    /// Fragments of a request in an established IKE SA are ignored. Absent: `false`, they
    /// are reassembled like those of `IKE_AUTH`.
    #[serde(default)]
    pub ignore_when_established: bool,
    /// Before authentication, a fragment with no data or with numbers that cannot be is
    /// answered with `invalid_syntax` without its checksum being looked at, and the IKE SA
    /// ends. Absent: `false`, only a fragment that passes the checksum is judged.
    #[serde(default)]
    pub refuse_impossible_unverified: bool,
}

/// IKEv2 authentication behaviour.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V2AuthPersona {
    pub responder_id: V2Identity,
    pub psk: PskConfig,
    /// Answer after the farm's policy rejected the attempt.
    pub on_reject: V2Template,
    /// Answer after the farm's policy accepted it (still a refusal: no child SA is built).
    ///
    /// An `identification_r` and `auth_shared_key` pair here is filled in only when the
    /// initiator proved the configured pre-shared key, with which the responder then signs.
    /// A template holding `auth_shared_key` is replaced by `on_reject` when it did not.
    pub on_accept: V2Template,
    /// An `IDr` in `IKE_AUTH` that is not `responder_id` is refused with `on_reject`,
    /// whatever the key. Absent: `false`, it is only reported.
    #[serde(default)]
    pub require_responder_id_match: bool,
    /// `require_responder_id_match` takes letters of either case as the same, and the
    /// initiator's spelling is the one sent back. Absent: `false`.
    #[serde(default)]
    pub responder_id_ignore_case: bool,
    /// An `IDr` of one of these types asks for no particular responder, so
    /// `require_responder_id_match` accepts it.
    #[serde(default)]
    pub responder_id_any_types: Vec<u8>,
    /// After `on_accept` the IKE SA stays this long, answering `INFORMATIONAL` requests (a
    /// delete removes it). It then no longer counts as half-open. Absent: discarded at once.
    #[serde(default)]
    pub established_lifetime_ms: Option<u64>,
    /// Answer when the client sent no AUTH payload (asks for EAP) and `eap` is `null`.
    pub no_auth_payload: V2Template,
    /// EAP flow when the client asks for EAP, or `null`.
    #[serde(deserialize_with = "explicit")]
    pub eap: Option<V2EapFlow>,
    /// Verification of signature `AUTH` (methods 1, 9, 10, 11 and the RFC 7427 method 14)
    /// against the presented certificates. Absent: captured, never verified, and the farm's
    /// policy decides (the earlier behaviour).
    #[serde(default)]
    pub signature: Option<SignatureAuth>,
}

/// Verification of certificate-based signature authentication and the answer to each
/// verdict.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureAuth {
    /// Trust anchors: PEM certificates (an entry may hold several blocks) or one DER
    /// certificate as hex. A chain is trusted when it ends at a certificate signed by, or
    /// equal to, one of them.
    #[serde(default)]
    pub trust_anchors: Vec<String>,
    /// Check every certificate's validity period against the clock.
    pub check_validity: bool,
    /// Most certificates of the presented chain examined, the end entity included.
    pub max_chain: usize,
    /// Signature verified with the end-entity key and the chain trusted.
    pub on_valid: SignatureAnswer,
    /// Signature verified, but the chain is not anchored or a certificate is out of its
    /// validity period.
    pub on_untrusted: SignatureAnswer,
    /// Signature does not verify with the end-entity key.
    pub on_invalid: SignatureAnswer,
    /// Nothing to verify with: no certificate, an unparsable one, or an algorithm not served.
    pub on_unverifiable: SignatureAnswer,
}

/// What the responder does after a signature verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureAnswer {
    /// Ask the farm's policy, with the verdict as `matches_persona_key`.
    Policy,
    /// Answer as a rejection (`on_reject` / `auth_rejected`) without asking the policy.
    Reject,
    /// Answer as an acceptance (`on_accept` / `auth_accepted`) without asking the policy.
    Accept,
}

/// IKEv2 responder identification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V2Identity {
    pub id_type: u8,
    pub value: IdValue,
}

/// EAP flow: first answer (typically IDr, AUTH and an EAP request for the identity), then the
/// client's EAP response is captured and `on_reject` or `on_accept` follows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V2EapFlow {
    pub first_response: V2Template,
}

// ---------------------------------------------------------------------------------------------
// Reactions
// ---------------------------------------------------------------------------------------------

/// What follows an unacceptable input. In YAML: `silence`, `!notify_v1 {...}` or
/// `!notify_v2 {...}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Reaction {
    /// No response.
    Silence,
    /// An unencrypted IKEv1 informational message.
    NotifyV1(V1NotifySpec),
    /// An IKEv2 message with one notification (encrypted when sent inside an IKE SA that has
    /// keys and `encrypted` is set).
    NotifyV2(V2NotifySpec),
    /// An IKEv1 informational message that deletes the ISAKMP SA, protected with the
    /// phase-1 keys (nothing is sent without them).
    DeleteV1(V1DeleteSpec),
}

/// IKEv1 deletion of the ISAKMP SA (RFC 2408 §3.15): `HDR*, HASH(1), D`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1DeleteSpec {
    pub version: u8,
    pub flags: u8,
    pub payload_header_byte: u8,
    pub doi: u32,
    pub protocol_id: u8,
}

/// IKEv1 notification message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1NotifySpec {
    pub version: u8,
    pub exchange_type: u8,
    pub flags: u8,
    pub message_id: MessageIdRule,
    pub responder_spi: SpiChoice,
    pub payload_header_byte: u8,
    pub doi: u32,
    pub protocol_id: u8,
    /// Notify SPI: both cookies (16 bytes), or these bytes.
    pub spi: NotifySpi,
    pub notify_type: u16,
    pub data: NotifyData,
    /// Inside an exchange with keys: encrypt, with a leading HASH(1) payload.
    pub encrypted: bool,
    /// A `HASH` payload of random bytes, as long as the digest of the hash negotiated for the
    /// exchange, goes before the notification, unencrypted (for a refusal sent after the SA
    /// was chosen). Absent: `false`.
    #[serde(default)]
    pub random_hash: bool,
}

/// Notify SPI rule for IKEv1.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum NotifySpi {
    Cookies,
    Fixed(#[serde(with = "hex_bytes")] Vec<u8>),
}

/// IKEv2 notification message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V2NotifySpec {
    pub version: u8,
    pub flags: u8,
    pub responder_spi: SpiChoice,
    pub message_id: MessageIdRule,
    /// Exchange type: the request's, or this value.
    pub exchange_type: NumberRule,
    pub payload_header_byte: u8,
    pub protocol_id: u8,
    #[serde(with = "hex_bytes")]
    pub spi: Vec<u8>,
    pub notify_type: u16,
    pub data: NotifyData,
    pub encrypted: bool,
    /// Also set the initiator flag (0x08) when the request did not carry it: the flag then
    /// says which side of the SA the responder is. Absent: `flags` as given.
    #[serde(default)]
    pub mirror_initiator_flag: bool,
}

/// Reactions shared by both versions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reactions {
    /// A major version other than 1 or 2.
    pub unknown_major_version: Reaction,
    /// An IKEv1 message when `ikev1` is `null`.
    pub v1_not_supported: Reaction,
    /// An IKEv2 message when `ikev2` is `null`.
    pub v2_not_supported: Reaction,
    pub v1: V1Reactions,
    pub v2: V2Reactions,
}

/// IKEv1 reaction table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V1Reactions {
    /// Exchange type not offered (quick mode before phase 1, disabled main or aggressive mode).
    pub unsupported_exchange: Reaction,
    pub no_proposal_chosen: Reaction,
    /// Missing or malformed payloads.
    pub malformed: Reaction,
    /// Non-zero responder cookie that matches no exchange.
    pub invalid_cookie: Reaction,
    /// Key exchange group or length does not match the selected transform.
    pub invalid_key_exchange: Reaction,
    /// Encrypted message that does not decrypt to a valid payload chain.
    pub decryption_failed: Reaction,
    /// After the farm's policy rejected the attempt.
    pub auth_rejected: Reaction,
    /// After the farm's policy accepted it (no phase 2 is offered).
    pub auth_accepted: Reaction,
    /// The expensive-work budget is exhausted.
    pub overload: Reaction,
    /// A required payload is absent from the second main-mode or the first aggressive-mode
    /// message. Absent: `malformed`.
    #[serde(default)]
    pub missing_payload: Option<Reaction>,
    /// The third main-mode message arrives unencrypted. Absent: it is read as it is.
    #[serde(default)]
    pub unencrypted_auth: Option<Reaction>,
    /// A security association with no ISAKMP proposal (protocol 1). Absent:
    /// `no_proposal_chosen`.
    #[serde(default)]
    pub wrong_protocol: Option<Reaction>,
    /// A third aggressive-mode message whose hash is wrong, after the farm's policy refused
    /// it. Absent: `auth_rejected`.
    #[serde(default)]
    pub aggressive_rejected: Option<Reaction>,
    /// A third aggressive-mode message the farm's policy accepted. Absent: `auth_accepted`.
    #[serde(default)]
    pub aggressive_accepted: Option<Reaction>,
    /// The key exchange message after a transform with a method outside
    /// `key_exchange_auth_methods`. Absent: `no_proposal_chosen`.
    #[serde(default)]
    pub unsupported_auth_method: Option<Reaction>,
    /// A payload named in a `refused` rule. Absent: `malformed`.
    #[serde(default)]
    pub unexpected_payload: Option<Reaction>,
    /// An encrypted authentication message whose body is empty or not a whole number of blocks.
    /// Absent: `decryption_failed`.
    #[serde(default)]
    pub bad_ciphertext_length: Option<Reaction>,
}

impl V1Reactions {
    /// The reaction to a key exchange message that cannot be read, with its name.
    pub(crate) fn unreadable(&self) -> (&Reaction, &'static str) {
        match &self.missing_payload {
            Some(r) => (r, "missing_payload"),
            None => (&self.malformed, "malformed"),
        }
    }
}

/// IKEv2 reaction table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V2Reactions {
    pub unsupported_exchange: Reaction,
    pub no_proposal_chosen: Reaction,
    /// KE group differs from the selected one (data: `preferred_group`).
    pub invalid_ke_payload: Reaction,
    /// Missing or malformed payloads.
    pub invalid_syntax: Reaction,
    /// Request for an IKE SA that does not exist.
    pub invalid_spi: Reaction,
    /// Unknown payload with the critical bit (data: `offending_payload_type`).
    pub unsupported_critical_payload: Reaction,
    /// A cookie that does not verify.
    pub bad_cookie: Reaction,
    /// Encrypted payload whose checksum does not verify.
    pub integrity_failed: Reaction,
    pub overload: Reaction,
    /// Key exchange data that is no value of the selected group (wrong length, out of range,
    /// not on the curve). Absent: `invalid_syntax`.
    #[serde(default)]
    pub invalid_key_exchange: Option<Reaction>,
    /// `CREATE_CHILD_SA` before `IKE_AUTH`, after which the IKE SA is discarded. Absent:
    /// `unsupported_exchange`, and the SA stays.
    #[serde(default)]
    pub early_child_sa: Option<Reaction>,
    /// `CREATE_CHILD_SA` in an SA kept after `IKE_AUTH`. Absent: `unsupported_exchange`.
    #[serde(default)]
    pub established_child_sa: Option<Reaction>,
    /// An `IKE_AUTH` whose payloads parse but hold no `IDi`. Absent: `invalid_syntax`.
    #[serde(default)]
    pub missing_identity: Option<Reaction>,
    /// A message of a known IKE SA that is not encrypted. Absent: `invalid_syntax`.
    #[serde(default)]
    pub unprotected_in_sa: Option<Reaction>,
    /// An `IKE_SA_INIT` request inside an established IKE SA. Absent:
    /// `unsupported_exchange`.
    #[serde(default)]
    pub sa_init_in_sa: Option<Reaction>,
    /// A `CREATE_CHILD_SA` request with a `REKEY_SA` notification in an established IKE SA:
    /// no child SA exists. The notification sent takes the protocol and SPI of that
    /// `REKEY_SA`. Absent: as `established_child_sa`.
    #[serde(default)]
    pub rekey_unknown_child: Option<Reaction>,
}

// ---------------------------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------------------------

/// A persona that cannot be used.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[error("invalid IKE persona at {path}: {reason}")]
pub struct PersonaError {
    pub path: String,
    pub reason: String,
}

fn err(path: &str, reason: impl Into<String>) -> PersonaError {
    PersonaError {
        path: path.to_owned(),
        reason: reason.into(),
    }
}

/// Largest delay, interval or lifetime accepted (ten minutes).
const MAX_MS: u64 = 600_000;

impl IkePersona {
    /// Checks internal consistency and that every algorithm and group can be computed.
    pub fn validate(&self) -> Result<(), PersonaError> {
        if self.ikev1.is_none() && self.ikev2.is_none() {
            return Err(err("ikev1/ikev2", "at least one version must be enabled"));
        }
        if !(self.max_amplification.is_finite() && self.max_amplification > 0.0) {
            return Err(err("max_amplification", "must be a positive number"));
        }
        if self.half_open_lifetime_ms == 0 || self.half_open_lifetime_ms > MAX_MS {
            return Err(err("half_open_lifetime_ms", "must be in 1..=600000"));
        }
        if self.responder_spi.fixed_prefix.len() > 7 {
            return Err(err("responder_spi.fixed_prefix", "at most 7 bytes"));
        }
        if let SpiMethod::KeyedHash { inputs, .. } = &self.responder_spi.method
            && inputs
                .iter()
                .any(|i| matches!(i, SpiInput::TimeBucket { secs: 0 }))
        {
            return Err(err("responder_spi", "time bucket must be positive"));
        }
        if let SpiMethod::KeyedHash { hash, .. } = &self.responder_spi.method
            && !hash.is_hash()
        {
            return Err(err("responder_spi.method.hash", "must be a hash function"));
        }
        check_delay("delays.default", self.delays.default)?;
        for (k, d) in &self.delays.per_kind {
            check_delay(&format!("delays.per_kind.{k:?}"), *d)?;
        }
        check_schedule("retransmission.v1", &self.retransmission.v1)?;
        check_schedule("retransmission.v2", &self.retransmission.v2)?;
        for (i, v) in self.nat_traversal.v1_variants.iter().enumerate() {
            if !matches!(v.natd_payload_type, 20 | 130) {
                return Err(err(
                    &format!("nat_traversal.v1_variants[{i}]"),
                    "NAT-D payload type must be 20 or 130",
                ));
            }
        }
        let r = &self.reactions;
        check_reaction(
            "reactions.unknown_major_version",
            &r.unknown_major_version,
            Ctx::Plain,
        )?;
        check_reaction(
            "reactions.v1_not_supported",
            &r.v1_not_supported,
            Ctx::Plain,
        )?;
        check_reaction(
            "reactions.v2_not_supported",
            &r.v2_not_supported,
            Ctx::Plain,
        )?;
        let v1 = &r.v1;
        for (name, re, ctx) in [
            ("unsupported_exchange", &v1.unsupported_exchange, Ctx::V1),
            ("no_proposal_chosen", &v1.no_proposal_chosen, Ctx::V1),
            ("malformed", &v1.malformed, Ctx::V1),
            ("invalid_cookie", &v1.invalid_cookie, Ctx::V1),
            ("invalid_key_exchange", &v1.invalid_key_exchange, Ctx::V1),
            ("decryption_failed", &v1.decryption_failed, Ctx::V1Keyed),
            ("auth_rejected", &v1.auth_rejected, Ctx::V1Keyed),
            ("auth_accepted", &v1.auth_accepted, Ctx::V1Keyed),
            ("overload", &v1.overload, Ctx::V1),
        ] {
            check_reaction(&format!("reactions.v1.{name}"), re, ctx)?;
        }
        for (name, re, ctx) in [
            ("missing_payload", &v1.missing_payload, Ctx::V1),
            ("unencrypted_auth", &v1.unencrypted_auth, Ctx::V1Keyed),
            ("wrong_protocol", &v1.wrong_protocol, Ctx::V1),
            ("aggressive_rejected", &v1.aggressive_rejected, Ctx::V1Keyed),
            ("aggressive_accepted", &v1.aggressive_accepted, Ctx::V1Keyed),
            (
                "unsupported_auth_method",
                &v1.unsupported_auth_method,
                Ctx::V1,
            ),
            ("unexpected_payload", &v1.unexpected_payload, Ctx::V1),
            (
                "bad_ciphertext_length",
                &v1.bad_ciphertext_length,
                Ctx::V1Keyed,
            ),
        ] {
            if let Some(re) = re {
                check_reaction(&format!("reactions.v1.{name}"), re, ctx)?;
            }
        }
        let v2 = &r.v2;
        for (name, re, ctx) in [
            ("unsupported_exchange", &v2.unsupported_exchange, Ctx::V2),
            ("no_proposal_chosen", &v2.no_proposal_chosen, Ctx::V2),
            ("invalid_ke_payload", &v2.invalid_ke_payload, Ctx::V2Ke),
            ("invalid_syntax", &v2.invalid_syntax, Ctx::V2),
            ("invalid_spi", &v2.invalid_spi, Ctx::V2),
            (
                "unsupported_critical_payload",
                &v2.unsupported_critical_payload,
                Ctx::V2Critical,
            ),
            ("bad_cookie", &v2.bad_cookie, Ctx::V2Cookie),
            ("integrity_failed", &v2.integrity_failed, Ctx::V2),
            ("overload", &v2.overload, Ctx::V2Cookie),
        ] {
            check_reaction(&format!("reactions.v2.{name}"), re, ctx)?;
        }
        for (name, re, ctx) in [
            ("invalid_key_exchange", &v2.invalid_key_exchange, Ctx::V2),
            ("early_child_sa", &v2.early_child_sa, Ctx::V2),
            ("established_child_sa", &v2.established_child_sa, Ctx::V2),
            ("missing_identity", &v2.missing_identity, Ctx::V2),
            ("unprotected_in_sa", &v2.unprotected_in_sa, Ctx::V2),
            ("sa_init_in_sa", &v2.sa_init_in_sa, Ctx::V2),
            ("rekey_unknown_child", &v2.rekey_unknown_child, Ctx::V2),
        ] {
            if let Some(re) = re {
                check_reaction(&format!("reactions.v2.{name}"), re, ctx)?;
            }
        }
        if self.block_half_open_per_source == Some(0) {
            return Err(err("block_half_open_per_source", "must be at least 1"));
        }
        if let Some(v1) = &self.ikev1 {
            v1.validate()?;
        }
        if let Some(v2) = &self.ikev2 {
            v2.validate()?;
        }
        Ok(())
    }
}

fn check_delay(path: &str, d: DelayRange) -> Result<(), PersonaError> {
    if d.min_ms > d.max_ms || d.max_ms > MAX_MS {
        return Err(err(path, "need min_ms <= max_ms <= 600000"));
    }
    Ok(())
}

fn check_schedule(path: &str, s: &RetransmitSchedule) -> Result<(), PersonaError> {
    match s {
        RetransmitSchedule::None => Ok(()),
        RetransmitSchedule::Intervals {
            intervals_ms,
            jitter_ms,
        } => {
            if intervals_ms.len() > 32 || intervals_ms.iter().any(|i| *i == 0 || *i > MAX_MS) {
                return Err(err(path, "at most 32 intervals, each in 1..=600000 ms"));
            }
            if *jitter_ms > MAX_MS {
                return Err(err(path, "jitter too large"));
            }
            Ok(())
        }
        RetransmitSchedule::Exponential {
            initial_ms,
            factor,
            count,
            max_interval_ms,
            jitter_ms,
        } => {
            if *initial_ms == 0
                || *initial_ms > MAX_MS
                || *count > 32
                || !factor.is_finite()
                || *factor < 1.0
                || *max_interval_ms > MAX_MS
                || *max_interval_ms < *initial_ms
                || *jitter_ms > MAX_MS
            {
                return Err(err(path, "inconsistent exponential schedule"));
            }
            Ok(())
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ctx {
    Plain,
    V1,
    V1Keyed,
    V2,
    V2Ke,
    V2Critical,
    V2Cookie,
}

fn check_reaction(path: &str, r: &Reaction, ctx: Ctx) -> Result<(), PersonaError> {
    let data = match r {
        Reaction::Silence => return Ok(()),
        Reaction::DeleteV1(_) => {
            return if ctx == Ctx::V1Keyed {
                Ok(())
            } else {
                Err(err(path, "a deletion needs the keys of an exchange"))
            };
        }
        Reaction::NotifyV1(n) => {
            if n.encrypted && ctx != Ctx::V1Keyed {
                return Err(err(path, "only post-key reactions can be encrypted"));
            }
            &n.data
        }
        Reaction::NotifyV2(n) => {
            if matches!(ctx, Ctx::V1 | Ctx::V1Keyed) && n.encrypted {
                return Err(err(path, "IKEv2 encryption in an IKEv1 context"));
            }
            &n.data
        }
    };
    let ok = match data {
        NotifyData::Empty | NotifyData::Hex(_) => true,
        NotifyData::NatDetectionSource | NotifyData::NatDetectionDestination => {
            matches!(r, Reaction::NotifyV2(_))
        }
        NotifyData::Cookie => ctx == Ctx::V2Cookie,
        NotifyData::PreferredGroup => ctx == Ctx::V2Ke,
        NotifyData::OffendingPayloadType => ctx == Ctx::V2Critical,
    };
    if !ok {
        return Err(err(path, "notify data not available in this context"));
    }
    Ok(())
}

/// Bounds on the attributes of a configuration message.
fn check_cfg_attributes(path: &str, m: &V1CfgMessage) -> Result<(), PersonaError> {
    if m.attributes.len() > 64 {
        return Err(err(path, "at most 64 attributes"));
    }
    for a in &m.attributes {
        if a.attr_type > 0x7fff {
            return Err(err(path, "attribute types are 15 bits"));
        }
        let len = match &a.value {
            CfgValue::Short(_) | CfgValue::PoolAddress => 0,
            CfgValue::Hex(b) => b.len(),
            CfgValue::Text(t) => t.len(),
        };
        if len > 1024 {
            return Err(err(path, "attribute values of at most 1024 bytes"));
        }
    }
    Ok(())
}

fn check_padding(path: &str, p: &PaddingRule) -> Result<(), PersonaError> {
    if p.extra_blocks > 15 {
        return Err(err(path, "at most 15 extra blocks"));
    }
    Ok(())
}

fn v1_elements_have(t: &V1Template, pred: fn(&V1Element) -> bool) -> bool {
    t.payloads.iter().any(pred)
}

impl V1Persona {
    fn validate(&self) -> Result<(), PersonaError> {
        if !self.main_mode && !self.aggressive_mode {
            return Err(err("ikev1", "enable main_mode or aggressive_mode"));
        }
        if self.transforms.is_empty() {
            return Err(err("ikev1.transforms", "must not be empty"));
        }
        if !(8..=256).contains(&self.nonce_len) {
            return Err(err("ikev1.nonce_len", "must be in 8..=256"));
        }
        if self.nonce_i_len.is_some_and(|r| r.min > r.max) {
            return Err(err("ikev1.nonce_i_len", "need min <= max"));
        }
        if self
            .xauth
            .as_ref()
            .is_some_and(|x| x.address_pool.is_some_and(|p| p.count == 0))
        {
            return Err(err("ikev1.xauth.address_pool.count", "must be positive"));
        }
        if let Some(x) = &self.xauth
            && x.address_pool.is_none()
            && x.mode_config_reply.as_ref().is_some_and(|m| {
                m.attributes
                    .iter()
                    .any(|a| matches!(a.value, CfgValue::PoolAddress))
            })
        {
            return Err(err("ikev1.xauth.address_pool", "pool_address needs a pool"));
        }
        if self
            .aggressive_auth_methods
            .as_ref()
            .is_some_and(|m| m.iter().any(|m| !is_v1_psk(*m)))
        {
            return Err(err(
                "ikev1.aggressive_auth_methods",
                "aggressive mode needs a responder signature for signature methods",
            ));
        }
        if self
            .established_lifetime_ms
            .is_some_and(|ms| ms == 0 || ms > MAX_MS)
        {
            return Err(err(
                "ikev1.established_lifetime_ms",
                "must be in 1..=600000",
            ));
        }
        for (i, t) in self.transforms.iter().enumerate() {
            let p = format!("ikev1.transforms[{i}]");
            if t.transform_ids.is_empty()
                || t.encryption.is_empty()
                || t.hash.is_empty()
                || t.auth_method.is_empty()
                || t.group.is_empty()
            {
                return Err(err(&p, "every list must be non-empty"));
            }
            for c in &t.encryption {
                if EncrAlg::from_ikev1(c.id, c.key_length).is_none() {
                    return Err(err(&p, format!("cannot compute cipher {c:?}")));
                }
            }
            for h in &t.hash {
                if HashAlg::from_ikev1_hash(*h).is_none() {
                    return Err(err(&p, format!("cannot compute hash {h}")));
                }
            }
            for g in &t.group {
                let ok = u16::try_from(*g)
                    .ok()
                    .and_then(DhGroup::from_id)
                    .is_some_and(|d| d.defined_for_ikev1() || self.curve25519_group);
                if !ok {
                    return Err(err(&p, format!("cannot compute group {g}")));
                }
            }
            for m in &t.auth_method {
                let psk = is_v1_psk(*m);
                let sig = is_v1_sig(*m);
                if !psk && !sig {
                    return Err(err(&p, format!("unsupported authentication method {m}")));
                }
                if self.aggressive_mode && !psk && self.aggressive_auth_methods.is_none() {
                    return Err(err(
                        &p,
                        "aggressive mode needs a responder signature for signature methods",
                    ));
                }
            }
        }
        if self.main_mode
            && !v1_elements_have(&self.main_sa_response, |e| {
                matches!(e.payload, V1Payload::Sa)
            })
        {
            return Err(err("ikev1.main_sa_response", "must contain sa"));
        }
        if self.main_mode
            && !(v1_elements_have(&self.main_ke_response, |e| {
                matches!(e.payload, V1Payload::KeyExchange)
            }) && v1_elements_have(&self.main_ke_response, |e| {
                matches!(e.payload, V1Payload::Nonce)
            }))
        {
            return Err(err(
                "ikev1.main_ke_response",
                "must contain key_exchange and nonce",
            ));
        }
        if self.aggressive_mode {
            let t = &self.aggressive_response;
            let need: [fn(&V1Element) -> bool; 5] = [
                |e| matches!(e.payload, V1Payload::Sa),
                |e| matches!(e.payload, V1Payload::KeyExchange),
                |e| matches!(e.payload, V1Payload::Nonce),
                |e| matches!(e.payload, V1Payload::Identification),
                |e| matches!(e.payload, V1Payload::Hash),
            ];
            if !need.iter().all(|p| v1_elements_have(t, *p)) {
                return Err(err(
                    "ikev1.aggressive_response",
                    "must contain sa, key_exchange, nonce, identification and hash",
                ));
            }
        }
        if let Some(r) = self.unknown_identity.reaction() {
            check_reaction("ikev1.unknown_identity", &r, Ctx::V1)?;
        }
        if let Some(f) = &self.fragmentation {
            if f.max_fragments == 0 {
                return Err(err("ikev1.fragmentation.max_fragments", "must be positive"));
            }
            if f.client_vendor_ids.iter().any(|v| v.0.is_empty()) {
                return Err(err(
                    "ikev1.fragmentation.client_vendor_ids",
                    "vendor identifiers must not be empty",
                ));
            }
            if let Some(n) = f.fragment_responses_over
                && !(68..=65_535).contains(&n)
            {
                return Err(err(
                    "ikev1.fragmentation.fragment_responses_over",
                    "must be in 68..=65535",
                ));
            }
        }
        if let MainModePsk::ByIdentity { max_keys } = self.main_mode_psk
            && !(1..=16).contains(&max_keys)
        {
            return Err(err("ikev1.main_mode_psk.max_keys", "must be in 1..=16"));
        }
        if let Some(sig) = &self.main_mode_signature {
            sig.validate("ikev1.main_mode_signature")?;
        }
        if let Some(x) = &self.xauth {
            if x.auth_methods.is_empty() || x.auth_methods.iter().any(|m| !is_v1_psk(*m)) {
                return Err(err(
                    "ikev1.xauth.auth_methods",
                    "non-empty, pre-shared-key methods only",
                ));
            }
            let t = &x.main_final_response;
            if self.main_mode
                && !(v1_elements_have(t, |e| matches!(e.payload, V1Payload::Identification))
                    && v1_elements_have(t, |e| matches!(e.payload, V1Payload::Hash)))
            {
                return Err(err(
                    "ikev1.xauth.main_final_response",
                    "must contain identification and hash",
                ));
            }
            for (name, m, initiated) in [
                ("request", &x.request, true),
                ("on_reject", &x.on_reject, true),
                ("on_accept", &x.on_accept, true),
            ]
            .into_iter()
            .chain(
                x.mode_config_reply
                    .iter()
                    .map(|m| ("mode_config_reply", m, false)),
            ) {
                if initiated && m.identifier == CfgIdentifier::Echo {
                    return Err(err(
                        &format!("ikev1.xauth.{name}.identifier"),
                        "nothing to echo in a message the responder initiates",
                    ));
                }
                check_cfg_attributes(&format!("ikev1.xauth.{name}"), m)?;
            }
            check_reaction("ikev1.xauth.finally", &x.finally, Ctx::V1Keyed)?;
            if let Some(r) = &x.early_quick_mode {
                check_reaction("ikev1.xauth.early_quick_mode", r, Ctx::V1Keyed)?;
            }
            if let Some(r) = &x.after_rejection {
                check_reaction("ikev1.xauth.after_rejection", r, Ctx::V1Keyed)?;
            }
        }
        if let Some(e) = &self.established {
            check_reaction("ikev1.established.quick_mode", &e.quick_mode, Ctx::V1Keyed)?;
            check_reaction("ikev1.established.unreadable", &e.unreadable, Ctx::V1Keyed)?;
            if let Some(m) = &e.mode_config {
                check_cfg_attributes("ikev1.established.mode_config.reply", &m.reply)?;
            }
        }
        check_padding("ikev1.padding", &self.padding)
    }
}

/// IKEv1 pre-shared-key authentication methods (RFC 2409, XAUTH draft values).
pub(crate) fn is_v1_psk(m: u64) -> bool {
    matches!(m, 1 | 65001 | 65002)
}

/// IKEv1 signature authentication methods whose keys do not depend on a secret: DSS (2), RSA
/// signatures (3, XAUTH variants 65005/65006), ECDSA (9 to 11, RFC 4754) and the hybrid
/// methods (64221/64222, draft-ietf-ipsec-isakmp-hybrid-auth), whose phase-1 keys are those
/// of a signature method.
pub(crate) fn is_v1_sig(m: u64) -> bool {
    matches!(m, 2 | 3 | 9..=11 | 64221 | 64222 | 65005 | 65006)
}

impl SignatureAuth {
    fn validate(&self, path: &str) -> Result<(), PersonaError> {
        if !(1..=16).contains(&self.max_chain) {
            return Err(err(&format!("{path}.max_chain"), "must be in 1..=16"));
        }
        crate::crypto::sigauth::anchors(self)
            .map(|_| ())
            .map_err(|e| err(&format!("{path}.trust_anchors"), e))
    }
}

impl V2Persona {
    fn validate(&self) -> Result<(), PersonaError> {
        if self.proposals.is_empty() {
            return Err(err("ikev2.proposals", "must not be empty"));
        }
        if let Some(sig) = &self.auth.signature {
            sig.validate("ikev2.auth.signature")?;
        }
        if !(16..=256).contains(&self.nonce_len) {
            return Err(err("ikev2.nonce_len", "must be in 16..=256"));
        }
        for (i, p) in self.proposals.iter().enumerate() {
            let path = format!("ikev2.proposals[{i}]");
            if p.encr.is_empty() || p.prf.is_empty() || p.dh.is_empty() {
                return Err(err(&path, "encr, prf and dh must be non-empty"));
            }
            let mut aead = None;
            for c in &p.encr {
                let alg = EncrAlg::from_ikev2(c.id, c.key_length)
                    .ok_or_else(|| err(&path, format!("cannot compute cipher {c:?}")))?;
                if *aead.get_or_insert(alg.is_aead()) != alg.is_aead() {
                    return Err(err(&path, "do not mix AEAD and non-AEAD ciphers"));
                }
            }
            if aead == Some(true) && !p.integ.is_empty() {
                return Err(err(&path, "AEAD proposals take no integrity transform"));
            }
            if aead == Some(false) && p.integ.is_empty() {
                return Err(err(&path, "non-AEAD proposals need an integrity transform"));
            }
            for x in &p.prf {
                if HashAlg::from_ikev2_prf(*x).is_none() {
                    return Err(err(&path, format!("cannot compute PRF {x}")));
                }
            }
            for x in &p.integ {
                if Integ::from_id(*x).is_none() {
                    return Err(err(&path, format!("cannot compute integrity {x}")));
                }
            }
            for x in &p.dh {
                if DhGroup::from_id(*x).is_none() {
                    return Err(err(&path, format!("cannot compute group {x}")));
                }
            }
        }
        if let TransformOrder::Fixed(order) = &self.sa_response.transform_order
            && !(order.contains(&1) && order.contains(&2) && order.contains(&4))
        {
            return Err(err(
                "ikev2.sa_response.transform_order",
                "must list 1, 2 and 4",
            ));
        }
        let t = &self.sa_init_response;
        let has = |f: fn(&V2Element) -> bool| t.payloads.iter().any(f);
        if !(has(|e| matches!(e.payload, V2Payload::Sa))
            && has(|e| matches!(e.payload, V2Payload::KeyExchange))
            && has(|e| matches!(e.payload, V2Payload::Nonce)))
        {
            return Err(err(
                "ikev2.sa_init_response",
                "must contain sa, key_exchange and nonce",
            ));
        }
        let c = &self.cookies;
        if !matches!(c.hash, HashAlg::Sha1 | HashAlg::Sha256) {
            return Err(err("ikev2.cookies.hash", "sha1 or sha256"));
        }
        if c.version_id_len > 4
            || c.length <= usize::from(c.version_id_len)
            || c.length > usize::from(c.version_id_len).saturating_add(c.hash.output_len())
            || c.length > 64
        {
            return Err(err(
                "ikev2.cookies.length",
                "inconsistent with hash and version id",
            ));
        }
        if c.hold_ms > MAX_MS {
            return Err(err("ikev2.cookies.hold_ms", "at most 600000"));
        }
        if self
            .notify_data_rules
            .iter()
            .any(|r| r.multiple_of == Some(0))
        {
            return Err(err(
                "ikev2.notify_data_rules",
                "multiple_of must be positive",
            ));
        }
        if c.secret_rotation_s == 0 {
            return Err(err("ikev2.cookies.secret_rotation_s", "must be positive"));
        }
        if c.time_prefix.is_some() && c.version_id_len != 4 {
            return Err(err("ikev2.cookies.time_prefix", "needs version_id_len 4"));
        }
        if self.nonce_i_len.is_some_and(|r| r.min > r.max) {
            return Err(err("ikev2.nonce_i_len", "need min <= max"));
        }
        if self
            .auth
            .established_lifetime_ms
            .is_some_and(|ms| ms == 0 || ms > MAX_MS)
        {
            return Err(err(
                "ikev2.auth.established_lifetime_ms",
                "must be in 1..=600000",
            ));
        }
        check_reaction("ikev2.cookies.response", &c.response, Ctx::V2Cookie)?;
        if let Reaction::NotifyV2(n) = &c.response
            && n.encrypted
        {
            return Err(err("ikev2.cookies.response", "cannot be encrypted"));
        }
        if self.fragmentation.max_fragments == 0 {
            return Err(err("ikev2.fragmentation.max_fragments", "must be positive"));
        }
        if let Some(n) = self.fragmentation.fragment_responses_over
            && !(128..=65_535).contains(&n)
        {
            return Err(err(
                "ikev2.fragmentation.fragment_responses_over",
                "must be in 128..=65535",
            ));
        }
        check_padding("ikev2.padding", &self.padding)
    }
}
