//! Lossless codec for ISAKMP (IKEv1, RFC 2408/2409) and IKEv2 (RFC 7296) messages.
//!
//! * Parsing never panics and is bounded by [`CodecLimits`]. A structure that cannot be
//!   parsed completely is kept as [`Body::Raw`] and reported as an [`Anomaly`]; bytes that
//!   follow the last parsable payload are kept in [`Message::trailing`]. Re-encoding a parsed
//!   message therefore reproduces the input byte for byte.
//! * Building is driven by data: every reserved byte, declared count, attribute form, SPI and
//!   padding is a field of the structure, never chosen by the encoder. [`Message::finalize`]
//!   only fills in what the protocol defines as derived (the next-payload chain and lengths).

mod body;
mod reader;
mod sa;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use body::{
    AttrV1, AuthV2, CertLike, CpAttribute, CpPayload, Delete, EapMessage, Fragment, FragmentV1,
    IdV1, IdV2, KeV2, Notify, TrafficSelector, TsPayload,
};
pub(crate) use reader::Reader;
pub use sa::{
    AttrValue, Attribute, ProposalV1, ProposalV2, SaV1, SaV2, TransformV1, TransformV2, hex_bytes,
};

/// Length of the fixed ISAKMP / IKEv2 header.
pub const HEADER_LEN: usize = 28;

/// Payload type numbers (IANA "IKE payload types" and "IKEv2 payload types").
pub mod pt {
    pub const NONE: u8 = 0;
    // IKEv1 (RFC 2408 §3.1, RFC 3947)
    pub const V1_SA: u8 = 1;
    pub const V1_PROPOSAL: u8 = 2;
    pub const V1_TRANSFORM: u8 = 3;
    pub const V1_KE: u8 = 4;
    pub const V1_ID: u8 = 5;
    pub const V1_CERT: u8 = 6;
    pub const V1_CR: u8 = 7;
    pub const V1_HASH: u8 = 8;
    pub const V1_SIG: u8 = 9;
    pub const V1_NONCE: u8 = 10;
    pub const V1_N: u8 = 11;
    pub const V1_D: u8 = 12;
    pub const V1_VID: u8 = 13;
    pub const V1_ATTR: u8 = 14;
    pub const V1_NATD: u8 = 20;
    pub const V1_NATOA: u8 = 21;
    pub const V1_NATD_DRAFT: u8 = 130;
    pub const V1_NATOA_DRAFT: u8 = 131;
    /// IKEv1 fragment (the fragmentation vendor extension).
    pub const V1_FRAG: u8 = 132;
    // IKEv2 (RFC 7296 §3.2, RFC 7383)
    pub const V2_SA: u8 = 33;
    pub const V2_KE: u8 = 34;
    pub const V2_IDI: u8 = 35;
    pub const V2_IDR: u8 = 36;
    pub const V2_CERT: u8 = 37;
    pub const V2_CERTREQ: u8 = 38;
    pub const V2_AUTH: u8 = 39;
    pub const V2_NONCE: u8 = 40;
    pub const V2_N: u8 = 41;
    pub const V2_D: u8 = 42;
    pub const V2_V: u8 = 43;
    pub const V2_TSI: u8 = 44;
    pub const V2_TSR: u8 = 45;
    pub const V2_SK: u8 = 46;
    pub const V2_CP: u8 = 47;
    pub const V2_EAP: u8 = 48;
    pub const V2_SKF: u8 = 53;
}

/// Header flag bits.
pub mod flags {
    /// IKEv1: the payloads after the header are encrypted.
    pub const V1_ENCRYPTION: u8 = 0x01;
    /// IKEv1: commit bit.
    pub const V1_COMMIT: u8 = 0x02;
    /// IKEv1: authentication-only bit.
    pub const V1_AUTH_ONLY: u8 = 0x04;
    /// IKEv2: sent by the original initiator.
    pub const V2_INITIATOR: u8 = 0x08;
    /// IKEv2: sender can speak a higher major version.
    pub const V2_VERSION: u8 = 0x10;
    /// IKEv2: this message is a response.
    pub const V2_RESPONSE: u8 = 0x20;
}

/// Bounds applied while parsing. Every count and length is checked against them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodecLimits {
    /// Largest datagram accepted at all.
    pub max_message_len: usize,
    /// Payloads per message (outer chain, or inner chain of a decrypted body).
    pub max_payloads: usize,
    /// Proposals per security association payload.
    pub max_proposals: usize,
    /// Transforms per proposal.
    pub max_transforms: usize,
    /// Attributes per transform or configuration payload.
    pub max_attributes: usize,
    /// Traffic selectors per payload.
    pub max_selectors: usize,
    /// SPIs per delete payload.
    pub max_spis: usize,
}

impl Default for CodecLimits {
    fn default() -> Self {
        Self {
            max_message_len: 16_384,
            max_payloads: 64,
            max_proposals: 255,
            max_transforms: 255,
            max_attributes: 128,
            max_selectors: 32,
            max_spis: 64,
        }
    }
}

/// Protocol generation, from the major version nibble.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IkeVersion {
    V1,
    V2,
}

/// The fixed message header.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Header {
    /// Initiator SPI (IKEv1 initiator cookie).
    #[serde(with = "hex8")]
    pub initiator_spi: [u8; 8],
    /// Responder SPI (IKEv1 responder cookie).
    #[serde(with = "hex8")]
    pub responder_spi: [u8; 8],
    pub next_payload: u8,
    /// Major version in the high nibble, minor in the low nibble.
    pub version: u8,
    pub exchange_type: u8,
    pub flags: u8,
    pub message_id: u32,
    /// Length as declared (set by [`Message::finalize`] when building).
    pub length: u32,
}

impl Header {
    /// Major version nibble.
    pub fn major(&self) -> u8 {
        self.version >> 4
    }

    /// Minor version nibble.
    pub fn minor(&self) -> u8 {
        self.version & 0x0f
    }

    /// The protocol generation, if the major version is 1 or 2.
    pub fn ike_version(&self) -> Option<IkeVersion> {
        match self.major() {
            1 => Some(IkeVersion::V1),
            2 => Some(IkeVersion::V2),
            _ => None,
        }
    }

    /// Parses the first 28 bytes.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes);
        Some(Self {
            initiator_spi: r.array()?,
            responder_spi: r.array()?,
            next_payload: r.u8()?,
            version: r.u8()?,
            exchange_type: r.u8()?,
            flags: r.u8()?,
            message_id: r.u32()?,
            length: r.u32()?,
        })
    }

    pub(crate) fn encode(&self, w: &mut Writer) {
        w.bytes(&self.initiator_spi);
        w.bytes(&self.responder_spi);
        w.u8(self.next_payload);
        w.u8(self.version);
        w.u8(self.exchange_type);
        w.u8(self.flags);
        w.u32(self.message_id);
        w.u32(self.length);
    }
}

/// A payload body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Body {
    SaV1(SaV1),
    SaV2(SaV2),
    /// IKEv1 key exchange data.
    KeV1 {
        #[serde(with = "hex_bytes")]
        data: Vec<u8>,
    },
    KeV2(KeV2),
    IdV1(IdV1),
    IdV2(IdV2),
    Cert(CertLike),
    CertReq(CertLike),
    /// IKEv1 hash payload.
    Hash {
        #[serde(with = "hex_bytes")]
        data: Vec<u8>,
    },
    /// IKEv1 signature payload.
    Sig {
        #[serde(with = "hex_bytes")]
        data: Vec<u8>,
    },
    AuthV2(AuthV2),
    Nonce {
        #[serde(with = "hex_bytes")]
        data: Vec<u8>,
    },
    Notify(Notify),
    Delete(Delete),
    VendorId {
        #[serde(with = "hex_bytes")]
        data: Vec<u8>,
    },
    /// IKEv1 NAT discovery hash (RFC 3947 and its drafts).
    NatD {
        #[serde(with = "hex_bytes")]
        data: Vec<u8>,
    },
    Ts(TsPayload),
    Cp(CpPayload),
    Eap(EapMessage),
    /// IKEv2 encrypted payload: IV, ciphertext and integrity checksum, undecoded.
    Sk {
        #[serde(with = "hex_bytes")]
        data: Vec<u8>,
    },
    /// IKEv2 encrypted fragment.
    Skf(Fragment),
    /// IKEv1 fragment.
    FragV1(FragmentV1),
    /// IKEv1 attribute payload (XAUTH, mode-config).
    AttrV1(AttrV1),
    /// Unknown type, or a body that did not parse completely: kept as is.
    Raw {
        #[serde(with = "hex_bytes")]
        data: Vec<u8>,
    },
}

/// One payload of the chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Payload {
    /// This payload's type (from the previous next-payload field).
    pub payload_type: u8,
    /// The next-payload byte of this payload's generic header.
    pub next_payload: u8,
    /// The byte after next-payload: IKEv2 critical bit and reserved bits, IKEv1 reserved.
    pub flags: u8,
    pub body: Body,
}

impl Payload {
    /// A payload with the given type, header byte and body; `next_payload` is filled by
    /// [`Message::finalize`].
    pub fn new(payload_type: u8, flags: u8, body: Body) -> Self {
        Self {
            payload_type,
            next_payload: pt::NONE,
            flags,
            body,
        }
    }

    /// IKEv2 critical bit.
    pub fn critical(&self) -> bool {
        self.flags & 0x80 != 0
    }

    /// Encodes the body alone (the bytes covered by `SAi_b`, `IDii_b` and similar).
    pub fn encode_body(&self) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new();
        self.body.encode(&mut w)?;
        Ok(w.into_vec())
    }

    pub(crate) fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        let start = w.len();
        w.u8(self.next_payload);
        w.u8(self.flags);
        w.u16(0);
        self.body.encode(w)?;
        w.patch_len16(start.saturating_add(2), start, "payload")
    }
}

impl Body {
    pub(crate) fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        match self {
            Body::SaV1(sa) => sa.encode(w)?,
            Body::SaV2(sa) => sa.encode(w)?,
            Body::KeV1 { data }
            | Body::Hash { data }
            | Body::Sig { data }
            | Body::Nonce { data }
            | Body::VendorId { data }
            | Body::NatD { data }
            | Body::Sk { data }
            | Body::Raw { data } => w.bytes(data),
            Body::KeV2(ke) => ke.encode(w),
            Body::IdV1(id) => id.encode(w),
            Body::IdV2(id) => id.encode(w)?,
            Body::Cert(c) | Body::CertReq(c) => c.encode(w),
            Body::AuthV2(a) => a.encode(w)?,
            Body::Notify(n) => n.encode(w)?,
            Body::Delete(d) => d.encode(w)?,
            Body::Ts(ts) => ts.encode(w)?,
            Body::Cp(cp) => cp.encode(w)?,
            Body::Eap(e) => e.encode(w)?,
            Body::Skf(f) => f.encode(w),
            Body::FragV1(f) => f.encode(w),
            Body::AttrV1(a) => a.encode(w)?,
        }
        Ok(())
    }

    /// Parses `bytes` as a payload of type `ptype`. Returns `None` for an unknown type or a
    /// body that does not parse exactly.
    pub(crate) fn parse(
        version: IkeVersion,
        ptype: u8,
        bytes: &[u8],
        limits: &CodecLimits,
    ) -> Option<Body> {
        let data = || bytes.to_vec();
        match version {
            IkeVersion::V1 => match ptype {
                pt::V1_SA => SaV1::parse(bytes, limits).map(Body::SaV1),
                pt::V1_KE => Some(Body::KeV1 { data: data() }),
                pt::V1_ID => IdV1::parse(bytes).map(Body::IdV1),
                pt::V1_CERT => CertLike::parse(bytes).map(Body::Cert),
                pt::V1_CR => CertLike::parse(bytes).map(Body::CertReq),
                pt::V1_HASH => Some(Body::Hash { data: data() }),
                pt::V1_SIG => Some(Body::Sig { data: data() }),
                pt::V1_NONCE => Some(Body::Nonce { data: data() }),
                pt::V1_N => Notify::parse(bytes, true).map(Body::Notify),
                pt::V1_D => Delete::parse(bytes, true, limits).map(Body::Delete),
                pt::V1_VID => Some(Body::VendorId { data: data() }),
                pt::V1_NATD | pt::V1_NATD_DRAFT => Some(Body::NatD { data: data() }),
                pt::V1_ATTR => AttrV1::parse(bytes, limits).map(Body::AttrV1),
                pt::V1_FRAG => FragmentV1::parse(bytes).map(Body::FragV1),
                _ => None,
            },
            IkeVersion::V2 => match ptype {
                pt::V2_SA => SaV2::parse(bytes, limits).map(Body::SaV2),
                pt::V2_KE => KeV2::parse(bytes).map(Body::KeV2),
                pt::V2_IDI | pt::V2_IDR => IdV2::parse(bytes).map(Body::IdV2),
                pt::V2_CERT => CertLike::parse(bytes).map(Body::Cert),
                pt::V2_CERTREQ => CertLike::parse(bytes).map(Body::CertReq),
                pt::V2_AUTH => AuthV2::parse(bytes).map(Body::AuthV2),
                pt::V2_NONCE => Some(Body::Nonce { data: data() }),
                pt::V2_N => Notify::parse(bytes, false).map(Body::Notify),
                pt::V2_D => Delete::parse(bytes, false, limits).map(Body::Delete),
                pt::V2_V => Some(Body::VendorId { data: data() }),
                pt::V2_TSI | pt::V2_TSR => TsPayload::parse(bytes, limits).map(Body::Ts),
                pt::V2_SK => Some(Body::Sk { data: data() }),
                pt::V2_CP => CpPayload::parse(bytes, limits).map(Body::Cp),
                pt::V2_EAP => EapMessage::parse(bytes).map(Body::Eap),
                pt::V2_SKF => Fragment::parse(bytes).map(Body::Skf),
                _ => None,
            },
        }
    }
}

/// Whether `ptype` is a payload type this codec knows for `version`.
pub fn is_known_payload_type(version: IkeVersion, ptype: u8) -> bool {
    match version {
        IkeVersion::V1 => matches!(
            ptype,
            pt::V1_SA
                | pt::V1_KE
                | pt::V1_ID
                | pt::V1_CERT
                | pt::V1_CR
                | pt::V1_HASH
                | pt::V1_SIG
                | pt::V1_NONCE
                | pt::V1_N
                | pt::V1_D
                | pt::V1_VID
                | pt::V1_NATD
                | pt::V1_NATD_DRAFT
                | pt::V1_ATTR
                | pt::V1_FRAG
        ),
        IkeVersion::V2 => matches!(ptype, pt::V2_SA..=pt::V2_EAP | pt::V2_SKF),
    }
}

/// A complete or partial message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    pub header: Header,
    pub payloads: Vec<Payload>,
    /// IKEv1 with the encryption flag: everything after the header, undecoded.
    #[serde(with = "opt_hex")]
    pub encrypted_v1: Option<Vec<u8>>,
    /// Bytes after the last payload that parsed (malformed tail, or beyond the declared
    /// length). Kept so that encoding is lossless.
    #[serde(with = "hex_bytes")]
    pub trailing: Vec<u8>,
}

impl Message {
    /// A message with a header and no payloads.
    pub fn new(header: Header) -> Self {
        Self {
            header,
            payloads: Vec::new(),
            encrypted_v1: None,
            trailing: Vec::new(),
        }
    }

    /// First payload of type `ptype`.
    pub fn find(&self, ptype: u8) -> Option<&Payload> {
        self.payloads.iter().find(|p| p.payload_type == ptype)
    }

    /// Every payload of type `ptype`.
    pub fn find_all(&self, ptype: u8) -> impl Iterator<Item = &Payload> {
        self.payloads
            .iter()
            .filter(move |p| p.payload_type == ptype)
    }

    /// Fills in the derived fields: the next-payload chain (except inside an encrypted payload,
    /// whose next-payload names its first inner payload and is set by the caller) and the
    /// header length.
    pub fn finalize(&mut self) -> Result<(), EncodeError> {
        let types: Vec<u8> = self.payloads.iter().map(|p| p.payload_type).collect();
        if let Some(first) = types.first() {
            self.header.next_payload = *first;
        } else if self.encrypted_v1.is_none() {
            self.header.next_payload = pt::NONE;
        }
        for (i, p) in self.payloads.iter_mut().enumerate() {
            if matches!(p.body, Body::Sk { .. } | Body::Skf(_)) {
                continue;
            }
            p.next_payload = types.get(i.saturating_add(1)).copied().unwrap_or(pt::NONE);
        }
        let len = self.encode()?.len();
        self.header.length = u32::try_from(len).map_err(|_| EncodeError::TooLong("message"))?;
        Ok(())
    }

    /// Encodes the message exactly as its fields describe.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new();
        self.header.encode(&mut w);
        for p in &self.payloads {
            p.encode(&mut w)?;
        }
        if let Some(enc) = &self.encrypted_v1 {
            w.bytes(enc);
        }
        w.bytes(&self.trailing);
        Ok(w.into_vec())
    }
}

/// What went wrong while parsing, with the byte offset in the datagram.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AnomalyKind {
    /// Fewer than 28 bytes.
    TooShort { len: usize },
    /// More bytes than [`CodecLimits::max_message_len`].
    TooLong { len: usize },
    /// Major version other than 1 or 2.
    UnknownMajorVersion { version: u8 },
    /// The header length disagrees with the datagram.
    LengthMismatch { declared: u32, actual: usize },
    /// A generic payload header is cut short or declares an impossible length.
    PayloadTruncated { payload_type: u8 },
    /// A payload type this codec does not know.
    UnknownPayloadType { payload_type: u8, critical: bool },
    /// A known payload whose body does not parse exactly; kept raw.
    MalformedPayload { payload_type: u8 },
    /// More payloads than [`CodecLimits::max_payloads`].
    TooManyPayloads,
    /// A payload follows an encrypted payload, which must be last.
    PayloadAfterEncrypted,
}

/// A parse anomaly.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Anomaly {
    pub offset: usize,
    #[serde(flatten)]
    pub kind: AnomalyKind,
}

/// Result of parsing a datagram that had at least a header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parsed {
    pub message: Message,
    pub anomalies: Vec<Anomaly>,
}

impl Parsed {
    /// Whether the message parsed without any anomaly.
    pub fn is_clean(&self) -> bool {
        self.anomalies.is_empty()
    }
}

/// Parses one IKE message (without a non-ESP marker).
///
/// Returns `Err` only when there is not even a header to work with.
pub fn parse(bytes: &[u8], limits: &CodecLimits) -> Result<Parsed, Anomaly> {
    if bytes.len() > limits.max_message_len {
        return Err(Anomaly {
            offset: 0,
            kind: AnomalyKind::TooLong { len: bytes.len() },
        });
    }
    let header = Header::parse(bytes).ok_or(Anomaly {
        offset: 0,
        kind: AnomalyKind::TooShort { len: bytes.len() },
    })?;
    let mut anomalies = Vec::new();
    let declared = usize::try_from(header.length).unwrap_or(usize::MAX);
    let end = if declared != bytes.len() {
        anomalies.push(Anomaly {
            offset: 24,
            kind: AnomalyKind::LengthMismatch {
                declared: header.length,
                actual: bytes.len(),
            },
        });
        declared.clamp(HEADER_LEN, bytes.len())
    } else {
        declared
    };
    let body = bytes.get(HEADER_LEN..end).unwrap_or(&[]);
    let beyond = bytes.get(end..).unwrap_or(&[]);
    let mut message = Message::new(header.clone());

    let Some(version) = header.ike_version() else {
        anomalies.push(Anomaly {
            offset: 17,
            kind: AnomalyKind::UnknownMajorVersion {
                version: header.version,
            },
        });
        message.trailing = bytes.get(HEADER_LEN..).unwrap_or(&[]).to_vec();
        return Ok(Parsed { message, anomalies });
    };

    if version == IkeVersion::V1 && header.flags & flags::V1_ENCRYPTION != 0 {
        message.encrypted_v1 = Some(body.to_vec());
        message.trailing = beyond.to_vec();
        return Ok(Parsed { message, anomalies });
    }

    let chain = parse_chain(version, header.next_payload, body, HEADER_LEN, limits);
    anomalies.extend(chain.anomalies);
    message.payloads = chain.payloads;
    let mut trailing = chain.rest.to_vec();
    trailing.extend_from_slice(beyond);
    message.trailing = trailing;
    Ok(Parsed { message, anomalies })
}

/// Result of [`parse_chain`].
#[derive(Clone, Debug)]
pub struct Chain<'a> {
    pub payloads: Vec<Payload>,
    pub anomalies: Vec<Anomaly>,
    /// Bytes after the last payload that parsed (padding of a decrypted body, or garbage).
    pub rest: &'a [u8],
}

/// Parses a generic payload chain that starts with type `first` (used for the outer chain and
/// for decrypted bodies). `base_offset` is added to reported offsets.
pub fn parse_chain<'a>(
    version: IkeVersion,
    first: u8,
    bytes: &'a [u8],
    base_offset: usize,
    limits: &CodecLimits,
) -> Chain<'a> {
    let mut r = Reader::new(bytes);
    let mut payloads = Vec::new();
    let mut anomalies = Vec::new();
    let mut next = first;
    let mut after_encrypted = false;
    while next != pt::NONE {
        let offset = base_offset.saturating_add(r.position());
        if after_encrypted {
            anomalies.push(Anomaly {
                offset,
                kind: AnomalyKind::PayloadAfterEncrypted,
            });
            break;
        }
        if payloads.len() >= limits.max_payloads {
            anomalies.push(Anomaly {
                offset,
                kind: AnomalyKind::TooManyPayloads,
            });
            break;
        }
        let declared = r.peek_u16_at(2).map(usize::from);
        let Some(len) = declared.filter(|l| *l >= 4 && *l <= r.remaining()) else {
            anomalies.push(Anomaly {
                offset,
                kind: AnomalyKind::PayloadTruncated { payload_type: next },
            });
            break;
        };
        let (Some(np), Some(fl), Some(_), Some(inner)) =
            (r.u8(), r.u8(), r.u16(), r.take(len.saturating_sub(4)))
        else {
            break;
        };
        let body = match Body::parse(version, next, inner, limits) {
            Some(b) => b,
            None => {
                let kind = if is_known_payload_type(version, next) {
                    AnomalyKind::MalformedPayload { payload_type: next }
                } else {
                    AnomalyKind::UnknownPayloadType {
                        payload_type: next,
                        critical: version == IkeVersion::V2 && fl & 0x80 != 0,
                    }
                };
                anomalies.push(Anomaly { offset, kind });
                Body::Raw {
                    data: inner.to_vec(),
                }
            }
        };
        if matches!(body, Body::Sk { .. } | Body::Skf(_)) {
            after_encrypted = true;
        }
        payloads.push(Payload {
            payload_type: next,
            next_payload: np,
            flags: fl,
            body,
        });
        if after_encrypted {
            // The encrypted payload's next-payload names its first inner payload.
            if !r.is_empty() {
                anomalies.push(Anomaly {
                    offset: base_offset.saturating_add(r.position()),
                    kind: AnomalyKind::PayloadAfterEncrypted,
                });
            }
            break;
        }
        next = np;
    }
    Chain {
        payloads,
        anomalies,
        rest: r.rest(),
    }
}

/// What arrived on the NAT-traversal port (UDP 4500, RFC 3948 §2.2, RFC 7296 §2.23).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Port4500<'a> {
    /// An IKE message after the four-byte non-ESP marker.
    Ike(&'a [u8]),
    /// A one-byte NAT keepalive (0xFF).
    Keepalive,
    /// An ESP packet (non-zero SPI).
    Esp,
    /// Too short to be any of these.
    Malformed,
}

/// Classifies a datagram received on the NAT-traversal port.
pub fn classify_port4500(bytes: &[u8]) -> Port4500<'_> {
    match bytes {
        [0xff] => Port4500::Keepalive,
        [0, 0, 0, 0, rest @ ..] => Port4500::Ike(rest),
        [_, _, _, _, ..] => Port4500::Esp,
        _ => Port4500::Malformed,
    }
}

/// The non-ESP marker prepended to IKE messages on the NAT-traversal port.
pub const NON_ESP_MARKER: [u8; 4] = [0, 0, 0, 0];

/// Encoding failure (a field too long for its length prefix).
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum EncodeError {
    #[error("{0} is too long for its length field")]
    TooLong(&'static str),
    #[error("{0} must be exactly {1} bytes")]
    FixedLength(&'static str, usize),
}

/// Growable output buffer with big-endian writers.
#[derive(Clone, Debug, Default)]
pub(crate) struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub(crate) fn new() -> Self {
        Self::default()
    }
    pub(crate) fn len(&self) -> usize {
        self.buf.len()
    }
    pub(crate) fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }
    pub(crate) fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }
    pub(crate) fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }
    pub(crate) fn bytes(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
    }
    pub(crate) fn fixed(
        &mut self,
        b: &[u8],
        len: usize,
        what: &'static str,
    ) -> Result<(), EncodeError> {
        if b.len() != len {
            return Err(EncodeError::FixedLength(what, len));
        }
        self.bytes(b);
        Ok(())
    }
    /// Writes `len() - start` as a big-endian `u16` at `pos`.
    pub(crate) fn patch_len16(
        &mut self,
        pos: usize,
        start: usize,
        what: &'static str,
    ) -> Result<(), EncodeError> {
        let len = self.buf.len().saturating_sub(start);
        let v = u16::try_from(len).map_err(|_| EncodeError::TooLong(what))?;
        let end = pos.saturating_add(2);
        match self.buf.get_mut(pos..end) {
            Some(slot) => {
                slot.copy_from_slice(&v.to_be_bytes());
                Ok(())
            }
            None => Err(EncodeError::TooLong(what)),
        }
    }
    pub(crate) fn into_vec(self) -> Vec<u8> {
        self.buf
    }
}

mod hex8 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8; 8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 8], D::Error> {
        let s = String::deserialize(d)?;
        let v = hex::decode(s.trim()).map_err(serde::de::Error::custom)?;
        v.try_into()
            .map_err(|_| serde::de::Error::custom("expected 8 bytes"))
    }
}

mod opt_hex {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(b) => s.serialize_some(&hex::encode(b)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        let s: Option<String> = Option::deserialize(d)?;
        s.map(|s| hex::decode(s.trim()).map_err(serde::de::Error::custom))
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_4500() {
        assert_eq!(classify_port4500(&[0xff]), Port4500::Keepalive);
        assert_eq!(classify_port4500(&[0, 0, 0, 0, 1]), Port4500::Ike(&[1]));
        assert_eq!(classify_port4500(&[0, 0, 0, 1, 1]), Port4500::Esp);
        assert_eq!(classify_port4500(&[0, 0]), Port4500::Malformed);
    }

    #[test]
    fn short_datagram_is_an_anomaly() {
        let err = parse(&[0u8; 10], &CodecLimits::default()).unwrap_err();
        assert_eq!(err.kind, AnomalyKind::TooShort { len: 10 });
    }
}
