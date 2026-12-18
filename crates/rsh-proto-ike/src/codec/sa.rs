//! Security association payloads: proposals, transforms and their attributes, for both
//! ISAKMP (IKEv1, RFC 2408 §3.4–3.6) and IKEv2 (RFC 7296 §3.3).
//!
//! Every field that appears on the wire is kept, including reserved bytes, declared counts
//! and the attribute encoding form, so that a parsed structure re-encodes to the same bytes.

use serde::{Deserialize, Serialize};

use super::reader::Reader;
use super::{CodecLimits, EncodeError, Writer};

/// Value of a data attribute, in the form it had (or will have) on the wire.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttrValue {
    /// Type/value form (AF bit set): a two-byte value.
    Short(u16),
    /// Type/length/value form (AF bit clear).
    Long(#[serde(with = "hex_bytes")] Vec<u8>),
}

/// One data attribute (RFC 2408 §3.3, RFC 7296 §3.3.5).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Attribute {
    /// Attribute type, without the AF bit (15 bits).
    pub attr_type: u16,
    pub value: AttrValue,
}

impl Attribute {
    /// The value as an unsigned integer: the short value, or a long value of at most eight
    /// bytes read big-endian. `None` for longer values.
    pub fn as_u64(&self) -> Option<u64> {
        match &self.value {
            AttrValue::Short(v) => Some(u64::from(*v)),
            AttrValue::Long(bytes) => {
                if bytes.len() > 8 {
                    return None;
                }
                let mut out = 0u64;
                for b in bytes {
                    out = (out << 8) | u64::from(*b);
                }
                Some(out)
            }
        }
    }

    /// Whether the attribute uses the short (type/value) form.
    pub fn is_short(&self) -> bool {
        matches!(self.value, AttrValue::Short(_))
    }

    pub(crate) fn parse(r: &mut Reader<'_>) -> Option<Self> {
        let raw_type = r.u16()?;
        let attr_type = raw_type & 0x7fff;
        if raw_type & 0x8000 != 0 {
            Some(Self {
                attr_type,
                value: AttrValue::Short(r.u16()?),
            })
        } else {
            let len = usize::from(r.u16()?);
            Some(Self {
                attr_type,
                value: AttrValue::Long(r.take(len)?.to_vec()),
            })
        }
    }

    pub(crate) fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        let t = self.attr_type & 0x7fff;
        match &self.value {
            AttrValue::Short(v) => {
                w.u16(t | 0x8000);
                w.u16(*v);
            }
            AttrValue::Long(bytes) => {
                w.u16(t);
                w.u16(u16::try_from(bytes.len()).map_err(|_| EncodeError::TooLong("attribute"))?);
                w.bytes(bytes);
            }
        }
        Ok(())
    }
}

pub(crate) fn parse_attributes(bytes: &[u8], limits: &CodecLimits) -> Option<Vec<Attribute>> {
    let mut r = Reader::new(bytes);
    let mut out = Vec::new();
    while !r.is_empty() {
        if out.len() >= limits.max_attributes {
            return None;
        }
        out.push(Attribute::parse(&mut r)?);
    }
    Some(out)
}

// ---------------------------------------------------------------------------------------------
// IKEv1
// ---------------------------------------------------------------------------------------------

/// ISAKMP security association payload body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaV1 {
    /// Domain of interpretation (1 = IPsec).
    pub doi: u32,
    /// The situation field (four bytes for the IPsec DOI's identity-only situation).
    #[serde(with = "hex_bytes")]
    pub situation: Vec<u8>,
    pub proposals: Vec<ProposalV1>,
}

/// ISAKMP proposal substructure.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposalV1 {
    /// Next-payload byte of the proposal's generic header (2 = another proposal, 0 = last).
    pub next: u8,
    pub reserved: u8,
    pub number: u8,
    pub protocol_id: u8,
    #[serde(with = "hex_bytes")]
    pub spi: Vec<u8>,
    /// Number of transforms as declared on the wire (may differ from `transforms.len()`).
    pub declared_transforms: u8,
    pub transforms: Vec<TransformV1>,
}

/// ISAKMP transform substructure.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransformV1 {
    /// Next-payload byte (3 = another transform, 0 = last).
    pub next: u8,
    pub reserved: u8,
    pub number: u8,
    pub transform_id: u8,
    pub reserved2: u16,
    pub attributes: Vec<Attribute>,
}

impl TransformV1 {
    /// First attribute of type `t`.
    pub fn attribute(&self, t: u16) -> Option<&Attribute> {
        self.attributes.iter().find(|a| a.attr_type == t)
    }
}

impl SaV1 {
    pub(crate) fn parse(body: &[u8], limits: &CodecLimits) -> Option<Self> {
        let mut r = Reader::new(body);
        let doi = r.u32()?;
        let situation = r.take(4)?.to_vec();
        let mut proposals = Vec::new();
        while !r.is_empty() {
            if proposals.len() >= limits.max_proposals {
                return None;
            }
            let next = r.u8()?;
            let reserved = r.u8()?;
            let len = usize::from(r.u16()?);
            let inner = r.take(len.checked_sub(4)?)?;
            proposals.push(ProposalV1::parse(next, reserved, inner, limits)?);
        }
        Some(Self {
            doi,
            situation,
            proposals,
        })
    }

    pub(crate) fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.u32(self.doi);
        w.bytes(&self.situation);
        for p in &self.proposals {
            p.encode(w)?;
        }
        Ok(())
    }
}

impl ProposalV1 {
    fn parse(next: u8, reserved: u8, inner: &[u8], limits: &CodecLimits) -> Option<Self> {
        let mut r = Reader::new(inner);
        let number = r.u8()?;
        let protocol_id = r.u8()?;
        let spi_size = usize::from(r.u8()?);
        let declared_transforms = r.u8()?;
        let spi = r.take(spi_size)?.to_vec();
        let mut transforms = Vec::new();
        while !r.is_empty() {
            if transforms.len() >= limits.max_transforms {
                return None;
            }
            let t_next = r.u8()?;
            let t_reserved = r.u8()?;
            let len = usize::from(r.u16()?);
            let t = r.take(len.checked_sub(4)?)?;
            let mut tr = Reader::new(t);
            let number = tr.u8()?;
            let transform_id = tr.u8()?;
            let reserved2 = tr.u16()?;
            let attributes = parse_attributes(tr.rest(), limits)?;
            transforms.push(TransformV1 {
                next: t_next,
                reserved: t_reserved,
                number,
                transform_id,
                reserved2,
                attributes,
            });
        }
        Some(Self {
            next,
            reserved,
            number,
            protocol_id,
            spi,
            declared_transforms,
            transforms,
        })
    }

    pub(crate) fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        let start = w.len();
        w.u8(self.next);
        w.u8(self.reserved);
        w.u16(0);
        w.u8(self.number);
        w.u8(self.protocol_id);
        w.u8(u8::try_from(self.spi.len()).map_err(|_| EncodeError::TooLong("SPI"))?);
        w.u8(self.declared_transforms);
        w.bytes(&self.spi);
        for t in &self.transforms {
            let t_start = w.len();
            w.u8(t.next);
            w.u8(t.reserved);
            w.u16(0);
            w.u8(t.number);
            w.u8(t.transform_id);
            w.u16(t.reserved2);
            for a in &t.attributes {
                a.encode(w)?;
            }
            w.patch_len16(t_start.saturating_add(2), t_start, "transform")?;
        }
        w.patch_len16(start.saturating_add(2), start, "proposal")
    }
}

// ---------------------------------------------------------------------------------------------
// IKEv2
// ---------------------------------------------------------------------------------------------

/// IKEv2 security association payload body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaV2 {
    pub proposals: Vec<ProposalV2>,
}

/// IKEv2 proposal substructure.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposalV2 {
    /// "Last substructure" byte: 2 = more proposals follow, 0 = last.
    pub last: u8,
    pub reserved: u8,
    pub number: u8,
    pub protocol_id: u8,
    #[serde(with = "hex_bytes")]
    pub spi: Vec<u8>,
    /// Number of transforms as declared on the wire.
    pub declared_transforms: u8,
    pub transforms: Vec<TransformV2>,
}

/// IKEv2 transform substructure.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransformV2 {
    /// "Last substructure" byte: 3 = more transforms follow, 0 = last.
    pub last: u8,
    pub reserved: u8,
    /// 1 ENCR, 2 PRF, 3 INTEG, 4 D-H (KE), 5 ESN.
    pub transform_type: u8,
    pub reserved2: u8,
    pub transform_id: u16,
    pub attributes: Vec<Attribute>,
}

impl TransformV2 {
    /// The key-length attribute (type 14), if present.
    pub fn key_length(&self) -> Option<u64> {
        self.attributes
            .iter()
            .find(|a| a.attr_type == 14)
            .and_then(Attribute::as_u64)
    }
}

impl SaV2 {
    pub(crate) fn parse(body: &[u8], limits: &CodecLimits) -> Option<Self> {
        let mut r = Reader::new(body);
        let mut proposals = Vec::new();
        while !r.is_empty() {
            if proposals.len() >= limits.max_proposals {
                return None;
            }
            let last = r.u8()?;
            let reserved = r.u8()?;
            let len = usize::from(r.u16()?);
            let inner = r.take(len.checked_sub(4)?)?;
            let mut pr = Reader::new(inner);
            let number = pr.u8()?;
            let protocol_id = pr.u8()?;
            let spi_size = usize::from(pr.u8()?);
            let declared_transforms = pr.u8()?;
            let spi = pr.take(spi_size)?.to_vec();
            let mut transforms = Vec::new();
            while !pr.is_empty() {
                if transforms.len() >= limits.max_transforms {
                    return None;
                }
                let t_last = pr.u8()?;
                let t_reserved = pr.u8()?;
                let t_len = usize::from(pr.u16()?);
                let t = pr.take(t_len.checked_sub(4)?)?;
                let mut tr = Reader::new(t);
                let transform_type = tr.u8()?;
                let reserved2 = tr.u8()?;
                let transform_id = tr.u16()?;
                let attributes = parse_attributes(tr.rest(), limits)?;
                transforms.push(TransformV2 {
                    last: t_last,
                    reserved: t_reserved,
                    transform_type,
                    reserved2,
                    transform_id,
                    attributes,
                });
            }
            proposals.push(ProposalV2 {
                last,
                reserved,
                number,
                protocol_id,
                spi,
                declared_transforms,
                transforms,
            });
        }
        Some(Self { proposals })
    }

    pub(crate) fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        for p in &self.proposals {
            p.encode(w)?;
        }
        Ok(())
    }
}

impl ProposalV2 {
    pub(crate) fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        let start = w.len();
        w.u8(self.last);
        w.u8(self.reserved);
        w.u16(0);
        w.u8(self.number);
        w.u8(self.protocol_id);
        w.u8(u8::try_from(self.spi.len()).map_err(|_| EncodeError::TooLong("SPI"))?);
        w.u8(self.declared_transforms);
        w.bytes(&self.spi);
        for t in &self.transforms {
            let t_start = w.len();
            w.u8(t.last);
            w.u8(t.reserved);
            w.u16(0);
            w.u8(t.transform_type);
            w.u8(t.reserved2);
            w.u16(t.transform_id);
            for a in &t.attributes {
                a.encode(w)?;
            }
            w.patch_len16(t_start.saturating_add(2), t_start, "transform")?;
        }
        w.patch_len16(start.saturating_add(2), start, "proposal")
    }
}

/// Serde helper: `Vec<u8>` as a lower-case hex string.
pub mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        hex::decode(s.trim()).map_err(serde::de::Error::custom)
    }
}
