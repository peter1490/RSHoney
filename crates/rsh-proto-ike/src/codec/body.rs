//! Payload bodies other than the security association.

use serde::{Deserialize, Serialize};

use super::reader::Reader;
use super::sa::{Attribute, hex_bytes, parse_attributes};
use super::{CodecLimits, EncodeError, Writer};

/// IKEv1 fragment payload (payload type 132, the fragmentation vendor extension): fragment
/// identifier, fragment number from 1, flags (bit 0: last fragment) and a slice of the whole
/// original message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FragmentV1 {
    pub id: u16,
    pub number: u8,
    pub flags: u8,
    #[serde(with = "hex_bytes")]
    pub data: Vec<u8>,
}

impl FragmentV1 {
    /// Flag bit of the last fragment.
    pub const LAST: u8 = 0x01;

    /// Whether this is the last fragment.
    pub fn is_last(&self) -> bool {
        self.flags & Self::LAST != 0
    }

    pub(crate) fn parse(b: &[u8]) -> Option<Self> {
        let mut r = Reader::new(b);
        Some(Self {
            id: r.u16()?,
            number: r.u8()?,
            flags: r.u8()?,
            data: r.take_rest().to_vec(),
        })
    }

    pub(crate) fn encode(&self, w: &mut Writer) {
        w.u16(self.id);
        w.u8(self.number);
        w.u8(self.flags);
        w.bytes(&self.data);
    }
}

/// IKEv1 attribute payload (payload type 14) of the transaction exchange used by XAUTH and
/// mode-config (draft-ietf-ipsec-isakmp-mode-cfg): message type (1 request, 2 reply, 3 set,
/// 4 acknowledge), reserved byte, identifier and data attributes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttrV1 {
    pub cfg_type: u8,
    pub reserved: u8,
    pub identifier: u16,
    pub attributes: Vec<Attribute>,
}

impl AttrV1 {
    pub(crate) fn parse(b: &[u8], limits: &CodecLimits) -> Option<Self> {
        let mut r = Reader::new(b);
        let cfg_type = r.u8()?;
        let reserved = r.u8()?;
        let identifier = r.u16()?;
        Some(Self {
            cfg_type,
            reserved,
            identifier,
            attributes: parse_attributes(r.take_rest(), limits)?,
        })
    }

    pub(crate) fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.u8(self.cfg_type);
        w.u8(self.reserved);
        w.u16(self.identifier);
        for a in &self.attributes {
            a.encode(w)?;
        }
        Ok(())
    }
}

/// IKEv1 identification payload (RFC 2407 §4.6.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdV1 {
    pub id_type: u8,
    pub protocol: u8,
    pub port: u16,
    #[serde(with = "hex_bytes")]
    pub data: Vec<u8>,
}

/// IKEv2 identification payload (RFC 7296 §3.5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdV2 {
    pub id_type: u8,
    #[serde(with = "hex_bytes")]
    pub reserved: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub data: Vec<u8>,
}

/// IKEv2 key exchange payload (RFC 7296 §3.4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeV2 {
    pub group: u16,
    pub reserved: u16,
    #[serde(with = "hex_bytes")]
    pub data: Vec<u8>,
}

/// Certificate or certificate request payload (both versions).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertLike {
    pub encoding: u8,
    #[serde(with = "hex_bytes")]
    pub data: Vec<u8>,
}

/// IKEv2 authentication payload (RFC 7296 §3.8).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthV2 {
    pub method: u8,
    #[serde(with = "hex_bytes")]
    pub reserved: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub data: Vec<u8>,
}

/// Notification payload. `doi` is present for IKEv1 only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notify {
    pub doi: Option<u32>,
    pub protocol_id: u8,
    pub notify_type: u16,
    #[serde(with = "hex_bytes")]
    pub spi: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub data: Vec<u8>,
}

/// Delete payload. `doi` is present for IKEv1 only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Delete {
    pub doi: Option<u32>,
    pub protocol_id: u8,
    pub spi_size: u8,
    pub spis: Vec<Vec<u8>>,
}

/// One traffic selector (RFC 7296 §3.13.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficSelector {
    pub ts_type: u8,
    pub ip_protocol: u8,
    pub start_port: u16,
    pub end_port: u16,
    #[serde(with = "hex_bytes")]
    pub start_address: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub end_address: Vec<u8>,
}

/// Traffic selector payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TsPayload {
    #[serde(with = "hex_bytes")]
    pub reserved: Vec<u8>,
    pub selectors: Vec<TrafficSelector>,
}

/// Configuration attribute (RFC 7296 §3.15.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpAttribute {
    /// The reserved bit in front of the type.
    pub reserved_bit: bool,
    pub attr_type: u16,
    #[serde(with = "hex_bytes")]
    pub value: Vec<u8>,
}

/// Configuration payload (RFC 7296 §3.15).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpPayload {
    /// 1 request, 2 reply, 3 set, 4 ack.
    pub cfg_type: u8,
    #[serde(with = "hex_bytes")]
    pub reserved: Vec<u8>,
    pub attributes: Vec<CpAttribute>,
}

/// EAP message carried in an IKEv2 EAP payload (RFC 3748 §4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EapMessage {
    /// 1 request, 2 response, 3 success, 4 failure.
    pub code: u8,
    pub identifier: u8,
    /// Method type (requests and responses only).
    pub eap_type: Option<u8>,
    #[serde(with = "hex_bytes")]
    pub data: Vec<u8>,
}

/// IKEv2 encrypted fragment header (RFC 7383 §2.5); `data` is IV, ciphertext and ICV.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fragment {
    pub number: u16,
    pub total: u16,
    #[serde(with = "hex_bytes")]
    pub data: Vec<u8>,
}

impl IdV1 {
    pub(crate) fn parse(b: &[u8]) -> Option<Self> {
        let mut r = Reader::new(b);
        Some(Self {
            id_type: r.u8()?,
            protocol: r.u8()?,
            port: r.u16()?,
            data: r.take_rest().to_vec(),
        })
    }
    pub(crate) fn encode(&self, w: &mut Writer) {
        w.u8(self.id_type);
        w.u8(self.protocol);
        w.u16(self.port);
        w.bytes(&self.data);
    }
}

impl IdV2 {
    pub(crate) fn parse(b: &[u8]) -> Option<Self> {
        let mut r = Reader::new(b);
        Some(Self {
            id_type: r.u8()?,
            reserved: r.take(3)?.to_vec(),
            data: r.take_rest().to_vec(),
        })
    }
    pub(crate) fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.u8(self.id_type);
        w.fixed(&self.reserved, 3, "ID reserved")?;
        w.bytes(&self.data);
        Ok(())
    }
}

impl KeV2 {
    pub(crate) fn parse(b: &[u8]) -> Option<Self> {
        let mut r = Reader::new(b);
        Some(Self {
            group: r.u16()?,
            reserved: r.u16()?,
            data: r.take_rest().to_vec(),
        })
    }
    pub(crate) fn encode(&self, w: &mut Writer) {
        w.u16(self.group);
        w.u16(self.reserved);
        w.bytes(&self.data);
    }
}

impl CertLike {
    pub(crate) fn parse(b: &[u8]) -> Option<Self> {
        let mut r = Reader::new(b);
        Some(Self {
            encoding: r.u8()?,
            data: r.take_rest().to_vec(),
        })
    }
    pub(crate) fn encode(&self, w: &mut Writer) {
        w.u8(self.encoding);
        w.bytes(&self.data);
    }
}

impl AuthV2 {
    pub(crate) fn parse(b: &[u8]) -> Option<Self> {
        let mut r = Reader::new(b);
        Some(Self {
            method: r.u8()?,
            reserved: r.take(3)?.to_vec(),
            data: r.take_rest().to_vec(),
        })
    }
    pub(crate) fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.u8(self.method);
        w.fixed(&self.reserved, 3, "AUTH reserved")?;
        w.bytes(&self.data);
        Ok(())
    }
}

impl Notify {
    pub(crate) fn parse(b: &[u8], v1: bool) -> Option<Self> {
        let mut r = Reader::new(b);
        let doi = if v1 { Some(r.u32()?) } else { None };
        let protocol_id = r.u8()?;
        let spi_size = usize::from(r.u8()?);
        let notify_type = r.u16()?;
        let spi = r.take(spi_size)?.to_vec();
        Some(Self {
            doi,
            protocol_id,
            notify_type,
            spi,
            data: r.take_rest().to_vec(),
        })
    }
    pub(crate) fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        if let Some(doi) = self.doi {
            w.u32(doi);
        }
        w.u8(self.protocol_id);
        w.u8(u8::try_from(self.spi.len()).map_err(|_| EncodeError::TooLong("notify SPI"))?);
        w.u16(self.notify_type);
        w.bytes(&self.spi);
        w.bytes(&self.data);
        Ok(())
    }
}

impl Delete {
    pub(crate) fn parse(b: &[u8], v1: bool, limits: &CodecLimits) -> Option<Self> {
        let mut r = Reader::new(b);
        let doi = if v1 { Some(r.u32()?) } else { None };
        let protocol_id = r.u8()?;
        let spi_size = r.u8()?;
        let count = usize::from(r.u16()?);
        if count > limits.max_spis {
            return None;
        }
        let mut spis = Vec::with_capacity(count);
        for _ in 0..count {
            spis.push(r.take(usize::from(spi_size))?.to_vec());
        }
        if !r.is_empty() {
            return None;
        }
        Some(Self {
            doi,
            protocol_id,
            spi_size,
            spis,
        })
    }
    pub(crate) fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        if let Some(doi) = self.doi {
            w.u32(doi);
        }
        w.u8(self.protocol_id);
        w.u8(self.spi_size);
        w.u16(u16::try_from(self.spis.len()).map_err(|_| EncodeError::TooLong("delete"))?);
        for s in &self.spis {
            w.bytes(s);
        }
        Ok(())
    }
}

impl TsPayload {
    pub(crate) fn parse(b: &[u8], limits: &CodecLimits) -> Option<Self> {
        let mut r = Reader::new(b);
        let count = usize::from(r.u8()?);
        if count > limits.max_selectors {
            return None;
        }
        let reserved = r.take(3)?.to_vec();
        let mut selectors = Vec::with_capacity(count);
        for _ in 0..count {
            let ts_type = r.u8()?;
            let ip_protocol = r.u8()?;
            let len = usize::from(r.u16()?);
            let inner = r.take(len.checked_sub(4)?)?;
            let mut ir = Reader::new(inner);
            let start_port = ir.u16()?;
            let end_port = ir.u16()?;
            let addrs = ir.take_rest();
            if !addrs.len().is_multiple_of(2) {
                return None;
            }
            let (start, end) = addrs.split_at(addrs.len() / 2);
            selectors.push(TrafficSelector {
                ts_type,
                ip_protocol,
                start_port,
                end_port,
                start_address: start.to_vec(),
                end_address: end.to_vec(),
            });
        }
        if !r.is_empty() {
            return None;
        }
        Some(Self {
            reserved,
            selectors,
        })
    }
    pub(crate) fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.u8(u8::try_from(self.selectors.len()).map_err(|_| EncodeError::TooLong("TS"))?);
        w.fixed(&self.reserved, 3, "TS reserved")?;
        for s in &self.selectors {
            let start = w.len();
            w.u8(s.ts_type);
            w.u8(s.ip_protocol);
            w.u16(0);
            w.u16(s.start_port);
            w.u16(s.end_port);
            w.bytes(&s.start_address);
            w.bytes(&s.end_address);
            w.patch_len16(start.saturating_add(2), start, "selector")?;
        }
        Ok(())
    }
}

impl CpPayload {
    pub(crate) fn parse(b: &[u8], limits: &CodecLimits) -> Option<Self> {
        let mut r = Reader::new(b);
        let cfg_type = r.u8()?;
        let reserved = r.take(3)?.to_vec();
        let mut attributes = Vec::new();
        while !r.is_empty() {
            if attributes.len() >= limits.max_attributes {
                return None;
            }
            let t = r.u16()?;
            let len = usize::from(r.u16()?);
            attributes.push(CpAttribute {
                reserved_bit: t & 0x8000 != 0,
                attr_type: t & 0x7fff,
                value: r.take(len)?.to_vec(),
            });
        }
        Some(Self {
            cfg_type,
            reserved,
            attributes,
        })
    }
    pub(crate) fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.u8(self.cfg_type);
        w.fixed(&self.reserved, 3, "CP reserved")?;
        for a in &self.attributes {
            let bit = if a.reserved_bit { 0x8000 } else { 0 };
            w.u16(bit | (a.attr_type & 0x7fff));
            w.u16(u16::try_from(a.value.len()).map_err(|_| EncodeError::TooLong("CP"))?);
            w.bytes(&a.value);
        }
        Ok(())
    }
}

impl EapMessage {
    pub(crate) fn parse(b: &[u8]) -> Option<Self> {
        let mut r = Reader::new(b);
        let code = r.u8()?;
        let identifier = r.u8()?;
        let len = usize::from(r.u16()?);
        if len != b.len() {
            return None;
        }
        // A request or response of just the header has no type: RFC 3748 requires one, but
        // implementations accept the message, so it is not a broken payload.
        let (eap_type, data) = match code {
            1 | 2 => (r.u8(), r.take_rest().to_vec()),
            _ => (None, r.take_rest().to_vec()),
        };
        Some(Self {
            code,
            identifier,
            eap_type,
            data,
        })
    }
    pub(crate) fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        let start = w.len();
        w.u8(self.code);
        w.u8(self.identifier);
        w.u16(0);
        if let Some(t) = self.eap_type {
            w.u8(t);
        }
        w.bytes(&self.data);
        w.patch_len16(start.saturating_add(2), start, "EAP")?;
        // The EAP length covers the whole message, header included.
        Ok(())
    }
}

impl Fragment {
    pub(crate) fn parse(b: &[u8]) -> Option<Self> {
        let mut r = Reader::new(b);
        Some(Self {
            number: r.u16()?,
            total: r.u16()?,
            data: r.take_rest().to_vec(),
        })
    }
    pub(crate) fn encode(&self, w: &mut Writer) {
        w.u16(self.number);
        w.u16(self.total);
        w.bytes(&self.data);
    }
}
