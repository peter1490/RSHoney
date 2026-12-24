//! Basic Kerberos types (RFC 4120 §5.2).

use serde::{Serialize, Serializer};

use crate::der::{self, DecodeError, Decoder, Deviation, RawField, Tlv};
use crate::time::KerberosTime;

/// A KerberosString or Realm: the bytes as received and the string tag they came with.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KString {
    /// Single-octet universal tag (0x1B GeneralString unless a deviation was tolerated).
    pub tag: u8,
    /// The octets, verbatim.
    pub bytes: Vec<u8>,
}

impl std::fmt::Debug for KString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self.display())
    }
}

impl Serialize for KString {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.display())
    }
}

/// Octets of text after which the printable form of a string or a name is cut.
const DISPLAY_LIMIT: usize = 1024;

/// Printable form of attacker-supplied bytes: valid UTF-8 with control characters escaped,
/// otherwise every non-printable byte as `\xNN`. Bounded to 1 KiB of output.
pub fn escape(bytes: &[u8]) -> String {
    let mut out = String::new();
    match std::str::from_utf8(bytes) {
        Ok(s) => {
            for c in s.chars() {
                if out.len() >= DISPLAY_LIMIT {
                    out.push('…');
                    break;
                }
                if c.is_control() || c == '\\' {
                    for b in c.to_string().bytes() {
                        out.push_str(&format!("\\x{b:02x}"));
                    }
                } else {
                    out.push(c);
                }
            }
        }
        Err(_) => {
            for &b in bytes {
                if out.len() >= DISPLAY_LIMIT {
                    out.push('…');
                    break;
                }
                if (0x20..0x7f).contains(&b) && b != b'\\' {
                    out.push(char::from(b));
                } else {
                    out.push_str(&format!("\\x{b:02x}"));
                }
            }
        }
    }
    out
}

impl KString {
    /// A GeneralString.
    pub fn general(s: impl AsRef<[u8]>) -> Self {
        Self::with_tag(0x1b, s)
    }

    /// A string with an explicit tag octet (persona-driven encoding).
    pub fn with_tag(tag: u8, s: impl AsRef<[u8]>) -> Self {
        Self {
            tag,
            bytes: s.as_ref().to_vec(),
        }
    }

    /// Printable form (see [`escape`]).
    pub fn display(&self) -> String {
        escape(&self.bytes)
    }

    /// DER element.
    pub fn encode(&self) -> Vec<u8> {
        der::string(self.tag, &self.bytes)
    }

    /// Decodes a string element.
    pub fn decode(
        dec: &mut Decoder<'_>,
        tlv: &Tlv<'_>,
        at: &'static str,
    ) -> Result<Self, DecodeError> {
        let (tag, bytes) = dec.string(tlv, at)?;
        Ok(Self { tag, bytes })
    }
}

/// PrincipalName.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PrincipalName {
    /// name-type.
    pub name_type: i32,
    /// name-string components.
    pub components: Vec<KString>,
    /// Unknown fields, preserved.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub extra: Vec<RawField>,
}

impl PrincipalName {
    /// A name with GeneralString components.
    pub fn new(name_type: i32, components: &[&str]) -> Self {
        Self::with_tag(name_type, components, 0x1b)
    }

    /// A name with components of the given string tag.
    pub fn with_tag(name_type: i32, components: &[&str], tag: u8) -> Self {
        Self {
            name_type,
            components: components
                .iter()
                .map(|c| KString::with_tag(tag, c))
                .collect(),
            extra: Vec::new(),
        }
    }

    /// Components joined by `/`, escaped, and cut (with `…`) once it passes 1 KiB.
    ///
    /// The sender chooses the number of components, and this text is copied into every event
    /// that names the principal. The request record keeps every component.
    pub fn display(&self) -> String {
        let mut out = String::new();
        for (i, c) in self.components.iter().enumerate() {
            if out.len() >= DISPLAY_LIMIT {
                out.push('…');
                break;
            }
            if i > 0 {
                out.push('/');
            }
            out.push_str(&c.display());
        }
        out
    }

    /// The component bytes.
    pub fn parts(&self) -> Vec<&[u8]> {
        self.components.iter().map(|c| c.bytes.as_slice()).collect()
    }

    /// DER element.
    pub fn encode(&self) -> Vec<u8> {
        der::explicit_sequence(
            &[
                (0, Some(der::integer(i64::from(self.name_type)))),
                (
                    1,
                    Some(der::sequence_of(
                        self.components.iter().map(KString::encode),
                    )),
                ),
            ],
            &self.extra,
        )
    }

    /// Decodes a PrincipalName.
    pub fn decode(dec: &mut Decoder<'_>, tlv: &Tlv<'_>, depth: u32) -> Result<Self, DecodeError> {
        const AT: &str = "PrincipalName";
        let f = dec.fields(tlv, depth, AT, &[0, 1])?;
        let name_type = dec.int32(&f.req(0)?, AT)?;
        let list = dec.sequence_of(&f.req(1)?, depth + 2, AT)?;
        let mut components = Vec::with_capacity(list.len());
        for c in &list {
            components.push(KString::decode(dec, c, AT)?);
        }
        Ok(Self {
            name_type,
            components,
            extra: f.extra,
        })
    }
}

/// KerberosFlags (BIT STRING, bit 0 is the most significant bit of the first octet).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct KerberosFlags {
    /// Unused bits in the last octet.
    pub unused: u8,
    /// The octets, verbatim.
    pub bits: Vec<u8>,
}

impl std::fmt::Debug for KerberosFlags {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Flags({:08x})", self.value())
    }
}

impl Serialize for KerberosFlags {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format!("{:08x}", self.value()))
    }
}

impl KerberosFlags {
    /// 32 bits from a value where bit 0 is `0x8000_0000`.
    pub fn from_u32(v: u32) -> Self {
        Self {
            unused: 0,
            bits: v.to_be_bytes().to_vec(),
        }
    }

    /// The first 32 bits (missing bits read as zero).
    pub fn value(&self) -> u32 {
        let mut b = [0u8; 4];
        for (slot, v) in b.iter_mut().zip(self.bits.iter()) {
            *slot = *v;
        }
        u32::from_be_bytes(b)
    }

    /// Whether flag `n` (0 = most significant) is set.
    pub fn has(&self, n: u32) -> bool {
        n < 32 && self.value() & (0x8000_0000u32 >> n) != 0
    }

    /// DER element.
    pub fn encode(&self) -> Vec<u8> {
        der::bit_string(self.unused, &self.bits)
    }

    /// Decodes KerberosFlags; fewer than 32 bits is a [`Deviation::ShortBitString`].
    pub fn decode(
        dec: &mut Decoder<'_>,
        tlv: &Tlv<'_>,
        at: &'static str,
    ) -> Result<Self, DecodeError> {
        let (unused, bits) = dec.bit_string(tlv, at)?;
        let nbits = bits
            .len()
            .saturating_mul(8)
            .saturating_sub(usize::from(unused));
        if nbits < 32 {
            dec.deviation(Deviation::ShortBitString, at)?;
        }
        Ok(Self { unused, bits })
    }
}

/// Flag with bit number `n` as a u32 mask.
pub const fn flag(n: u32) -> u32 {
    0x8000_0000u32 >> n
}

/// EncryptedData.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EncryptedData {
    /// etype.
    pub etype: i32,
    /// kvno.
    pub kvno: Option<u32>,
    /// cipher (hex when serialised).
    #[serde(with = "crate::serde_hex")]
    pub cipher: Vec<u8>,
    /// Unknown fields.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub extra: Vec<RawField>,
}

impl EncryptedData {
    /// DER element.
    pub fn encode(&self) -> Vec<u8> {
        der::explicit_sequence(
            &[
                (0, Some(der::integer(i64::from(self.etype)))),
                (1, self.kvno.map(|k| der::integer(i64::from(k)))),
                (2, Some(der::octet_string(&self.cipher))),
            ],
            &self.extra,
        )
    }

    /// Decodes EncryptedData.
    pub fn decode(dec: &mut Decoder<'_>, tlv: &Tlv<'_>, depth: u32) -> Result<Self, DecodeError> {
        const AT: &str = "EncryptedData";
        let f = dec.fields(tlv, depth, AT, &[0, 1, 2])?;
        Ok(Self {
            etype: dec.int32(&f.req(0)?, AT)?,
            kvno: f.get(1).map(|t| dec.uint32(&t, AT)).transpose()?,
            cipher: dec.octets(&f.req(2)?, AT)?,
            extra: f.extra,
        })
    }
}

/// EncryptionKey. The key value is never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct EncryptionKey {
    /// keytype.
    pub keytype: i32,
    /// keyvalue.
    pub keyvalue: zeroize::Zeroizing<Vec<u8>>,
    /// Unknown fields.
    pub extra: Vec<RawField>,
}

impl std::fmt::Debug for EncryptionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "EncryptionKey({}, <redacted>)", self.keytype)
    }
}

impl Serialize for EncryptionKey {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_i32(self.keytype)
    }
}

impl EncryptionKey {
    /// From a protocol key.
    pub fn from_key(k: &crate::crypto::Key) -> Self {
        Self {
            keytype: k.etype().id(),
            keyvalue: zeroize::Zeroizing::new(k.bytes().to_vec()),
            extra: Vec::new(),
        }
    }

    /// As a protocol key, if the type is implemented and the length right.
    pub fn to_key(&self) -> Option<crate::crypto::Key> {
        let e = crate::crypto::Etype::from_id(self.keytype)?;
        crate::crypto::Key::from_bytes(e, &self.keyvalue).ok()
    }

    /// DER element.
    pub fn encode(&self) -> Vec<u8> {
        der::explicit_sequence(
            &[
                (0, Some(der::integer(i64::from(self.keytype)))),
                (1, Some(der::octet_string(&self.keyvalue))),
            ],
            &self.extra,
        )
    }

    /// Decodes EncryptionKey.
    pub fn decode(dec: &mut Decoder<'_>, tlv: &Tlv<'_>, depth: u32) -> Result<Self, DecodeError> {
        const AT: &str = "EncryptionKey";
        let f = dec.fields(tlv, depth, AT, &[0, 1])?;
        Ok(Self {
            keytype: dec.int32(&f.req(0)?, AT)?,
            keyvalue: zeroize::Zeroizing::new(dec.octets(&f.req(1)?, AT)?),
            extra: f.extra,
        })
    }
}

/// Checksum.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Checksum {
    /// cksumtype.
    pub cksumtype: i32,
    /// checksum (hex when serialised).
    #[serde(with = "crate::serde_hex")]
    pub checksum: Vec<u8>,
    /// Unknown fields.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub extra: Vec<RawField>,
}

impl Checksum {
    /// DER element.
    pub fn encode(&self) -> Vec<u8> {
        der::explicit_sequence(
            &[
                (0, Some(der::integer(i64::from(self.cksumtype)))),
                (1, Some(der::octet_string(&self.checksum))),
            ],
            &self.extra,
        )
    }

    /// Decodes Checksum.
    pub fn decode(dec: &mut Decoder<'_>, tlv: &Tlv<'_>, depth: u32) -> Result<Self, DecodeError> {
        const AT: &str = "Checksum";
        let f = dec.fields(tlv, depth, AT, &[0, 1])?;
        Ok(Self {
            cksumtype: dec.int32(&f.req(0)?, AT)?,
            checksum: dec.octets(&f.req(1)?, AT)?,
            extra: f.extra,
        })
    }
}

/// HostAddress.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct HostAddress {
    /// addr-type.
    pub addr_type: i32,
    /// address (hex when serialised).
    #[serde(with = "crate::serde_hex")]
    pub address: Vec<u8>,
    /// Unknown fields.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub extra: Vec<RawField>,
}

impl HostAddress {
    /// DER element.
    pub fn encode(&self) -> Vec<u8> {
        der::explicit_sequence(
            &[
                (0, Some(der::integer(i64::from(self.addr_type)))),
                (1, Some(der::octet_string(&self.address))),
            ],
            &self.extra,
        )
    }

    /// Decodes HostAddress.
    pub fn decode(dec: &mut Decoder<'_>, tlv: &Tlv<'_>, depth: u32) -> Result<Self, DecodeError> {
        const AT: &str = "HostAddress";
        let f = dec.fields(tlv, depth, AT, &[0, 1])?;
        Ok(Self {
            addr_type: dec.int32(&f.req(0)?, AT)?,
            address: dec.octets(&f.req(1)?, AT)?,
            extra: f.extra,
        })
    }

    /// Readable form for IPv4 (2), IPv6 (24) and NetBIOS (20) addresses.
    pub fn display(&self) -> String {
        match (self.addr_type, self.address.len()) {
            (2, 4) => {
                let a: [u8; 4] = self.address.as_slice().try_into().unwrap_or_default();
                std::net::Ipv4Addr::from(a).to_string()
            }
            (24, 16) => {
                let a: [u8; 16] = self.address.as_slice().try_into().unwrap_or_default();
                std::net::Ipv6Addr::from(a).to_string()
            }
            (20, _) => escape(&self.address),
            _ => hex::encode(&self.address),
        }
    }
}

/// Decodes a SEQUENCE OF HostAddress; empty is a [`Deviation::EmptySequence`].
pub fn decode_addresses(
    dec: &mut Decoder<'_>,
    tlv: &Tlv<'_>,
    depth: u32,
    at: &'static str,
) -> Result<Vec<HostAddress>, DecodeError> {
    let list = dec.sequence_of(tlv, depth, at)?;
    if list.is_empty() {
        dec.deviation(Deviation::EmptySequence, at)?;
    }
    list.iter()
        .map(|t| HostAddress::decode(dec, t, depth + 1))
        .collect()
}

/// Encodes a SEQUENCE OF HostAddress.
pub fn encode_addresses(a: &[HostAddress]) -> Vec<u8> {
    der::sequence_of(a.iter().map(HostAddress::encode))
}

/// PA-DATA.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PaData {
    /// padata-type.
    pub padata_type: i32,
    /// padata-value (hex when serialised).
    #[serde(with = "crate::serde_hex")]
    pub value: Vec<u8>,
    /// Unknown fields.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub extra: Vec<RawField>,
}

impl PaData {
    /// A PA-DATA element.
    pub fn new(padata_type: i32, value: Vec<u8>) -> Self {
        Self {
            padata_type,
            value,
            extra: Vec::new(),
        }
    }

    /// DER element (`[1] type, [2] value`).
    pub fn encode(&self) -> Vec<u8> {
        der::explicit_sequence(
            &[
                (1, Some(der::integer(i64::from(self.padata_type)))),
                (2, Some(der::octet_string(&self.value))),
            ],
            &self.extra,
        )
    }

    /// Decodes PA-DATA.
    pub fn decode(dec: &mut Decoder<'_>, tlv: &Tlv<'_>, depth: u32) -> Result<Self, DecodeError> {
        const AT: &str = "PA-DATA";
        let f = dec.fields(tlv, depth, AT, &[1, 2])?;
        Ok(Self {
            padata_type: dec.int32(&f.req(1)?, AT)?,
            value: dec.octets(&f.req(2)?, AT)?,
            extra: f.extra,
        })
    }
}

/// Decodes a SEQUENCE OF PA-DATA; empty is a [`Deviation::EmptySequence`].
pub fn decode_padata(
    dec: &mut Decoder<'_>,
    tlv: &Tlv<'_>,
    depth: u32,
    at: &'static str,
) -> Result<Vec<PaData>, DecodeError> {
    let list = dec.sequence_of(tlv, depth, at)?;
    if list.is_empty() {
        dec.deviation(Deviation::EmptySequence, at)?;
    }
    list.iter()
        .map(|t| PaData::decode(dec, t, depth + 1))
        .collect()
}

/// Encodes METHOD-DATA / SEQUENCE OF PA-DATA.
pub fn encode_padata(p: &[PaData]) -> Vec<u8> {
    der::sequence_of(p.iter().map(PaData::encode))
}

/// One AuthorizationData element.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AuthDataEntry {
    /// ad-type.
    pub ad_type: i32,
    /// ad-data (hex when serialised).
    #[serde(with = "crate::serde_hex")]
    pub ad_data: Vec<u8>,
}

/// Decodes AuthorizationData.
pub fn decode_auth_data(
    dec: &mut Decoder<'_>,
    tlv: &Tlv<'_>,
    depth: u32,
) -> Result<Vec<AuthDataEntry>, DecodeError> {
    const AT: &str = "AuthorizationData";
    let list = dec.sequence_of(tlv, depth, AT)?;
    let mut out = Vec::with_capacity(list.len());
    for t in &list {
        let f = dec.fields(t, depth + 1, AT, &[0, 1])?;
        out.push(AuthDataEntry {
            ad_type: dec.int32(&f.req(0)?, AT)?,
            ad_data: dec.octets(&f.req(1)?, AT)?,
        });
    }
    Ok(out)
}

/// Encodes AuthorizationData.
pub fn encode_auth_data(a: &[AuthDataEntry]) -> Vec<u8> {
    der::sequence_of(a.iter().map(|e| {
        der::explicit_sequence(
            &[
                (0, Some(der::integer(i64::from(e.ad_type)))),
                (1, Some(der::octet_string(&e.ad_data))),
            ],
            &[],
        )
    }))
}

/// TransitedEncoding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TransitedEncoding {
    /// tr-type.
    pub tr_type: i32,
    /// contents (hex when serialised).
    #[serde(with = "crate::serde_hex")]
    pub contents: Vec<u8>,
}

impl TransitedEncoding {
    /// DER element.
    pub fn encode(&self) -> Vec<u8> {
        der::explicit_sequence(
            &[
                (0, Some(der::integer(i64::from(self.tr_type)))),
                (1, Some(der::octet_string(&self.contents))),
            ],
            &[],
        )
    }

    /// Decodes TransitedEncoding.
    pub fn decode(dec: &mut Decoder<'_>, tlv: &Tlv<'_>, depth: u32) -> Result<Self, DecodeError> {
        const AT: &str = "TransitedEncoding";
        let f = dec.fields(tlv, depth, AT, &[0, 1])?;
        Ok(Self {
            tr_type: dec.int32(&f.req(0)?, AT)?,
            contents: dec.octets(&f.req(1)?, AT)?,
        })
    }
}

/// One LastReq element.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LastReqEntry {
    /// lr-type.
    pub lr_type: i32,
    /// lr-value.
    pub lr_value: KerberosTime,
}

/// Decodes LastReq.
pub fn decode_last_req(
    dec: &mut Decoder<'_>,
    tlv: &Tlv<'_>,
    depth: u32,
) -> Result<Vec<LastReqEntry>, DecodeError> {
    const AT: &str = "LastReq";
    let list = dec.sequence_of(tlv, depth, AT)?;
    let mut out = Vec::with_capacity(list.len());
    for t in &list {
        let f = dec.fields(t, depth + 1, AT, &[0, 1])?;
        out.push(LastReqEntry {
            lr_type: dec.int32(&f.req(0)?, AT)?,
            lr_value: KerberosTime::decode(dec, &f.req(1)?, AT)?,
        });
    }
    Ok(out)
}

/// Encodes LastReq.
pub fn encode_last_req(l: &[LastReqEntry]) -> Vec<u8> {
    der::sequence_of(l.iter().map(|e| {
        der::explicit_sequence(
            &[
                (0, Some(der::integer(i64::from(e.lr_type)))),
                (1, Some(e.lr_value.encode())),
            ],
            &[],
        )
    }))
}

/// Decodes a SEQUENCE OF Int32 (etype lists).
pub fn decode_int32_list(
    dec: &mut Decoder<'_>,
    tlv: &Tlv<'_>,
    depth: u32,
    at: &'static str,
) -> Result<Vec<i32>, DecodeError> {
    let list = dec.sequence_of(tlv, depth, at)?;
    list.iter().map(|t| dec.int32(t, at)).collect()
}

/// Encodes a SEQUENCE OF Int32.
pub fn encode_int32_list(v: &[i32]) -> Vec<u8> {
    der::sequence_of(v.iter().map(|i| der::integer(i64::from(*i))))
}
