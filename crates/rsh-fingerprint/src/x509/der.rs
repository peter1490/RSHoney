//! Minimal, bounded DER reader: enough to walk a certificate without trusting it.

use crate::FingerprintError;

/// Tag class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Class {
    Universal,
    Application,
    Context,
    Private,
}

/// One TLV.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Tlv<'a> {
    pub class: Class,
    pub constructed: bool,
    pub number: u32,
    /// First identifier octet (class, constructed bit and low tag number).
    pub first_octet: u8,
    pub content: &'a [u8],
    /// The whole TLV, header included.
    pub raw: &'a [u8],
}

impl Tlv<'_> {
    pub(crate) fn is(&self, class: Class, constructed: bool, number: u32) -> bool {
        self.class == class && self.constructed == constructed && self.number == number
    }

    pub(crate) fn is_universal(&self, number: u32) -> bool {
        self.class == Class::Universal && self.number == number
    }
}

/// Universal tag numbers used here.
pub(crate) mod tag {
    pub const BOOLEAN: u32 = 1;
    pub const INTEGER: u32 = 2;
    pub const BIT_STRING: u32 = 3;
    pub const OCTET_STRING: u32 = 4;
    pub const NULL: u32 = 5;
    pub const OID: u32 = 6;
    pub const SEQUENCE: u32 = 16;
    pub const SET: u32 = 17;
    pub const UTC_TIME: u32 = 23;
    pub const GENERALIZED_TIME: u32 = 24;
}

/// Reads consecutive TLVs from a buffer.
#[derive(Clone, Debug)]
pub(crate) struct DerReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

fn err(msg: &str) -> FingerprintError {
    FingerprintError::Malformed(format!("DER: {msg}"))
}

impl<'a> DerReader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    pub(crate) fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn byte(&mut self) -> Result<u8, FingerprintError> {
        let b = *self
            .buf
            .get(self.pos)
            .ok_or(FingerprintError::Truncated("DER element"))?;
        self.pos = self.pos.saturating_add(1);
        Ok(b)
    }

    /// Peeks the next TLV without consuming it.
    pub(crate) fn peek(&self) -> Result<Tlv<'a>, FingerprintError> {
        self.clone().read()
    }

    /// Reads the next TLV.
    pub(crate) fn read(&mut self) -> Result<Tlv<'a>, FingerprintError> {
        let start = self.pos;
        let first = self.byte()?;
        let class = match first >> 6 {
            0 => Class::Universal,
            1 => Class::Application,
            2 => Class::Context,
            _ => Class::Private,
        };
        let constructed = first & 0x20 != 0;
        let mut number = u32::from(first & 0x1f);
        if number == 0x1f {
            number = 0;
            // High tag number form: at most 4 continuation octets.
            for i in 0..5 {
                let b = self.byte()?;
                number = number
                    .checked_mul(128)
                    .and_then(|n| n.checked_add(u32::from(b & 0x7f)))
                    .ok_or_else(|| err("tag number overflow"))?;
                if b & 0x80 == 0 {
                    break;
                }
                if i == 4 {
                    return Err(err("tag number too long"));
                }
            }
        }
        let l0 = self.byte()?;
        let len = if l0 & 0x80 == 0 {
            usize::from(l0)
        } else {
            let n = usize::from(l0 & 0x7f);
            if n == 0 {
                return Err(err("indefinite length"));
            }
            if n > 4 {
                return Err(err("length too long"));
            }
            let mut len: usize = 0;
            for _ in 0..n {
                let b = self.byte()?;
                len = len
                    .checked_mul(256)
                    .and_then(|l| l.checked_add(usize::from(b)))
                    .ok_or_else(|| err("length overflow"))?;
            }
            len
        };
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| err("length overflow"))?;
        let content = self
            .buf
            .get(self.pos..end)
            .ok_or(FingerprintError::Truncated("DER content"))?;
        let raw = self.buf.get(start..end).unwrap_or(&[]);
        self.pos = end;
        Ok(Tlv {
            class,
            constructed,
            number,
            first_octet: first,
            content,
            raw,
        })
    }

    /// Reads the next TLV and checks it is a universal `number`.
    pub(crate) fn expect(
        &mut self,
        number: u32,
        what: &'static str,
    ) -> Result<Tlv<'a>, FingerprintError> {
        let t = self.read()?;
        if t.is_universal(number) {
            Ok(t)
        } else {
            Err(FingerprintError::Malformed(format!(
                "DER: expected {what}, found tag {:#04x}",
                t.first_octet
            )))
        }
    }
}

/// Dotted-decimal form of OID content octets. Falls back to `hex:<octets>` when an arc does
/// not fit in 64 bits or the encoding is malformed.
pub(crate) fn oid_to_string(content: &[u8]) -> String {
    fn inner(content: &[u8]) -> Option<String> {
        let mut arcs: Vec<u64> = Vec::new();
        let mut cur: u64 = 0;
        let mut in_arc = false;
        for b in content {
            cur = cur.checked_mul(128)?.checked_add(u64::from(b & 0x7f))?;
            in_arc = b & 0x80 != 0;
            if !in_arc {
                arcs.push(cur);
                cur = 0;
            }
        }
        if in_arc || arcs.is_empty() {
            return None;
        }
        let first = *arcs.first()?;
        let (a, b) = if first < 40 {
            (0, first)
        } else if first < 80 {
            (1, first - 40)
        } else {
            (2, first - 80)
        };
        let mut out = format!("{a}.{b}");
        for arc in arcs.get(1..)? {
            out.push('.');
            out.push_str(&arc.to_string());
        }
        Some(out)
    }
    inner(content).unwrap_or_else(|| format!("hex:{}", hex::encode(content)))
}

/// Name of a universal string type (for the shape: string encodings matter).
pub(crate) fn string_type_name(t: &Tlv<'_>) -> String {
    if t.class != Class::Universal {
        return format!("tag{:#04x}", t.first_octet);
    }
    match t.number {
        12 => "UTF8String".into(),
        19 => "PrintableString".into(),
        20 => "TeletexString".into(),
        22 => "IA5String".into(),
        26 => "VisibleString".into(),
        28 => "UniversalString".into(),
        30 => "BMPString".into(),
        n => format!("universal{n}"),
    }
}

/// Lossy text of a directory string value (BMP/Universal decoded, others as UTF-8).
pub(crate) fn string_value(t: &Tlv<'_>) -> String {
    match (t.class, t.number) {
        (Class::Universal, 30) => {
            let units: Vec<u16> = t
                .content
                .chunks_exact(2)
                .map(|c| {
                    u16::from_be_bytes([
                        c.first().copied().unwrap_or(0),
                        c.get(1).copied().unwrap_or(0),
                    ])
                })
                .collect();
            String::from_utf16_lossy(&units)
        }
        (Class::Universal, 28) => t
            .content
            .chunks_exact(4)
            .map(|c| {
                let v = u32::from_be_bytes([
                    c.first().copied().unwrap_or(0),
                    c.get(1).copied().unwrap_or(0),
                    c.get(2).copied().unwrap_or(0),
                    c.get(3).copied().unwrap_or(0),
                ]);
                char::from_u32(v).unwrap_or('\u{fffd}')
            })
            .collect(),
        _ => String::from_utf8_lossy(t.content).into_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oids_decode() {
        assert_eq!(oid_to_string(&[0x55, 0x04, 0x03]), "2.5.4.3");
        assert_eq!(
            oid_to_string(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]),
            "1.2.840.113549.1.1.11"
        );
        assert_eq!(oid_to_string(&[0x88, 0x37]), "2.999");
        assert_eq!(oid_to_string(&[0x86]), "hex:86");
        assert_eq!(oid_to_string(&[]), "hex:");
    }

    #[test]
    fn rejects_indefinite_and_overlong() {
        assert!(DerReader::new(&[0x30, 0x80, 0, 0]).read().is_err());
        assert!(DerReader::new(&[0x30, 0x85, 1, 1, 1, 1, 1]).read().is_err());
        assert!(DerReader::new(&[0x30, 0x05, 1]).read().is_err());
        let t = DerReader::new(&[0x5f, 0x81, 0x00, 0x00]).read();
        assert!(matches!(t, Ok(ref t) if t.number == 128 && t.class == Class::Application));
    }
}
