//! Bounds-checked little-endian readers, string codecs and hex helpers.
//!
//! Every reader returns `None` instead of panicking when the input is too short.

use std::fmt;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Reads a little-endian `u16` at `off`.
pub(crate) fn u16_at(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([*s.first()?, *s.get(1)?]))
}

/// Reads a little-endian `u32` at `off`.
pub(crate) fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    let arr: [u8; 4] = s.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

/// Reads a little-endian `u64` at `off`.
pub(crate) fn u64_at(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off.checked_add(8)?)?;
    let arr: [u8; 8] = s.try_into().ok()?;
    Some(u64::from_le_bytes(arr))
}

/// Reads `N` bytes at `off`.
pub(crate) fn array_at<const N: usize>(b: &[u8], off: usize) -> Option<[u8; N]> {
    b.get(off..off.checked_add(N)?)?.try_into().ok()
}

/// An NTLMSSP payload field descriptor: length, maximum length and offset.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldRef {
    pub len: u16,
    pub max_len: u16,
    pub offset: u32,
}

impl FieldRef {
    /// Reads the 8-byte descriptor at `off`.
    pub(crate) fn read(b: &[u8], off: usize) -> Option<Self> {
        Some(Self {
            len: u16_at(b, off)?,
            max_len: u16_at(b, off.checked_add(2)?)?,
            offset: u32_at(b, off.checked_add(4)?)?,
        })
    }

    /// Appends the 8-byte descriptor.
    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.len.to_le_bytes());
        out.extend_from_slice(&self.max_len.to_le_bytes());
        out.extend_from_slice(&self.offset.to_le_bytes());
    }

    /// The referenced bytes, or `None` when they lie outside `msg`.
    pub(crate) fn slice<'a>(&self, msg: &'a [u8]) -> Option<&'a [u8]> {
        if self.len == 0 {
            return Some(&[]);
        }
        let start = usize::try_from(self.offset).ok()?;
        let end = start.checked_add(usize::from(self.len))?;
        msg.get(start..end)
    }
}

/// A string field of an NTLMSSP message: the bytes exactly as received, and a lossy text
/// rendering for display and policy lookups.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NtlmString {
    /// Bytes exactly as they appeared on the wire.
    #[serde(with = "hex_serde")]
    pub raw: Vec<u8>,
    /// Decoded text (UTF-16LE or OEM); invalid sequences become U+FFFD.
    pub text: String,
}

impl NtlmString {
    /// Decodes `raw` as UTF-16LE when `unicode`, otherwise as OEM (Latin-1 mapping).
    pub fn decode(raw: &[u8], unicode: bool) -> Self {
        Self::decode_with(raw, unicode, &OemCodePage::default())
    }

    /// Decodes `raw` as UTF-16LE when `unicode`, otherwise with the OEM code page `cp`.
    pub fn decode_with(raw: &[u8], unicode: bool, cp: &OemCodePage) -> Self {
        let text = if unicode {
            utf16le_lossy(raw)
        } else {
            cp.decode(raw)
        };
        Self {
            raw: raw.to_vec(),
            text,
        }
    }

    /// True when no bytes were sent.
    pub fn is_empty(&self) -> bool {
        self.raw.is_empty()
    }
}

/// Decodes UTF-16LE, replacing unpaired surrogates and a trailing odd byte with U+FFFD.
pub fn utf16le_lossy(raw: &[u8]) -> String {
    let units = raw.chunks_exact(2).map(|c| {
        u16::from_le_bytes([
            c.first().copied().unwrap_or(0),
            c.get(1).copied().unwrap_or(0),
        ])
    });
    let mut s: String = char::decode_utf16(units)
        .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect();
    if raw.len() % 2 == 1 {
        s.push(char::REPLACEMENT_CHARACTER);
    }
    s
}

/// Decodes OEM bytes with a Latin-1 mapping (lossless for display).
pub fn oem_lossy(raw: &[u8]) -> String {
    raw.iter().map(|&b| char::from(b)).collect()
}

/// Encodes UTF-16LE.
pub fn to_utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// Encodes OEM: ASCII as is, anything else as `?`.
pub fn to_oem(s: &str) -> Vec<u8> {
    s.chars()
        .map(|c| if c.is_ascii() { c as u8 } else { b'?' })
        .collect()
}

/// The OEM character set of the strings an NTLM peer sends or receives without
/// `NEGOTIATE_UNICODE`. Bytes below 0x80 are ASCII in every variant; the variants differ in
/// bytes 0x80–0xFF.
///
/// No code page table is built in: a product's table is persona data, given as the 128
/// characters that bytes 0x80–0xFF stand for.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum OemCodePage {
    /// Decode bytes 0x80–0xFF as U+0080–U+00FF, encode anything outside ASCII as `?`. The
    /// historical behaviour of this crate.
    #[default]
    AsciiLatin1,
    /// ISO 8859-1 in both directions; characters above U+00FF are encoded as `?`.
    Latin1,
    /// A single-byte code page.
    Table {
        /// Free-form name for reports (`cp850`...).
        name: String,
        /// Exactly 128 characters: the character of byte 0x80, then 0x81, ... 0xFF. U+FFFD
        /// marks a byte with no character.
        high: String,
        /// The byte written for a character the table cannot encode (ASCII; default `?`).
        #[serde(default = "question_mark")]
        replacement: u8,
    },
}

fn question_mark() -> u8 {
    b'?'
}

impl OemCodePage {
    /// Checks a table code page for the right size and an ASCII replacement byte.
    pub fn validate(&self) -> Result<(), String> {
        if let Self::Table {
            high, replacement, ..
        } = self
        {
            let n = high.chars().count();
            if n != 128 {
                return Err(format!(
                    "oem_code_page.high must hold 128 characters, has {n}"
                ));
            }
            if !replacement.is_ascii() {
                return Err("oem_code_page.replacement must be an ASCII byte".into());
            }
        }
        Ok(())
    }

    /// Decodes OEM bytes. Bytes the code page leaves undefined become U+FFFD.
    pub fn decode(&self, raw: &[u8]) -> String {
        match self {
            Self::AsciiLatin1 | Self::Latin1 => oem_lossy(raw),
            Self::Table { high, .. } => raw
                .iter()
                .map(|&b| {
                    if b < 0x80 {
                        char::from(b)
                    } else {
                        high.chars()
                            .nth(usize::from(b - 0x80))
                            .unwrap_or(char::REPLACEMENT_CHARACTER)
                    }
                })
                .collect(),
        }
    }

    /// Encodes text as OEM bytes; characters outside the code page become the replacement.
    pub fn encode(&self, s: &str) -> Vec<u8> {
        match self {
            Self::AsciiLatin1 => to_oem(s),
            Self::Latin1 => s
                .chars()
                .map(|c| u8::try_from(u32::from(c)).unwrap_or(b'?'))
                .collect(),
            Self::Table {
                high, replacement, ..
            } => s
                .chars()
                .map(|c| {
                    if c.is_ascii() {
                        return c as u8;
                    }
                    if c == char::REPLACEMENT_CHARACTER {
                        return *replacement;
                    }
                    high.chars()
                        .position(|h| h == c)
                        .and_then(|i| u8::try_from(i).ok())
                        .and_then(|i| i.checked_add(0x80))
                        .unwrap_or(*replacement)
                })
                .collect(),
        }
    }
}

/// Lower-case hexadecimal.
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        s.push(char::from(DIGITS[usize::from(b >> 4)]));
        s.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    s
}

/// Parses hexadecimal, ignoring ASCII whitespace and `:` separators.
pub fn unhex(s: &str) -> Result<Vec<u8>, String> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b':')
        .collect();
    if !digits.len().is_multiple_of(2) {
        return Err("odd number of hexadecimal digits".to_owned());
    }
    digits
        .chunks_exact(2)
        .map(|pair| {
            let hi = hex_val(pair.first().copied().unwrap_or(0))?;
            let lo = hex_val(pair.get(1).copied().unwrap_or(0))?;
            Ok((hi << 4) | lo)
        })
        .collect()
}

fn hex_val(c: u8) -> Result<u8, String> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(format!("invalid hexadecimal digit {:?}", char::from(c))),
    }
}

/// Constant-time equality for secrets of equal public length.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// A byte string that (de)serialises as hexadecimal text.
#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub struct HexBytes(pub Vec<u8>);

impl fmt::Debug for HexBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HexBytes({})", hex(&self.0))
    }
}

impl Serialize for HexBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex(&self.0))
    }
}

impl<'de> Deserialize<'de> for HexBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        unhex(&s).map(HexBytes).map_err(D::Error::custom)
    }
}

/// `#[serde(with = "hex_serde")]` for `Vec<u8>` fields.
pub mod hex_serde {
    use super::*;

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(deserializer)?;
        unhex(&s).map_err(D::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readers_are_bounded() {
        let b = [1u8, 2, 3];
        assert_eq!(u16_at(&b, 1), Some(0x0302));
        assert_eq!(u16_at(&b, 2), None);
        assert_eq!(u32_at(&b, 0), None);
        assert_eq!(u64_at(&b, usize::MAX), None);
        assert_eq!(FieldRef::read(&b, 0), None);
        let f = FieldRef {
            len: 4,
            max_len: 4,
            offset: u32::MAX,
        };
        assert_eq!(f.slice(&b), None);
    }

    #[test]
    fn strings() {
        assert_eq!(utf16le_lossy(&to_utf16le("Dömain")), "Dömain");
        assert_eq!(utf16le_lossy(&[0x41, 0x00, 0x42]), "A\u{fffd}");
        assert_eq!(utf16le_lossy(&[0x00, 0xd8]), "\u{fffd}");
        assert_eq!(oem_lossy(b"AB\xe9"), "ABé");
        assert_eq!(to_oem("Aé"), b"A?");
        assert_eq!(unhex("0a:FF 10").unwrap(), vec![0x0a, 0xff, 0x10]);
        assert!(unhex("0").is_err());
        assert!(unhex("zz").is_err());
        assert_eq!(hex(&[0xde, 0xad]), "dead");
    }
}
