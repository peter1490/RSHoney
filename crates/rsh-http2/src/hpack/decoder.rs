//! HPACK decoder (RFC 7541 §6) with explicit limits and a record of how each field was
//! represented on the wire (client fingerprint material).

use bytes::Bytes;
use serde::{Deserialize, Serialize};

use super::huffman::{self, HuffmanError};
use super::table::{DynamicTable, STATIC_LEN, static_entry};

/// How a header field was represented in the block.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldRepresentation {
    /// Indexed header field (RFC 7541 §6.1).
    Indexed,
    /// Literal with incremental indexing (§6.2.1).
    IncrementalIndexing,
    /// Literal without indexing (§6.2.2).
    WithoutIndexing,
    /// Literal never indexed (§6.2.3).
    NeverIndexed,
}

/// One decoded header field, with its raw name and value as sent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedField {
    pub name: Bytes,
    pub value: Bytes,
    pub representation: FieldRepresentation,
    /// Table index of the field (indexed) or of its name (literal with indexed name).
    pub index: Option<u32>,
    /// The name literal was Huffman-coded.
    pub huffman_name: bool,
    /// The value literal was Huffman-coded.
    pub huffman_value: bool,
}

/// Result of decoding one header block.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecodedBlock {
    /// Fields in wire order. Empty past the point where `truncated` was set.
    pub fields: Vec<DecodedField>,
    /// Dynamic table size updates found at the start of the block.
    pub size_updates: Vec<u32>,
    /// Header list size as defined by RFC 9113 §6.5.2 (name + value + 32 per field).
    pub list_size: u64,
    /// The list exceeded the caller's limit; later fields were decoded (to keep the table in
    /// step) but not kept.
    pub truncated: bool,
}

/// HPACK decoding failure. The dynamic table is out of step afterwards: the connection must
/// treat it as a COMPRESSION_ERROR.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    #[error("header block truncated")]
    Truncated,
    #[error("integer overflow")]
    IntegerOverflow,
    #[error("index {0} out of range")]
    BadIndex(u64),
    #[error("invalid Huffman data")]
    Huffman,
    #[error("dynamic table size update {0} exceeds the allowed maximum")]
    SizeUpdateTooLarge(u64),
    #[error("dynamic table size update after a header field")]
    SizeUpdateNotAtStart,
}

impl From<HuffmanError> for DecodeError {
    fn from(_: HuffmanError) -> Self {
        DecodeError::Huffman
    }
}

/// Decodes an HPACK integer with an `n`-bit prefix starting at `*pos`. Values above
/// `u32::MAX` are refused.
pub fn decode_int(buf: &[u8], pos: &mut usize, n: u8) -> Result<u64, DecodeError> {
    let first = *buf.get(*pos).ok_or(DecodeError::Truncated)?;
    *pos += 1;
    let mask: u8 = if n >= 8 { 0xff } else { (1u8 << n) - 1 };
    let mut value = u64::from(first & mask);
    if value < u64::from(mask) {
        return Ok(value);
    }
    let mut shift = 0u32;
    loop {
        let b = *buf.get(*pos).ok_or(DecodeError::Truncated)?;
        *pos += 1;
        if shift > 28 {
            return Err(DecodeError::IntegerOverflow);
        }
        value += u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            break;
        }
        shift += 7;
    }
    if value > u64::from(u32::MAX) {
        return Err(DecodeError::IntegerOverflow);
    }
    Ok(value)
}

/// HPACK decoder state for one connection.
#[derive(Clone, Debug)]
pub struct Decoder {
    table: DynamicTable,
    /// Our advertised SETTINGS_HEADER_TABLE_SIZE: the largest size update the peer may send.
    max_allowed: usize,
    long_huffman_padding: bool,
    late_size_update: bool,
}

impl Decoder {
    /// A decoder whose table may grow up to `max_allowed` octets (initially that size).
    pub fn new(max_allowed: usize) -> Self {
        Self {
            table: DynamicTable::new(max_allowed),
            max_allowed,
            long_huffman_padding: false,
            late_size_update: false,
        }
    }

    /// A decoder for a new connection: the table starts at the protocol default of 4096
    /// octets (what the client's encoder assumes before any update), and size updates up to
    /// `max_allowed` are accepted.
    pub fn for_connection(max_allowed: usize) -> Self {
        Self {
            table: DynamicTable::new(super::encoder::DEFAULT_TABLE_SIZE.min(max_allowed)),
            max_allowed,
            long_huffman_padding: false,
            late_size_update: false,
        }
    }

    /// Relaxes two rules of RFC 7541 as some decoders do: all-one Huffman padding longer
    /// than 7 bits, and a dynamic table size update after a header field.
    pub fn set_leniency(&mut self, long_huffman_padding: bool, late_size_update: bool) {
        self.long_huffman_padding = long_huffman_padding;
        self.late_size_update = late_size_update;
    }

    /// Current dynamic table.
    pub fn table(&self) -> &DynamicTable {
        &self.table
    }

    /// Decodes one complete header block. Fields beyond `max_list_size` are not kept.
    pub fn decode(
        &mut self,
        block: &[u8],
        max_list_size: u64,
    ) -> Result<DecodedBlock, DecodeError> {
        let mut out = DecodedBlock::default();
        let mut pos = 0usize;
        let mut seen_field = false;
        while let Some(&b) = block.get(pos) {
            if b & 0x80 != 0 {
                let idx = decode_int(block, &mut pos, 7)?;
                let (name, value) = self.lookup(idx)?;
                self.push(
                    &mut out,
                    max_list_size,
                    DecodedField {
                        name,
                        value,
                        representation: FieldRepresentation::Indexed,
                        index: u32::try_from(idx).ok(),
                        huffman_name: false,
                        huffman_value: false,
                    },
                );
                seen_field = true;
            } else if b & 0xe0 == 0x20 {
                if seen_field && !self.late_size_update {
                    return Err(DecodeError::SizeUpdateNotAtStart);
                }
                let size = decode_int(block, &mut pos, 5)?;
                let size_usize = usize::try_from(size).map_err(|_| DecodeError::IntegerOverflow)?;
                if size_usize > self.max_allowed {
                    return Err(DecodeError::SizeUpdateTooLarge(size));
                }
                self.table.set_max_size(size_usize);
                out.size_updates
                    .push(u32::try_from(size).unwrap_or(u32::MAX));
            } else {
                let (repr, prefix) = if b & 0xc0 == 0x40 {
                    (FieldRepresentation::IncrementalIndexing, 6)
                } else if b & 0xf0 == 0x10 {
                    (FieldRepresentation::NeverIndexed, 4)
                } else {
                    (FieldRepresentation::WithoutIndexing, 4)
                };
                let idx = decode_int(block, &mut pos, prefix)?;
                let (name, huffman_name, index) = if idx == 0 {
                    let (s, h) = read_string(block, &mut pos, self.long_huffman_padding)?;
                    (s, h, None)
                } else {
                    let (n, _) = self.lookup(idx)?;
                    (n, false, u32::try_from(idx).ok())
                };
                let (value, huffman_value) =
                    read_string(block, &mut pos, self.long_huffman_padding)?;
                if repr == FieldRepresentation::IncrementalIndexing {
                    self.table.insert(name.clone(), value.clone());
                }
                self.push(
                    &mut out,
                    max_list_size,
                    DecodedField {
                        name,
                        value,
                        representation: repr,
                        index,
                        huffman_name,
                        huffman_value,
                    },
                );
                seen_field = true;
            }
        }
        Ok(out)
    }

    fn push(&self, out: &mut DecodedBlock, max_list_size: u64, f: DecodedField) {
        let sz = (f.name.len() as u64)
            .saturating_add(f.value.len() as u64)
            .saturating_add(32);
        out.list_size = out.list_size.saturating_add(sz);
        if out.list_size > max_list_size {
            out.truncated = true;
        }
        if !out.truncated {
            out.fields.push(f);
        }
    }

    fn lookup(&self, idx: u64) -> Result<(Bytes, Bytes), DecodeError> {
        let i = usize::try_from(idx).map_err(|_| DecodeError::BadIndex(idx))?;
        if i == 0 {
            return Err(DecodeError::BadIndex(idx));
        }
        if i <= STATIC_LEN {
            let (n, v) = static_entry(i).ok_or(DecodeError::BadIndex(idx))?;
            return Ok((
                Bytes::from_static(n.as_bytes()),
                Bytes::from_static(v.as_bytes()),
            ));
        }
        self.table
            .get(i - STATIC_LEN - 1)
            .cloned()
            .ok_or(DecodeError::BadIndex(idx))
    }
}

/// Reads a string literal (RFC 7541 §5.2).
fn read_string(
    block: &[u8],
    pos: &mut usize,
    long_padding: bool,
) -> Result<(Bytes, bool), DecodeError> {
    let huff = block.get(*pos).ok_or(DecodeError::Truncated)? & 0x80 != 0;
    let len = decode_int(block, pos, 7)?;
    let len = usize::try_from(len).map_err(|_| DecodeError::Truncated)?;
    let end = pos.checked_add(len).ok_or(DecodeError::Truncated)?;
    let raw = block.get(*pos..end).ok_or(DecodeError::Truncated)?;
    *pos = end;
    if huff {
        let mut out = Vec::with_capacity(len.saturating_mul(8) / 5 + 1);
        let cap = len.saturating_mul(8) / 5 + 1;
        huffman::decode_with(raw, &mut out, cap, long_padding)?;
        Ok((Bytes::from(out), true))
    } else {
        Ok((Bytes::copy_from_slice(raw), false))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    fn pairs(b: &DecodedBlock) -> Vec<(String, String)> {
        b.fields
            .iter()
            .map(|f| {
                (
                    String::from_utf8_lossy(&f.name).into_owned(),
                    String::from_utf8_lossy(&f.value).into_owned(),
                )
            })
            .collect()
    }

    fn p(v: &[(&str, &str)]) -> Vec<(String, String)> {
        v.iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect()
    }

    #[test]
    fn integers_rfc7541_c1() {
        let mut pos = 0;
        assert_eq!(decode_int(&[0x0a], &mut pos, 5), Ok(10));
        let mut pos = 0;
        assert_eq!(decode_int(&[0x1f, 0x9a, 0x0a], &mut pos, 5), Ok(1337));
        assert_eq!(pos, 3);
        let mut pos = 0;
        assert_eq!(decode_int(&[0x2a], &mut pos, 8), Ok(42));
        let mut pos = 0;
        assert_eq!(
            decode_int(&[0x1f, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01], &mut pos, 5),
            Err(DecodeError::IntegerOverflow)
        );
        let mut pos = 0;
        assert_eq!(
            decode_int(&[0x1f, 0xff], &mut pos, 5),
            Err(DecodeError::Truncated)
        );
    }

    #[test]
    fn requests_rfc7541_c3_and_c4() {
        // C.3: without Huffman.
        let mut d = Decoder::new(4096);
        let b = d
            .decode(&unhex("828684410f7777772e6578616d706c652e636f6d"), 1 << 20)
            .expect("c3.1");
        assert_eq!(
            pairs(&b),
            p(&[
                (":method", "GET"),
                (":scheme", "http"),
                (":path", "/"),
                (":authority", "www.example.com")
            ])
        );
        assert_eq!(d.table().size(), 57);
        // C.4: with Huffman, fresh decoder.
        let mut d = Decoder::new(4096);
        let b = d
            .decode(&unhex("828684418cf1e3c2e5f23a6ba0ab90f4ff"), 1 << 20)
            .expect("c4.1");
        assert_eq!(b.fields[3].value, "www.example.com");
        assert!(b.fields[3].huffman_value);
        assert_eq!(b.fields[3].index, Some(1));
        let b = d
            .decode(&unhex("828684be5886a8eb10649cbf"), 1 << 20)
            .expect("c4.2");
        assert_eq!(
            pairs(&b),
            p(&[
                (":method", "GET"),
                (":scheme", "http"),
                (":path", "/"),
                (":authority", "www.example.com"),
                ("cache-control", "no-cache")
            ])
        );
        let b = d
            .decode(
                &unhex("828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf"),
                1 << 20,
            )
            .expect("c4.3");
        assert_eq!(
            pairs(&b),
            p(&[
                (":method", "GET"),
                (":scheme", "https"),
                (":path", "/index.html"),
                (":authority", "www.example.com"),
                ("custom-key", "custom-value")
            ])
        );
        assert_eq!(d.table().size(), 164);
    }

    #[test]
    fn errors_and_limits() {
        let mut d = Decoder::new(4096);
        assert_eq!(d.decode(&[0x80], 100), Err(DecodeError::BadIndex(0)));
        assert_eq!(d.decode(&[0xbe], 100), Err(DecodeError::BadIndex(62)));
        // Size update above the allowed maximum (4097 = 0x3f 0xe2 0x1f).
        assert_eq!(
            d.decode(&[0x3f, 0xe2, 0x1f], 100),
            Err(DecodeError::SizeUpdateTooLarge(4097))
        );
        // Size update after a field.
        assert_eq!(
            d.decode(&[0x82, 0x20], 100),
            Err(DecodeError::SizeUpdateNotAtStart)
        );
        // Literal string longer than the block.
        assert_eq!(
            d.decode(&[0x00, 0x05, b'a'], 100),
            Err(DecodeError::Truncated)
        );
        // List limit: fields beyond are dropped but decoding continues.
        let mut d = Decoder::new(4096);
        let b = d.decode(&[0x82, 0x86, 0x84], 80).expect("decode");
        assert!(b.truncated);
        assert_eq!(b.fields.len(), 1);
        assert_eq!(b.list_size, 42 + 43 + 38);
        // Size update at start is recorded and applied.
        let b = d.decode(&[0x20, 0x82], 100).expect("decode");
        assert_eq!(b.size_updates, vec![0]);
        assert_eq!(d.table().max_size(), 0);
    }
}
