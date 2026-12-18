//! HPACK (RFC 7541) header block decoder: integers, Huffman strings, the static and dynamic
//! tables. Bounded: every string, field count and table size has a limit, and no input makes
//! it panic.

use serde::{Deserialize, Serialize};

use super::hpack_tables::{
    HUFFMAN_COUNT, HUFFMAN_FIRST, HUFFMAN_OFFSET, HUFFMAN_SYMBOLS, STATIC_TABLE,
};
use crate::FingerprintError;

/// How a header field was represented on the wire (RFC 7541 §6). Clients differ in which
/// representation they pick for which header, so the sequence is itself a trait.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HpackRepresentation {
    /// Indexed header field (§6.1).
    Indexed,
    /// Literal with incremental indexing (§6.2.1).
    Incremental,
    /// Literal without indexing (§6.2.2).
    WithoutIndexing,
    /// Literal never indexed (§6.2.3).
    NeverIndexed,
}

/// One decoded header field.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Http2HeaderField {
    /// Field name (lossily decoded as UTF-8).
    pub name: String,
    /// Field value (lossily decoded as UTF-8).
    pub value: String,
    /// Wire representation.
    pub representation: HpackRepresentation,
    /// Table index used for the field (indexed) or for its name (literal with indexed name).
    pub index: Option<u32>,
    /// The literal name was Huffman-coded.
    pub huffman_name: bool,
    /// The literal value was Huffman-coded.
    pub huffman_value: bool,
}

/// Bounds for the HPACK decoder.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HpackLimits {
    /// Dynamic table size the decoder allows (the server's `SETTINGS_HEADER_TABLE_SIZE`;
    /// 4096 unless the server announced otherwise). A size update above it is an error.
    pub max_table_size: usize,
    /// Largest decoded string.
    pub max_string_len: usize,
    /// Largest number of fields decoded from one block.
    pub max_fields: usize,
}

impl Default for HpackLimits {
    fn default() -> Self {
        Self {
            max_table_size: 4096,
            max_string_len: 16 * 1024,
            max_fields: 256,
        }
    }
}

/// Decoder state (the dynamic table) carried across header blocks of one connection.
#[derive(Clone, Debug)]
pub struct HpackDecoder {
    limits: HpackLimits,
    /// Newest first.
    dynamic: std::collections::VecDeque<(Vec<u8>, Vec<u8>)>,
    size: usize,
    max_size: usize,
    /// Size updates seen, in order.
    pub size_updates: Vec<usize>,
}

/// Per-entry overhead of the dynamic table (RFC 7541 §4.1).
const ENTRY_OVERHEAD: usize = 32;

impl HpackDecoder {
    /// A decoder with an empty dynamic table of `limits.max_table_size`.
    pub fn new(limits: HpackLimits) -> Self {
        Self {
            limits,
            dynamic: std::collections::VecDeque::new(),
            size: 0,
            max_size: limits.max_table_size,
            size_updates: Vec::new(),
        }
    }

    fn evict(&mut self) {
        while self.size > self.max_size {
            match self.dynamic.pop_back() {
                Some((n, v)) => {
                    let s = entry_size(&n, &v);
                    self.size = self.size.saturating_sub(s);
                }
                None => {
                    self.size = 0;
                    break;
                }
            }
        }
    }

    fn insert(&mut self, name: Vec<u8>, value: Vec<u8>) {
        let s = entry_size(&name, &value);
        if s > self.max_size {
            // §4.4: an entry larger than the table empties it and is not added.
            self.dynamic.clear();
            self.size = 0;
            return;
        }
        self.size = self.size.saturating_add(s);
        self.dynamic.push_front((name, value));
        self.evict();
    }

    fn lookup(&self, index: u32) -> Result<(Vec<u8>, Vec<u8>), FingerprintError> {
        let i = usize::try_from(index).map_err(|_| bad("HPACK index out of range"))?;
        if i == 0 {
            return Err(bad("HPACK index 0"));
        }
        if let Some((n, v)) = STATIC_TABLE.get(i.saturating_sub(1)) {
            return Ok((n.as_bytes().to_vec(), v.as_bytes().to_vec()));
        }
        let d = i.saturating_sub(STATIC_TABLE.len().saturating_add(1));
        self.dynamic
            .get(d)
            .cloned()
            .ok_or_else(|| bad("HPACK index beyond the dynamic table"))
    }

    /// Decodes one complete header block.
    pub fn decode_block(
        &mut self,
        block: &[u8],
    ) -> Result<Vec<Http2HeaderField>, FingerprintError> {
        let mut out = Vec::new();
        let mut pos = 0usize;
        let mut field_seen = false;
        while let Some(&b) = block.get(pos) {
            if out.len() >= self.limits.max_fields {
                return Err(FingerprintError::LimitExceeded("HPACK fields per block"));
            }
            if b & 0x80 != 0 {
                let idx = read_int(block, &mut pos, 7)?;
                let (n, v) = self.lookup(idx)?;
                out.push(field(
                    n,
                    v,
                    HpackRepresentation::Indexed,
                    Some(idx),
                    false,
                    false,
                ));
                field_seen = true;
            } else if b & 0xe0 == 0x20 {
                // §6.3 dynamic table size update: only at the start of a block (§4.2).
                if field_seen {
                    return Err(bad("HPACK table size update after a field"));
                }
                let new = read_int(block, &mut pos, 5)?;
                let new = usize::try_from(new).unwrap_or(usize::MAX);
                if new > self.limits.max_table_size {
                    return Err(bad("HPACK table size update above the limit"));
                }
                self.max_size = new;
                self.evict();
                if self.size_updates.len() < 16 {
                    self.size_updates.push(new);
                }
            } else {
                let (rep, prefix) = if b & 0xc0 == 0x40 {
                    (HpackRepresentation::Incremental, 6)
                } else if b & 0xf0 == 0x10 {
                    (HpackRepresentation::NeverIndexed, 4)
                } else {
                    (HpackRepresentation::WithoutIndexing, 4)
                };
                let idx = read_int(block, &mut pos, prefix)?;
                let (name, huffman_name, index) = if idx == 0 {
                    let (s, h) = read_string(block, &mut pos, self.limits.max_string_len)?;
                    (s, h, None)
                } else {
                    (self.lookup(idx)?.0, false, Some(idx))
                };
                let (value, huffman_value) =
                    read_string(block, &mut pos, self.limits.max_string_len)?;
                if rep == HpackRepresentation::Incremental {
                    self.insert(name.clone(), value.clone());
                }
                out.push(field(name, value, rep, index, huffman_name, huffman_value));
                field_seen = true;
            }
        }
        Ok(out)
    }
}

fn entry_size(name: &[u8], value: &[u8]) -> usize {
    name.len()
        .saturating_add(value.len())
        .saturating_add(ENTRY_OVERHEAD)
}

fn field(
    name: Vec<u8>,
    value: Vec<u8>,
    representation: HpackRepresentation,
    index: Option<u32>,
    huffman_name: bool,
    huffman_value: bool,
) -> Http2HeaderField {
    Http2HeaderField {
        name: String::from_utf8_lossy(&name).into_owned(),
        value: String::from_utf8_lossy(&value).into_owned(),
        representation,
        index,
        huffman_name,
        huffman_value,
    }
}

fn bad(msg: &str) -> FingerprintError {
    FingerprintError::Malformed(msg.to_owned())
}

/// Reads an HPACK integer with an `n`-bit prefix (RFC 7541 §5.1), at most `u32`.
fn read_int(buf: &[u8], pos: &mut usize, n: u8) -> Result<u32, FingerprintError> {
    let first = *buf
        .get(*pos)
        .ok_or(FingerprintError::Truncated("HPACK integer"))?;
    *pos = pos.saturating_add(1);
    let max_prefix: u32 = (1u32 << n).saturating_sub(1);
    let prefix = u32::from(first) & max_prefix;
    if prefix < max_prefix {
        return Ok(prefix);
    }
    let mut value = u64::from(prefix);
    let mut shift = 0u32;
    loop {
        let b = *buf
            .get(*pos)
            .ok_or(FingerprintError::Truncated("HPACK integer"))?;
        *pos = pos.saturating_add(1);
        if shift > 28 {
            return Err(FingerprintError::LimitExceeded("HPACK integer"));
        }
        // shift <= 28, so the term fits in 35 bits.
        value = value.saturating_add(u64::from(b & 0x7f) << shift);
        if value > u64::from(u32::MAX) {
            return Err(FingerprintError::LimitExceeded("HPACK integer"));
        }
        if b & 0x80 == 0 {
            return u32::try_from(value)
                .map_err(|_| FingerprintError::LimitExceeded("HPACK integer"));
        }
        shift = shift.saturating_add(7);
    }
}

/// Reads a string literal (§5.2): returns the decoded bytes and whether it was Huffman-coded.
fn read_string(
    buf: &[u8],
    pos: &mut usize,
    max: usize,
) -> Result<(Vec<u8>, bool), FingerprintError> {
    let huffman = buf.get(*pos).is_some_and(|b| b & 0x80 != 0);
    let len = usize::try_from(read_int(buf, pos, 7)?).unwrap_or(usize::MAX);
    if len > max {
        return Err(FingerprintError::LimitExceeded("HPACK string length"));
    }
    let end = pos
        .checked_add(len)
        .ok_or(FingerprintError::Truncated("HPACK string"))?;
    let raw = buf
        .get(*pos..end)
        .ok_or(FingerprintError::Truncated("HPACK string"))?;
    *pos = end;
    if huffman {
        Ok((huffman_decode(raw, max)?, true))
    } else {
        Ok((raw.to_vec(), false))
    }
}

/// Decodes a Huffman-coded string (Appendix B, canonical code). Rejects EOS in the data,
/// padding longer than 7 bits and padding that is not the most significant bits of EOS.
pub(crate) fn huffman_decode(data: &[u8], max: usize) -> Result<Vec<u8>, FingerprintError> {
    let mut out = Vec::with_capacity(data.len().saturating_mul(8) / 5);
    let mut code: u32 = 0;
    let mut len: usize = 0;
    for byte in data {
        for i in (0..8).rev() {
            let bit = u32::from((byte >> i) & 1);
            code = (code << 1) | bit;
            len = len.saturating_add(1);
            if len > 30 {
                return Err(bad("HPACK Huffman code longer than 30 bits"));
            }
            let (Some(&count), Some(&first), Some(&offset)) = (
                HUFFMAN_COUNT.get(len),
                HUFFMAN_FIRST.get(len),
                HUFFMAN_OFFSET.get(len),
            ) else {
                return Err(bad("HPACK Huffman table"));
            };
            if count == 0 || code < first {
                continue;
            }
            let rel = code.saturating_sub(first);
            if rel >= u32::from(count) {
                continue;
            }
            let at = usize::from(offset).saturating_add(usize::try_from(rel).unwrap_or(0));
            let sym = *HUFFMAN_SYMBOLS
                .get(at)
                .ok_or_else(|| bad("HPACK Huffman table"))?;
            let sym = u8::try_from(sym).map_err(|_| bad("HPACK Huffman EOS in string"))?;
            if out.len() >= max {
                return Err(FingerprintError::LimitExceeded("HPACK string length"));
            }
            out.push(sym);
            code = 0;
            len = 0;
        }
    }
    if len > 7 {
        return Err(bad("HPACK Huffman padding longer than 7 bits"));
    }
    let ones = (1u32 << len).saturating_sub(1);
    if code != ones {
        return Err(bad("HPACK Huffman padding is not EOS"));
    }
    Ok(out)
}
