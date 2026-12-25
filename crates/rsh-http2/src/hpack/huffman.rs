//! HPACK Huffman coding (RFC 7541 §5.2 and Appendix B).
//!
//! The code is canonical, so decoding walks bit by bit and compares against the first code of
//! each length; no large tables are needed and no input can make it panic.

use std::sync::OnceLock;

use bytes::{BufMut, BytesMut};

use super::huffman_table::CODES;

/// Number of bits in the encoding of `input`.
fn encoded_bits(input: &[u8]) -> u64 {
    input
        .iter()
        .map(|&b| u64::from(CODES[usize::from(b)].1))
        .sum()
}

/// Length in octets of the Huffman encoding of `input`.
pub fn encoded_len(input: &[u8]) -> usize {
    usize::try_from(encoded_bits(input).div_ceil(8)).unwrap_or(usize::MAX)
}

/// Appends the Huffman encoding of `input`, padded with the most significant bits of EOS.
pub fn encode(input: &[u8], dst: &mut BytesMut) {
    let mut acc: u64 = 0;
    let mut bits: u32 = 0;
    for &b in input {
        let (code, len) = CODES[usize::from(b)];
        acc = (acc << len) | u64::from(code);
        bits += u32::from(len);
        while bits >= 8 {
            bits -= 8;
            dst.put_u8((acc >> bits) as u8);
        }
        acc &= (1u64 << bits) - 1;
    }
    if bits > 0 {
        let pad = 8 - bits;
        dst.put_u8(((acc << pad) | ((1u64 << pad) - 1)) as u8);
    }
}

/// Huffman decoding failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HuffmanError {
    /// The EOS symbol appeared in the data.
    Eos,
    /// Padding longer than 7 bits or not made of one bits.
    BadPadding,
    /// The output would exceed the caller's limit.
    TooLong,
}

struct Canonical {
    /// For each length 1..=30: (first code, count, offset into `symbols`).
    by_len: [(u32, u32, usize); 31],
    symbols: Vec<u16>,
}

fn canonical() -> &'static Canonical {
    static C: OnceLock<Canonical> = OnceLock::new();
    C.get_or_init(|| {
        let mut syms: Vec<u16> = (0..CODES.len())
            .filter_map(|s| u16::try_from(s).ok())
            .collect();
        syms.sort_by_key(|&s| (CODES[usize::from(s)].1, s));
        let mut by_len = [(0u32, 0u32, 0usize); 31];
        for (i, &s) in syms.iter().enumerate() {
            let (code, len) = CODES[usize::from(s)];
            let slot = &mut by_len[usize::from(len)];
            if slot.1 == 0 {
                *slot = (code, 0, i);
            }
            slot.1 += 1;
        }
        Canonical {
            by_len,
            symbols: syms,
        }
    })
}

/// Decodes `input`, appending to `dst`, refusing to produce more than `max_out` octets.
pub fn decode(input: &[u8], dst: &mut Vec<u8>, max_out: usize) -> Result<(), HuffmanError> {
    decode_with(input, dst, max_out, false)
}

/// [`decode`]; with `long_padding`, padding of 8 to 29 one bits is accepted too (a
/// leniency of some decoders that RFC 7541 §5.2 forbids).
pub fn decode_with(
    input: &[u8],
    dst: &mut Vec<u8>,
    max_out: usize,
    long_padding: bool,
) -> Result<(), HuffmanError> {
    let c = canonical();
    let mut code: u32 = 0;
    let mut len: usize = 0;
    let mut produced = 0usize;
    for &byte in input {
        for shift in (0..8).rev() {
            code = (code << 1) | u32::from((byte >> shift) & 1);
            len += 1;
            let Some(&(first, count, offset)) = c.by_len.get(len) else {
                // 30 bits without a match cannot happen with a complete code, but stay safe.
                return Err(HuffmanError::BadPadding);
            };
            if count > 0 && code >= first && code - first < count {
                let idx = offset + (code - first) as usize;
                let sym = c.symbols.get(idx).copied().unwrap_or(256);
                if sym == 256 {
                    return Err(HuffmanError::Eos);
                }
                if produced >= max_out {
                    return Err(HuffmanError::TooLong);
                }
                dst.push(sym as u8);
                produced += 1;
                code = 0;
                len = 0;
            }
        }
    }
    // Remaining bits must be a prefix of EOS (all ones) and shorter than 8 bits.
    if (len > 7 && !long_padding) || len >= 30 || code != (1u32 << len) - 1 {
        return Err(HuffmanError::BadPadding);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc(s: &[u8]) -> Vec<u8> {
        let mut b = BytesMut::new();
        encode(s, &mut b);
        b.to_vec()
    }

    #[test]
    fn rfc7541_c4_known_answers() {
        assert_eq!(
            enc(b"www.example.com"),
            [
                0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff
            ]
        );
        assert_eq!(enc(b"no-cache"), [0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf]);
        assert_eq!(enc(b"302"), [0x64, 0x02]);
        assert_eq!(encoded_len(b"www.example.com"), 12);
    }

    #[test]
    fn roundtrip_all_bytes() {
        let all: Vec<u8> = (0..=255u8).collect();
        let e = enc(&all);
        let mut out = Vec::new();
        decode(&e, &mut out, 1024).expect("decode");
        assert_eq!(out, all);
    }

    #[test]
    fn rejects_bad_input() {
        let mut out = Vec::new();
        // Eight one bits of padding.
        assert_eq!(decode(&[0xff], &mut out, 10), Err(HuffmanError::BadPadding));
        // EOS encoded explicitly (30 ones) followed by padding.
        assert_eq!(
            decode(&[0xff, 0xff, 0xff, 0xff], &mut out, 10),
            Err(HuffmanError::Eos)
        );
        // Padding of zero bits: '0' is 00000 (5 bits) then 000 is not EOS prefix.
        assert_eq!(decode(&[0x00], &mut out, 10), Err(HuffmanError::BadPadding));
        out.clear();
        assert_eq!(
            decode(&enc(b"abcdef"), &mut out, 3),
            Err(HuffmanError::TooLong)
        );
    }
}
