//! The subset of BER used by T.125 MCS connect PDUs, and of DER used by CredSSP.

use serde::{Deserialize, Serialize};

use super::reader::{DecodeError, EncodeError, Reader};

/// Universal tag: BOOLEAN.
pub const TAG_BOOLEAN: u8 = 0x01;
/// Universal tag: INTEGER.
pub const TAG_INTEGER: u8 = 0x02;
/// Universal tag: OCTET STRING.
pub const TAG_OCTET_STRING: u8 = 0x04;
/// Universal tag: ENUMERATED.
pub const TAG_ENUMERATED: u8 = 0x0A;
/// Universal tag: SEQUENCE (constructed).
pub const TAG_SEQUENCE: u8 = 0x30;

/// How definite lengths are written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LengthForm {
    /// Shortest form (`len < 0x80` in one byte, then `0x81 LL`, then `0x82 LL LL`…).
    Minimal,
    /// Always the long form with two length bytes (`0x82 LL LL`).
    Long2,
    /// Short form below `0x80`, otherwise two length bytes (`0x82 LL LL`).
    ShortOrLong2,
}

/// Reads a definite length (short form or long form with up to four bytes).
pub fn read_length(r: &mut Reader<'_>) -> Result<usize, DecodeError> {
    let first = r.u8("ber length")?;
    if first & 0x80 == 0 {
        return Ok(usize::from(first));
    }
    let n = usize::from(first & 0x7F);
    if n == 0 || n > 4 {
        return Err(r.invalid(
            "ber length",
            format!("unsupported length form 0x{first:02x}"),
        ));
    }
    let mut len: usize = 0;
    for _ in 0..n {
        let b = r.u8("ber length")?;
        len = len
            .checked_mul(256)
            .and_then(|v| v.checked_add(usize::from(b)))
            .ok_or_else(|| r.invalid("ber length", "overflow"))?;
    }
    Ok(len)
}

/// Writes a definite length.
pub fn write_length(out: &mut Vec<u8>, len: usize, form: LengthForm) -> Result<(), EncodeError> {
    match form {
        LengthForm::Minimal | LengthForm::ShortOrLong2 if len < 0x80 => out.push(len as u8),
        LengthForm::Minimal if len <= 0xFF => out.extend_from_slice(&[0x81, len as u8]),
        _ => {
            let v = u16::try_from(len).map_err(|_| EncodeError("ber length"))?;
            out.push(0x82);
            out.extend_from_slice(&v.to_be_bytes());
        }
    }
    Ok(())
}

/// Reads a single-byte tag, checks it, and returns the content length.
pub fn read_tag(r: &mut Reader<'_>, tag: u8, context: &'static str) -> Result<usize, DecodeError> {
    let got = r.u8(context)?;
    if got != tag {
        return Err(r.invalid(context, format!("tag 0x{got:02x}, expected 0x{tag:02x}")));
    }
    read_length(r)
}

/// Reads an `[APPLICATION n]` constructed tag (high-tag-number form when `n > 30`) and returns
/// the content length.
pub fn read_application_tag(r: &mut Reader<'_>, number: u8) -> Result<usize, DecodeError> {
    if number > 30 {
        let a = r.u8("ber application tag")?;
        let b = r.u8("ber application tag")?;
        if a != 0x7F || b != number {
            return Err(r.invalid(
                "ber application tag",
                format!("{a:02x} {b:02x}, expected 7f {number:02x}"),
            ));
        }
    } else {
        let a = r.u8("ber application tag")?;
        if a != 0x60 | number {
            return Err(r.invalid("ber application tag", format!("{a:02x}")));
        }
    }
    read_length(r)
}

/// Writes an `[APPLICATION n]` constructed tag.
pub fn write_application_tag(out: &mut Vec<u8>, number: u8) {
    if number > 30 {
        out.extend_from_slice(&[0x7F, number]);
    } else {
        out.push(0x60 | number);
    }
}

/// Decodes INTEGER content bytes as a 32-bit pattern. Accepts the unsigned encodings MCS
/// implementations emit (`02 02 ff ff` is 65535) and a leading zero byte before a value with
/// its high bit set.
pub fn integer_content_u32(content: &[u8], r: &Reader<'_>) -> Result<u32, DecodeError> {
    let bytes = match content {
        [] => return Err(r.invalid("ber integer", "empty")),
        [0, rest @ ..] if content.len() == 5 => rest,
        _ if content.len() > 4 => return Err(r.invalid("ber integer", "longer than 32 bits")),
        _ => content,
    };
    Ok(bytes
        .iter()
        .fold(0u32, |acc, &b| acc.wrapping_shl(8) | u32::from(b)))
}

/// Decodes INTEGER content bytes as a signed value and returns its 32-bit pattern: `ff` is
/// `0xFFFFFFFF` and `c0 00 00 6d` is `0xC000006D`. A leading zero byte before a value with its
/// high bit set (`00 c0 00 00 6d`, the unsigned encoding) is accepted too.
pub fn integer_content_i32_pattern(content: &[u8], r: &Reader<'_>) -> Result<u32, DecodeError> {
    let negative = content.first().is_some_and(|b| b & 0x80 != 0);
    let value = integer_content_u32(content, r)?;
    let len = content.len();
    if negative && len < 4 {
        // Sign-extend: fill the bytes above the content with ones.
        let bits = u32::try_from(len.saturating_mul(8)).unwrap_or(32);
        return Ok(value | u32::MAX.checked_shl(bits).unwrap_or(0));
    }
    Ok(value)
}

/// Reads an INTEGER as an unsigned 32-bit value.
pub fn read_integer(r: &mut Reader<'_>) -> Result<u32, DecodeError> {
    let len = read_tag(r, TAG_INTEGER, "ber integer")?;
    let content = r.take(len, "ber integer")?;
    integer_content_u32(content, r)
}

/// Writes an INTEGER in minimal two's-complement form (a leading zero byte when the high bit
/// of the first significant byte is set).
pub fn write_integer(out: &mut Vec<u8>, value: u32) {
    let content = integer_bytes_signed_minimal(value);
    out.push(TAG_INTEGER);
    out.push(content.len() as u8);
    out.extend_from_slice(&content);
}

/// Minimal two's-complement content bytes of a non-negative value.
pub fn integer_bytes_signed_minimal(value: u32) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let skip = bytes.iter().take(3).take_while(|&&b| b == 0).count();
    let mut out: Vec<u8> = bytes.get(skip..).unwrap_or(&bytes).to_vec();
    if out.first().is_some_and(|b| b & 0x80 != 0) {
        out.insert(0, 0);
    }
    out
}

/// Minimal content bytes of a 32-bit pattern read as a signed value (`0xC000006D` becomes
/// `c0 00 00 6d`).
pub fn integer_bytes_as_i32(value: u32) -> Vec<u8> {
    let v = value as i32;
    let bytes = v.to_be_bytes();
    let mut start = 0usize;
    while start < 3 {
        let (Some(&cur), Some(&next)) = (bytes.get(start), bytes.get(start + 1)) else {
            break;
        };
        let redundant = (cur == 0x00 && next & 0x80 == 0) || (cur == 0xFF && next & 0x80 != 0);
        if !redundant {
            break;
        }
        start += 1;
    }
    bytes.get(start..).unwrap_or(&bytes).to_vec()
}

/// Reads an OCTET STRING.
pub fn read_octet_string<'a>(r: &mut Reader<'a>) -> Result<&'a [u8], DecodeError> {
    let len = read_tag(r, TAG_OCTET_STRING, "ber octet string")?;
    r.take(len, "ber octet string")
}

/// Reads a BOOLEAN.
pub fn read_boolean(r: &mut Reader<'_>) -> Result<bool, DecodeError> {
    let len = read_tag(r, TAG_BOOLEAN, "ber boolean")?;
    let content = r.take(len, "ber boolean")?;
    match content {
        [b] => Ok(*b != 0),
        _ => Err(r.invalid("ber boolean", "length != 1")),
    }
}

/// Reads an ENUMERATED (one content byte).
pub fn read_enumerated(r: &mut Reader<'_>) -> Result<u8, DecodeError> {
    let len = read_tag(r, TAG_ENUMERATED, "ber enumerated")?;
    let content = r.take(len, "ber enumerated")?;
    match content {
        [b] => Ok(*b),
        _ => Err(r.invalid("ber enumerated", "length != 1")),
    }
}

/// Writes `tag`, a length in `form`, and `content`.
pub fn write_tlv(
    out: &mut Vec<u8>,
    tag: u8,
    content: &[u8],
    form: LengthForm,
) -> Result<(), EncodeError> {
    out.push(tag);
    write_length(out, content.len(), form)?;
    out.extend_from_slice(content);
    Ok(())
}

/// Reads one TLV with a single-byte tag; returns the tag and its content.
pub fn read_tlv<'a>(r: &mut Reader<'a>) -> Result<(u8, &'a [u8]), DecodeError> {
    let tag = r.u8("der tag")?;
    if tag & 0x1F == 0x1F {
        return Err(r.invalid("der tag", "multi-byte tags are not supported"));
    }
    let len = read_length(r)?;
    let content = r.take(len, "der content")?;
    Ok((tag, content))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_integer_patterns() {
        let r = Reader::new(&[]);
        for (content, value) in [
            (&[0xff][..], 0xFFFF_FFFFu32),
            (&[0x80, 0x00, 0x00][..], 0xFF80_0000),
            (&[0xc0, 0x00, 0x00, 0x6d][..], 0xC000_006D),
            (&[0x00, 0xc0, 0x00, 0x00, 0x6d][..], 0xC000_006D),
            (&[0x00, 0x80][..], 0x80),
            (&[0x7f][..], 0x7f),
        ] {
            assert_eq!(integer_content_i32_pattern(content, &r).unwrap(), value);
        }
        for v in [
            0u32,
            1,
            0x7f,
            0x80,
            0xff80_0000,
            0xC000_006D,
            u32::MAX,
            0x8000_0000,
        ] {
            let signed = integer_bytes_as_i32(v);
            assert_eq!(integer_content_i32_pattern(&signed, &r).unwrap(), v);
            let unsigned = integer_bytes_signed_minimal(v);
            assert_eq!(integer_content_i32_pattern(&unsigned, &r).unwrap(), v);
        }
    }

    #[test]
    fn lengths() {
        let mut out = Vec::new();
        write_length(&mut out, 0x7f, LengthForm::Minimal).unwrap();
        write_length(&mut out, 0x80, LengthForm::Minimal).unwrap();
        write_length(&mut out, 0x145, LengthForm::Minimal).unwrap();
        write_length(&mut out, 5, LengthForm::Long2).unwrap();
        assert_eq!(out, [0x7f, 0x81, 0x80, 0x82, 0x01, 0x45, 0x82, 0x00, 0x05]);
        let mut short = Vec::new();
        write_length(&mut short, 0x7f, LengthForm::ShortOrLong2).unwrap();
        write_length(&mut short, 0x80, LengthForm::ShortOrLong2).unwrap();
        assert_eq!(short, [0x7f, 0x82, 0x00, 0x80]);
        let mut r = Reader::new(&out);
        assert_eq!(read_length(&mut r).unwrap(), 0x7f);
        assert_eq!(read_length(&mut r).unwrap(), 0x80);
        assert_eq!(read_length(&mut r).unwrap(), 0x145);
        assert_eq!(read_length(&mut r).unwrap(), 5);
        assert!(read_length(&mut Reader::new(&[0x80])).is_err());
        assert!(read_length(&mut Reader::new(&[0x85, 1, 1, 1, 1, 1])).is_err());
    }

    #[test]
    fn integers() {
        let mut out = Vec::new();
        write_integer(&mut out, 65528);
        write_integer(&mut out, 34);
        write_integer(&mut out, 0);
        // [MS-RDPBCGR] 4.1.4: maxMCSPDUsize = 65528 is `02 03 00 ff f8`.
        assert_eq!(out, [2, 3, 0, 0xff, 0xf8, 2, 1, 0x22, 2, 1, 0]);
        // [MS-RDPBCGR] 4.1.3: the client writes 65535 as `02 02 ff ff`.
        let mut r = Reader::new(&[2, 2, 0xff, 0xff, 2, 3, 0, 0xff, 0xf8]);
        assert_eq!(read_integer(&mut r).unwrap(), 65535);
        assert_eq!(read_integer(&mut r).unwrap(), 65528);
        assert_eq!(integer_bytes_as_i32(0xC000_006D), [0xc0, 0, 0, 0x6d]);
        assert_eq!(integer_bytes_as_i32(6), [6]);
        assert_eq!(integer_bytes_as_i32(0x80), [0, 0x80]);
        assert_eq!(integer_bytes_as_i32(0xFFFF_FFFF), [0xff]);
    }
}
