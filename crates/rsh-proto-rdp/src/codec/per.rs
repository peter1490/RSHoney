//! The subset of ALIGNED BASIC-PER used by T.124 GCC and T.125 MCS domain PDUs.

use super::reader::{DecodeError, EncodeError, Reader};

/// Reads a PER length determinant (one byte, or two bytes with the `10` prefix).
/// Fragmented lengths (`11` prefix) are rejected.
pub fn read_length(r: &mut Reader<'_>) -> Result<usize, DecodeError> {
    let first = r.u8("per length")?;
    if first & 0x80 == 0 {
        return Ok(usize::from(first));
    }
    if first & 0x40 != 0 {
        return Err(r.invalid("per length", "fragmented length not supported"));
    }
    let second = r.u8("per length")?;
    Ok((usize::from(first & 0x3F) << 8) | usize::from(second))
}

/// Writes a PER length determinant.
pub fn write_length(out: &mut Vec<u8>, len: usize) -> Result<(), EncodeError> {
    if len < 0x80 {
        out.push(len as u8);
    } else if len < 0x4000 {
        out.push(0x80 | (len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    } else {
        return Err(EncodeError("per length"));
    }
    Ok(())
}

/// Writes a PER length determinant in its two-octet form, whatever the length.
pub fn write_length_two_octets(out: &mut Vec<u8>, len: usize) -> Result<(), EncodeError> {
    if len >= 0x4000 {
        return Err(EncodeError("per length"));
    }
    out.push(0x80 | (len >> 8) as u8);
    out.push((len & 0xFF) as u8);
    Ok(())
}

/// Reads a constrained whole number with lower bound `min` encoded in two octets.
pub fn read_integer16(r: &mut Reader<'_>, min: u16) -> Result<u16, DecodeError> {
    let v = r.u16_be("per integer16")?;
    v.checked_add(min)
        .ok_or_else(|| r.invalid("per integer16", "overflow"))
}

/// Writes a constrained whole number with lower bound `min` in two octets.
pub fn write_integer16(out: &mut Vec<u8>, value: u16, min: u16) {
    out.extend_from_slice(&value.saturating_sub(min).to_be_bytes());
}

/// Reads an unconstrained INTEGER (length determinant then 1, 2 or 4 bytes).
pub fn read_integer(r: &mut Reader<'_>) -> Result<u32, DecodeError> {
    let len = read_length(r)?;
    match len {
        1 => Ok(u32::from(r.u8("per integer")?)),
        2 => Ok(u32::from(r.u16_be("per integer")?)),
        4 => r.u32_be("per integer"),
        _ => Err(r.invalid("per integer", format!("length {len}"))),
    }
}

/// Writes an unconstrained INTEGER in its smallest of 1, 2 or 4 bytes.
pub fn write_integer(out: &mut Vec<u8>, value: u32) {
    if let Ok(v) = u8::try_from(value) {
        out.extend_from_slice(&[1, v]);
    } else if let Ok(v) = u16::try_from(value) {
        out.push(2);
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        out.push(4);
        out.extend_from_slice(&value.to_be_bytes());
    }
}

/// Reads an OBJECT IDENTIFIER and returns its content octets.
pub fn read_object_identifier<'a>(r: &mut Reader<'a>) -> Result<&'a [u8], DecodeError> {
    let len = read_length(r)?;
    r.take(len, "per object identifier")
}

/// Reads an OCTET STRING with lower size bound `min`.
pub fn read_octet_string<'a>(r: &mut Reader<'a>, min: usize) -> Result<&'a [u8], DecodeError> {
    let len = read_length(r)?
        .checked_add(min)
        .ok_or_else(|| r.invalid("per octet string", "overflow"))?;
    r.take(len, "per octet string")
}

/// Writes an OCTET STRING with lower size bound `min`.
pub fn write_octet_string(out: &mut Vec<u8>, value: &[u8], min: usize) -> Result<(), EncodeError> {
    let extra = value
        .len()
        .checked_sub(min)
        .ok_or(EncodeError("per octet string"))?;
    write_length(out, extra)?;
    out.extend_from_slice(value);
    Ok(())
}

/// Reads a NumericString with lower size bound `min` (two digits per octet); returns the raw
/// packed octets.
pub fn read_numeric_string<'a>(r: &mut Reader<'a>, min: usize) -> Result<&'a [u8], DecodeError> {
    let chars = read_length(r)?
        .checked_add(min)
        .ok_or_else(|| r.invalid("per numeric string", "overflow"))?;
    let octets = chars.div_ceil(2);
    r.take(octets, "per numeric string")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths() {
        let mut out = Vec::new();
        write_length(&mut out, 0x1c).unwrap();
        write_length(&mut out, 0x11c).unwrap();
        assert_eq!(out, [0x1c, 0x81, 0x1c]);
        let mut r = Reader::new(&out);
        assert_eq!(read_length(&mut r).unwrap(), 0x1c);
        assert_eq!(read_length(&mut r).unwrap(), 0x11c);
        assert!(read_length(&mut Reader::new(&[0xc1, 0])).is_err());
        assert!(write_length(&mut Vec::new(), 0x4000).is_err());
        let mut two = Vec::new();
        write_length_two_octets(&mut two, 0x24).unwrap();
        assert_eq!(two, [0x80, 0x24]);
        assert!(write_length_two_octets(&mut Vec::new(), 0x4000).is_err());
    }

    #[test]
    fn integers() {
        let mut out = Vec::new();
        write_integer16(&mut out, 1007, 1001);
        write_integer(&mut out, 1);
        assert_eq!(out, [0, 6, 1, 1]);
        let mut r = Reader::new(&out);
        assert_eq!(read_integer16(&mut r, 1001).unwrap(), 1007);
        assert_eq!(read_integer(&mut r).unwrap(), 1);
        assert!(read_integer16(&mut Reader::new(&[0xff, 0xff]), 1001).is_err());
    }
}
