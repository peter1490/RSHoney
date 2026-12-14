//! A minimal DER writer. Output is built from templates (local data), so the only failure is
//! an invalid object identifier.

/// Tag constants.
pub(crate) mod tag {
    pub const BOOLEAN: u8 = 0x01;
    pub const INTEGER: u8 = 0x02;
    pub const BIT_STRING: u8 = 0x03;
    pub const OCTET_STRING: u8 = 0x04;
    pub const NULL: u8 = 0x05;
    pub const OID: u8 = 0x06;
    pub const UTF8_STRING: u8 = 0x0c;
    pub const PRINTABLE_STRING: u8 = 0x13;
    pub const TELETEX_STRING: u8 = 0x14;
    pub const IA5_STRING: u8 = 0x16;
    pub const UTC_TIME: u8 = 0x17;
    pub const GENERALIZED_TIME: u8 = 0x18;
    pub const VISIBLE_STRING: u8 = 0x1a;
    pub const BMP_STRING: u8 = 0x1e;
    pub const SEQUENCE: u8 = 0x30;
    pub const SET: u8 = 0x31;
}

/// Encodes a definite length.
fn length(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap_or(0));
        return;
    }
    let be = (len as u64).to_be_bytes();
    let skip = be.iter().take_while(|b| **b == 0).count();
    let bytes = be.get(skip..).unwrap_or(&[]);
    out.push(0x80 | u8::try_from(bytes.len()).unwrap_or(0));
    out.extend_from_slice(bytes);
}

/// A complete TLV.
pub(crate) fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len().saturating_add(6));
    out.push(tag);
    length(content.len(), &mut out);
    out.extend_from_slice(content);
    out
}

/// A constructed TLV from already-encoded parts.
pub(crate) fn cons(tag: u8, parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(tag, &parts.concat())
}

pub(crate) fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    cons(tag::SEQUENCE, parts)
}

/// INTEGER from an unsigned big-endian magnitude (minimal encoding).
pub(crate) fn uint(be: &[u8]) -> Vec<u8> {
    let skip = be.iter().take_while(|b| **b == 0).count();
    let mut content: Vec<u8> = be.get(skip..).unwrap_or(&[]).to_vec();
    if content.first().is_none_or(|b| *b & 0x80 != 0) {
        content.insert(0, 0);
    }
    tlv(tag::INTEGER, &content)
}

pub(crate) fn small_uint(v: u64) -> Vec<u8> {
    uint(&v.to_be_bytes())
}

pub(crate) fn boolean(v: bool) -> Vec<u8> {
    tlv(tag::BOOLEAN, &[if v { 0xff } else { 0 }])
}

pub(crate) fn null() -> Vec<u8> {
    tlv(tag::NULL, &[])
}

pub(crate) fn octets(b: &[u8]) -> Vec<u8> {
    tlv(tag::OCTET_STRING, b)
}

/// BIT STRING with `unused` trailing bits.
pub(crate) fn bits(unused: u8, b: &[u8]) -> Vec<u8> {
    let mut c = vec![unused];
    c.extend_from_slice(b);
    tlv(tag::BIT_STRING, &c)
}

/// OBJECT IDENTIFIER from dotted notation. `None` if malformed.
pub(crate) fn oid(dotted: &str) -> Option<Vec<u8>> {
    let arcs: Vec<u64> = dotted
        .split('.')
        .map(|a| a.parse::<u64>().ok())
        .collect::<Option<_>>()?;
    let (&first, rest) = arcs.split_first()?;
    let (&second, rest) = rest.split_first()?;
    if first > 2 || (first < 2 && second > 39) {
        return None;
    }
    let mut content = Vec::new();
    push_base128(first.checked_mul(40)?.checked_add(second)?, &mut content);
    for a in rest {
        push_base128(*a, &mut content);
    }
    Some(tlv(tag::OID, &content))
}

fn push_base128(mut v: u64, out: &mut Vec<u8>) {
    let mut tmp = vec![u8::try_from(v & 0x7f).unwrap_or(0)];
    v >>= 7;
    while v > 0 {
        tmp.push(0x80 | u8::try_from(v & 0x7f).unwrap_or(0));
        v >>= 7;
    }
    tmp.reverse();
    out.extend_from_slice(&tmp);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_encodings() {
        assert_eq!(oid("2.5.4.3"), Some(vec![0x06, 0x03, 0x55, 0x04, 0x03]));
        assert_eq!(
            oid("1.2.840.113549.1.1.11"),
            Some(vec![
                0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b
            ])
        );
        assert_eq!(oid("3.1"), None);
        assert_eq!(small_uint(0), vec![2, 1, 0]);
        assert_eq!(small_uint(128), vec![2, 2, 0, 0x80]);
        assert_eq!(uint(&[0, 0, 1]), vec![2, 1, 1]);
        let long = tlv(4, &[0u8; 300]);
        assert_eq!(long.get(..4), Some(&[4u8, 0x82, 0x01, 0x2c][..]));
    }
}
