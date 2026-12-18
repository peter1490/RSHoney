//! Minimal DER, SSH-wire and PEM writers, plus the bounded PEM-armour finder the key
//! extractors share. Only what the private-key and JWT kinds need; nothing here parses DER
//! generically (extractors look for fixed prefixes instead, which is bounded by
//! construction).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use num_bigint::BigUint;

/// DER tag of an INTEGER.
pub(crate) const TAG_INTEGER: u8 = 0x02;
/// DER tag of a BIT STRING.
pub(crate) const TAG_BIT_STRING: u8 = 0x03;
/// DER tag of an OCTET STRING.
pub(crate) const TAG_OCTET_STRING: u8 = 0x04;
/// DER tag of NULL.
pub(crate) const TAG_NULL: u8 = 0x05;
/// DER tag of an OBJECT IDENTIFIER.
pub(crate) const TAG_OID: u8 = 0x06;
/// DER tag of a SEQUENCE.
pub(crate) const TAG_SEQUENCE: u8 = 0x30;

/// Encoded OID 1.2.840.113549.1.1.1 (rsaEncryption).
pub(crate) const OID_RSA_ENCRYPTION: &[u8] =
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
/// Encoded OID 1.2.840.10045.2.1 (id-ecPublicKey).
pub(crate) const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
/// Encoded OID 1.2.840.10045.3.1.7 (prime256v1).
pub(crate) const OID_PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

/// Appends a DER definite length.
pub(crate) fn push_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap_or(0));
        return;
    }
    let bytes = len.to_be_bytes();
    let skip = bytes.iter().take_while(|b| **b == 0).count();
    let significant = bytes.get(skip..).unwrap_or_default();
    out.push(0x80 | u8::try_from(significant.len()).unwrap_or(0));
    out.extend_from_slice(significant);
}

/// A complete TLV.
pub(crate) fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len().saturating_add(6));
    out.push(tag);
    push_len(&mut out, content.len());
    out.extend_from_slice(content);
    out
}

/// A SEQUENCE of already-encoded elements.
pub(crate) fn sequence(parts: &[&[u8]]) -> Vec<u8> {
    let content: Vec<u8> = parts.iter().flat_map(|p| p.iter().copied()).collect();
    tlv(TAG_SEQUENCE, &content)
}

/// Content bytes of a non-negative INTEGER given big-endian magnitude bytes.
fn integer_content(be: &[u8]) -> Vec<u8> {
    let skip = be.iter().take_while(|b| **b == 0).count();
    let mag = be.get(skip..).unwrap_or_default();
    let mut content = Vec::with_capacity(mag.len().saturating_add(1));
    if mag.first().is_none_or(|b| b & 0x80 != 0) {
        content.push(0);
    }
    content.extend_from_slice(mag);
    content
}

/// A non-negative INTEGER from big-endian magnitude bytes.
pub(crate) fn integer_bytes(be: &[u8]) -> Vec<u8> {
    tlv(TAG_INTEGER, &integer_content(be))
}

/// A non-negative INTEGER.
pub(crate) fn integer(n: &BigUint) -> Vec<u8> {
    integer_bytes(&n.to_bytes_be())
}

/// A small non-negative INTEGER.
pub(crate) fn integer_u32(v: u32) -> Vec<u8> {
    integer_bytes(&v.to_be_bytes())
}

/// An OID from its encoded content.
pub(crate) fn oid(content: &[u8]) -> Vec<u8> {
    tlv(TAG_OID, content)
}

/// A BIT STRING with no unused bits.
pub(crate) fn bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut content = Vec::with_capacity(bytes.len().saturating_add(1));
    content.push(0);
    content.extend_from_slice(bytes);
    tlv(TAG_BIT_STRING, &content)
}

/// A constructed context-specific tag `[n]`.
pub(crate) fn context(n: u8, content: &[u8]) -> Vec<u8> {
    tlv(0xa0 | (n & 0x1f), content)
}

/// SSH wire `uint32`.
pub(crate) fn ssh_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

/// SSH wire `string`.
pub(crate) fn ssh_string(out: &mut Vec<u8>, bytes: &[u8]) {
    ssh_u32(out, u32::try_from(bytes.len()).unwrap_or(u32::MAX));
    out.extend_from_slice(bytes);
}

/// SSH wire `mpint` of a non-negative integer (RFC 4251 §5).
pub(crate) fn ssh_mpint(out: &mut Vec<u8>, n: &BigUint) {
    let be = n.to_bytes_be();
    if be.iter().all(|b| *b == 0) {
        ssh_u32(out, 0);
        return;
    }
    ssh_string(out, &integer_content(&be));
}

/// PEM armour with `width`-character lines and a trailing newline.
pub(crate) fn pem(label: &str, der: &[u8], width: usize) -> String {
    let b64 = STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(width.max(4)) {
        out.push_str(&String::from_utf8_lossy(chunk));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// A decoded PEM block found in a layer.
pub(crate) struct PemBlock {
    /// Start of `-----BEGIN` in the layer.
    pub(crate) start: usize,
    /// End (exclusive) of the `-----END …-----` line.
    pub(crate) end: usize,
    /// Decoded body.
    pub(crate) der: Vec<u8>,
}

/// Finds PEM blocks with `label` in `layer`: at most `max_blocks`, each body at most
/// `max_body` bytes. Headers (`Proc-Type:` lines) and whitespace inside the body are skipped.
pub(crate) fn pem_blocks(
    layer: &[u8],
    label: &str,
    max_blocks: usize,
    max_body: usize,
) -> Vec<PemBlock> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut out = Vec::new();
    let mut from = 0usize;
    while out.len() < max_blocks {
        let Some(rest) = layer.get(from..) else { break };
        let Some(rel) = memchr::memmem::find(rest, begin.as_bytes()) else {
            break;
        };
        let start = from.saturating_add(rel);
        let body_start = start.saturating_add(begin.len());
        let window_end = layer.len().min(body_start.saturating_add(max_body));
        let Some(window) = layer.get(body_start..window_end) else {
            break;
        };
        let Some(end_rel) = memchr::memmem::find(window, end.as_bytes()) else {
            from = body_start;
            continue;
        };
        let body = window.get(..end_rel).unwrap_or_default();
        let cleaned: Vec<u8> = body
            .split(|b| *b == b'\n')
            .filter(|line| !line.contains(&b':'))
            .flat_map(|line| line.iter().copied())
            .filter(|b| b.is_ascii_alphanumeric() || *b == b'+' || *b == b'/' || *b == b'=')
            .collect();
        if let Ok(der) = STANDARD.decode(&cleaned) {
            out.push(PemBlock {
                start,
                end: body_start.saturating_add(end_rel).saturating_add(end.len()),
                der,
            });
        }
        from = body_start.saturating_add(end_rel);
    }
    out
}

/// Positions of `needle` in `hay`, at most `max`.
pub(crate) fn find_all(hay: &[u8], needle: &[u8], max: usize) -> Vec<usize> {
    memchr::memmem::find_iter(hay, needle).take(max).collect()
}

/// Reads an SSH `uint32` at `at`.
pub(crate) fn read_u32(bytes: &[u8], at: usize) -> Option<u32> {
    let b = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes([
        *b.first()?,
        *b.get(1)?,
        *b.get(2)?,
        *b.get(3)?,
    ]))
}

/// Reads an SSH `string` at `at`: `(content, position after it)`; at most `max` bytes.
pub(crate) fn read_string(bytes: &[u8], at: usize, max: usize) -> Option<(&[u8], usize)> {
    let len = usize::try_from(read_u32(bytes, at)?).ok()?;
    if len > max {
        return None;
    }
    let s = at.checked_add(4)?;
    let e = s.checked_add(len)?;
    Some((bytes.get(s..e)?, e))
}

/// Magnitude of an SSH `mpint` (leading sign byte stripped); `None` if negative.
pub(crate) fn mpint_magnitude(content: &[u8]) -> Option<&[u8]> {
    if content.first().is_some_and(|b| b & 0x80 != 0) {
        return None;
    }
    let skip = content.iter().take_while(|b| **b == 0).count();
    content.get(skip..)
}
