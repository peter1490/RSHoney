//! RFC 3501 §5.1.3 modified UTF-7 for mailbox names.

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,";

/// Encodes a UTF-8 mailbox name.
pub(crate) fn encode(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut pending: Vec<u16> = Vec::new();
    let flush = |pending: &mut Vec<u16>, out: &mut String| {
        if pending.is_empty() {
            return;
        }
        out.push('&');
        let bytes: Vec<u8> = pending.iter().flat_map(|u| u.to_be_bytes()).collect();
        let mut acc: u32 = 0;
        let mut bits = 0u32;
        for b in bytes {
            acc = (acc << 8) | u32::from(b);
            bits += 8;
            while bits >= 6 {
                bits -= 6;
                let idx = ((acc >> bits) & 0x3f) as usize;
                out.push(char::from(ALPHABET.get(idx).copied().unwrap_or(b'A')));
            }
            acc &= (1 << bits) - 1;
        }
        if bits > 0 {
            let idx = ((acc << (6 - bits)) & 0x3f) as usize;
            out.push(char::from(ALPHABET.get(idx).copied().unwrap_or(b'A')));
        }
        out.push('-');
        pending.clear();
    };
    for c in name.chars() {
        if (' '..='~').contains(&c) {
            flush(&mut pending, &mut out);
            if c == '&' {
                out.push_str("&-");
            } else {
                out.push(c);
            }
        } else {
            let mut buf = [0u16; 2];
            pending.extend_from_slice(c.encode_utf16(&mut buf));
        }
    }
    flush(&mut pending, &mut out);
    out
}

/// Decodes a modified UTF-7 mailbox name. `None` when it is not valid modified UTF-7.
pub(crate) fn decode(raw: &[u8]) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    while let Some(&b) = raw.get(i) {
        if b == b'&' {
            let end = raw.get(i + 1..)?.iter().position(|&c| c == b'-')? + i + 1;
            let chunk = raw.get(i + 1..end)?;
            if chunk.is_empty() {
                out.push('&');
            } else {
                let mut units: Vec<u16> = Vec::new();
                let mut acc: u32 = 0;
                let mut bits = 0u32;
                let mut bytes: Vec<u8> = Vec::new();
                for &c in chunk {
                    let v = ALPHABET.iter().position(|&a| a == c)? as u32;
                    acc = (acc << 6) | v;
                    bits += 6;
                    if bits >= 8 {
                        bits -= 8;
                        bytes.push(((acc >> bits) & 0xff) as u8);
                    }
                    acc &= (1 << bits) - 1;
                }
                if !bytes.len().is_multiple_of(2) {
                    return None;
                }
                for pair in bytes.chunks(2) {
                    let hi = *pair.first()?;
                    let lo = *pair.get(1)?;
                    units.push(u16::from_be_bytes([hi, lo]));
                }
                let s = String::from_utf16(&units).ok()?;
                // Printable ASCII must not be encoded.
                if s.chars().any(|c| (' '..='~').contains(&c)) {
                    return None;
                }
                out.push_str(&s);
            }
            i = end + 1;
        } else if (0x20..=0x7e).contains(&b) {
            out.push(char::from(b));
            i += 1;
        } else {
            return None;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        for s in [
            "INBOX",
            "Envoyés",
            "日本語",
            "A&B",
            "~peter/mail/台北/日本語",
            "😀x",
        ] {
            let e = encode(s);
            assert!(e.is_ascii());
            assert_eq!(decode(e.as_bytes()).as_deref(), Some(s), "{e}");
        }
        assert_eq!(
            encode("~peter/mail/台北/日本語"),
            "~peter/mail/&U,BTFw-/&ZeVnLIqe-"
        );
        assert_eq!(encode("A&B"), "A&-B");
    }

    #[test]
    fn rejects_invalid() {
        assert!(decode(b"&Jjo").is_none());
        assert!(decode(b"&!!-").is_none());
        assert!(decode(b"\xff").is_none());
        assert!(decode(b"&AEE-").is_none());
    }
}
