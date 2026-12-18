//! UTF-16LE text, as TDS carries every character string.

/// Encodes `s` as UTF-16LE.
pub fn encode(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// Number of UTF-16 code units in `s`.
pub fn units(s: &str) -> usize {
    s.encode_utf16().count()
}

fn code_units(b: &[u8]) -> Vec<u16> {
    b.chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect()
}

/// Decodes UTF-16LE, replacing invalid sequences and a dangling odd byte with U+FFFD.
pub fn decode_lossy(b: &[u8]) -> String {
    let mut s = String::from_utf16_lossy(&code_units(b));
    if b.len() % 2 == 1 {
        s.push(char::REPLACEMENT_CHARACTER);
    }
    s
}

/// Decodes UTF-16LE, or `None` if it is not well formed.
pub fn decode_strict(b: &[u8]) -> Option<String> {
    if b.len() % 2 == 1 {
        return None;
    }
    String::from_utf16(&code_units(b)).ok()
}

/// Truncates `s` to at most `max_units` UTF-16 code units, on a character boundary.
pub fn truncate_units(s: &str, max_units: usize) -> String {
    let mut out = String::new();
    let mut used = 0usize;
    for ch in s.chars() {
        let n = ch.len_utf16();
        if used.saturating_add(n) > max_units {
            break;
        }
        used += n;
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_is_lossy_on_bad_input() {
        let s = "sa é 𝄞";
        assert_eq!(decode_strict(&encode(s)).as_deref(), Some(s));
        assert_eq!(units("𝄞"), 2);
        assert_eq!(decode_lossy(&[0x41, 0x00, 0x42]), "A\u{FFFD}");
        assert_eq!(decode_strict(&[0x00, 0xD8]), None);
        assert_eq!(truncate_units("a𝄞b", 2), "a");
    }
}
