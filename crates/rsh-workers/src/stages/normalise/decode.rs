//! Decoding layers, charset repair and path canonicalisation. Pure functions, bounded.

use crate::annotations::{DecodeLayer, NormFlag};

/// Limits of one transformation.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Most decoding layers peeled.
    pub max_depth: usize,
    /// Most input bytes considered.
    pub max_bytes: usize,
    /// Most path segments kept.
    pub max_segments: usize,
}

/// Result of decoding a value.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Decoded {
    /// Canonical text.
    pub value: String,
    /// Layers peeled, outermost first.
    pub layers: Vec<DecodeLayer>,
    /// Flags (unsorted, may repeat; the caller sorts).
    pub flags: Vec<NormFlag>,
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// One pass of `%XX` decoding. Returns `None` when nothing was decoded.
pub fn percent_once(input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len());
    let mut changed = false;
    let mut i = 0;
    while i < input.len() {
        let b = input.get(i).copied().unwrap_or(0);
        if b == b'%' {
            let h = input.get(i + 1).copied().and_then(hex);
            let l = input.get(i + 2).copied().and_then(hex);
            if let (Some(h), Some(l)) = (h, l) {
                out.push(h << 4 | l);
                i += 3;
                changed = true;
                continue;
            }
        }
        out.push(b);
        i += 1;
    }
    changed.then_some(out)
}

/// One pass of `%uXXXX` decoding (IIS). Returns `None` when nothing was decoded.
pub fn percent_unicode_once(input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len());
    let mut changed = false;
    let mut i = 0;
    while i < input.len() {
        let b = input.get(i).copied().unwrap_or(0);
        if b == b'%' && matches!(input.get(i + 1), Some(b'u' | b'U')) {
            let digits: Option<Vec<u8>> = (2..6)
                .map(|k| input.get(i + k).copied().and_then(hex))
                .collect();
            if let Some(d) = digits {
                let cp = d.iter().fold(0u32, |acc, x| acc << 4 | u32::from(*x));
                let c = char::from_u32(cp).unwrap_or('\u{FFFD}');
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                i += 6;
                changed = true;
                continue;
            }
        }
        out.push(b);
        i += 1;
    }
    changed.then_some(out)
}

/// One pass of HTML character reference decoding (numeric, and `amp lt gt quot apos`).
pub fn html_once(input: &str) -> Option<String> {
    if !input.contains('&') {
        return None;
    }
    let mut out = String::with_capacity(input.len());
    let mut changed = false;
    let mut rest = input;
    while let Some(pos) = rest.find('&') {
        out.push_str(rest.get(..pos).unwrap_or(""));
        let tail = rest.get(pos..).unwrap_or("");
        let end = tail.get(..12.min(tail.len())).and_then(|t| t.find(';'));
        let mut consumed = 0;
        if let Some(end) = end {
            let name = tail.get(1..end).unwrap_or("");
            let decoded = if let Some(num) = name.strip_prefix('#') {
                let v = if let Some(h) = num.strip_prefix(['x', 'X']) {
                    u32::from_str_radix(h, 16).ok()
                } else {
                    num.parse::<u32>().ok()
                };
                v.map(|v| char::from_u32(v).unwrap_or('\u{FFFD}'))
            } else {
                match name {
                    "amp" => Some('&'),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    _ => None,
                }
            };
            if let Some(c) = decoded {
                out.push(c);
                consumed = end + 1;
                changed = true;
            }
        }
        if consumed == 0 {
            out.push('&');
            consumed = 1;
        }
        rest = tail.get(consumed..).unwrap_or("");
    }
    out.push_str(rest);
    changed.then_some(out)
}

/// Turns bytes into text, repairing what is not UTF-8.
///
/// Overlong two-byte sequences (`C0 AE` for `.`) are decoded to the character they encode and
/// flagged; other invalid sequences become U+FFFD and are flagged, except that input with no
/// valid multi-byte sequence at all is read as Latin-1 (flagged `latin1_repaired`).
pub fn repair(bytes: &[u8], flags: &mut Vec<NormFlag>) -> String {
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_owned();
    }
    flags.push(NormFlag::InvalidUtf8);
    // Overlong 2-byte forms first.
    let mut fixed = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut overlong = false;
    while i < bytes.len() {
        let b = bytes.get(i).copied().unwrap_or(0);
        let n = bytes.get(i + 1).copied();
        if (b == 0xC0 || b == 0xC1) && n.is_some_and(|n| n & 0xC0 == 0x80) {
            let c = ((b & 0x1F) << 6) | (n.unwrap_or(0) & 0x3F);
            fixed.push(c);
            overlong = true;
            i += 2;
            continue;
        }
        fixed.push(b);
        i += 1;
    }
    if overlong {
        flags.push(NormFlag::OverlongUtf8);
        if let Ok(s) = std::str::from_utf8(&fixed) {
            return s.to_owned();
        }
    }
    let has_valid_multibyte = {
        let s = String::from_utf8_lossy(&fixed);
        s.chars().any(|c| !c.is_ascii() && c != '\u{FFFD}')
    };
    if !has_valid_multibyte {
        flags.push(NormFlag::Latin1Repaired);
        return fixed.iter().map(|b| char::from(*b)).collect();
    }
    flags.push(NormFlag::ReplacementChars);
    String::from_utf8_lossy(&fixed).into_owned()
}

/// Flags about characters in `s`.
pub fn char_flags(s: &str, flags: &mut Vec<NormFlag>) {
    if s.contains('\0') {
        flags.push(NormFlag::NullByte);
    }
    if s.chars().any(|c| c.is_control() && c != '\0') {
        flags.push(NormFlag::ControlChars);
    }
    if !s.is_ascii() {
        flags.push(NormFlag::NonAscii);
    }
    if s.contains('\u{FFFD}') {
        flags.push(NormFlag::ReplacementChars);
    }
}

/// Peels percent (and `%u`) layers, then optionally `+` and HTML layers, up to the depth cap.
pub fn decode_layers(input: &str, plus_as_space: bool, html: bool, lim: Limits) -> Decoded {
    let mut flags = Vec::new();
    let mut layers = Vec::new();
    let raw = input.as_bytes();
    let mut bytes: Vec<u8> = if raw.len() > lim.max_bytes {
        flags.push(NormFlag::Truncated);
        raw.get(..lim.max_bytes).unwrap_or(raw).to_vec()
    } else {
        raw.to_vec()
    };
    if plus_as_space && bytes.contains(&b'+') {
        for b in &mut bytes {
            if *b == b'+' {
                *b = b' ';
            }
        }
        layers.push(DecodeLayer::PlusAsSpace);
    }
    let mut percent_layers = 0usize;
    let mut depth = 0usize;
    loop {
        if depth >= lim.max_depth {
            if percent_once(&bytes).is_some() || percent_unicode_once(&bytes).is_some() {
                flags.push(NormFlag::DepthExceeded);
            }
            break;
        }
        if let Some(next) = percent_unicode_once(&bytes) {
            bytes = next;
            layers.push(DecodeLayer::PercentUnicode);
            percent_layers += 1;
            depth += 1;
            continue;
        }
        if let Some(next) = percent_once(&bytes) {
            bytes = next;
            layers.push(DecodeLayer::Percent);
            percent_layers += 1;
            depth += 1;
            continue;
        }
        break;
    }
    if percent_layers > 1 {
        flags.push(NormFlag::DoubleEncoding);
    }
    let mut value = repair(&bytes, &mut flags);
    if html {
        let mut d = 0;
        while d < lim.max_depth {
            match html_once(&value) {
                Some(v) => {
                    value = v;
                    layers.push(DecodeLayer::HtmlEntity);
                    d += 1;
                }
                None => break,
            }
        }
    }
    char_flags(&value, &mut flags);
    Decoded {
        value,
        layers,
        flags,
    }
}

/// Canonicalises a decoded path: backslashes to slashes, dot segments resolved, empty
/// segments collapsed. Flags what it changed.
pub fn canonical_path(
    path: &str,
    lim: Limits,
    layers: &mut Vec<DecodeLayer>,
    flags: &mut Vec<NormFlag>,
) -> String {
    let mut p = path.to_owned();
    if p.contains('\\') {
        p = p.replace('\\', "/");
        layers.push(DecodeLayer::Backslash);
        flags.push(NormFlag::Backslash);
    }
    let absolute = p.starts_with('/');
    let trailing = p.ends_with('/') && p.len() > 1;
    let mut out: Vec<&str> = Vec::new();
    let mut empty = false;
    let mut dots = false;
    let mut above = false;
    for (n, seg) in p.split('/').enumerate() {
        if n >= lim.max_segments {
            flags.push(NormFlag::Truncated);
            break;
        }
        match seg {
            "" => {
                if n > 0 {
                    empty = true;
                }
            }
            "." => dots = true,
            ".." => {
                dots = true;
                if out.pop().is_none() {
                    above = true;
                }
            }
            s => out.push(s),
        }
    }
    // A trailing slash is not an empty segment.
    if trailing {
        let extra = p.matches("//").count() > 0;
        empty = extra;
    }
    if empty {
        flags.push(NormFlag::EmptySegments);
    }
    if dots {
        flags.push(NormFlag::DotSegments);
    }
    if above {
        flags.push(NormFlag::Traversal);
    }
    let mut s = String::with_capacity(p.len());
    if absolute {
        s.push('/');
    }
    s.push_str(&out.join("/"));
    if trailing && !out.is_empty() {
        s.push('/');
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIM: Limits = Limits {
        max_depth: 4,
        max_bytes: 4096,
        max_segments: 64,
    };

    #[test]
    fn layers_and_flags() {
        let d = decode_layers("/a%252e%252e/b", false, false, LIM);
        assert_eq!(d.value, "/a../b");
        assert_eq!(d.layers, vec![DecodeLayer::Percent, DecodeLayer::Percent]);
        assert!(d.flags.contains(&NormFlag::DoubleEncoding));
        let d = decode_layers("%c0%ae%c0%ae/etc", false, false, LIM);
        assert_eq!(d.value, "../etc");
        assert!(d.flags.contains(&NormFlag::OverlongUtf8));
        let d = decode_layers("%25252525252541", false, false, LIM);
        assert!(d.flags.contains(&NormFlag::DepthExceeded));
        let d = decode_layers("%u002e%u002e", false, false, LIM);
        assert_eq!(d.value, "..");
        let d = decode_layers("a+b&#46;&lt;", true, true, LIM);
        assert_eq!(d.value, "a b.<");
        let d = decode_layers("%e9t%e9", false, false, LIM);
        assert_eq!(d.value, "été");
        assert!(d.flags.contains(&NormFlag::Latin1Repaired));
        let d = decode_layers("a%00b", false, false, LIM);
        assert!(d.flags.contains(&NormFlag::NullByte));
    }

    #[test]
    fn paths() {
        let mut l = Vec::new();
        let mut f = Vec::new();
        assert_eq!(
            canonical_path("/a/./b/../../../etc//passwd", LIM, &mut l, &mut f),
            "/etc/passwd"
        );
        assert!(f.contains(&NormFlag::Traversal));
        assert!(f.contains(&NormFlag::DotSegments));
        assert!(f.contains(&NormFlag::EmptySegments));
        let mut f = Vec::new();
        assert_eq!(
            canonical_path("\\windows\\win.ini", LIM, &mut l, &mut f),
            "/windows/win.ini"
        );
        assert!(f.contains(&NormFlag::Backslash));
        let mut f = Vec::new();
        assert_eq!(canonical_path("/a/b/", LIM, &mut l, &mut f), "/a/b/");
        assert!(f.is_empty());
    }
}
