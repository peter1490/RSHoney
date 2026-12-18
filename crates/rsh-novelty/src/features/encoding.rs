//! Unusual or layered encodings: double and deeper percent-encoding, overlong UTF-8, `%uXXXX`,
//! Unicode look-alikes, needless escaping of unreserved characters, malformed escapes, HTML
//! numeric entities, `\x`/`\u` escapes, base64 blobs that decode to markup or commands, and
//! descriptor patterns (UTF-7 and the like).

use crate::decode::{base64_decode_prefix, is_b64_byte, runs};
use crate::descriptor::CompiledMarkers;
use crate::features::{Collector, FeatureKind, FeatureResult, FieldScan, Prepared, Role};
use crate::span::{Evidence, Span};

/// Runs the encoding extractor.
pub fn extract(p: &Prepared<'_>, m: &CompiledMarkers) -> Option<FeatureResult> {
    let enc = &m.desc.encoding;
    let lim = m.limits();
    let mut c = Collector::new(FeatureKind::Encoding, lim.max_evidence);
    for f in &p.fields {
        if matches!(f.role, Role::Body | Role::Raw) && !f.text_expected {
            continue;
        }
        let mut sum = 0.0f64;
        let mut traits: Vec<(&str, &str, Span)> = Vec::new();
        let first = f.first();
        let total = f.layers.total();
        let fspan = f.scanned;
        if f.layers.depth() >= 2 {
            let sp = find_ci(&first.bytes, b"%25")
                .map_or(fspan, |i| first.raw_span(i, i + 5, f.layers.field_end));
            traits.push(("double_encoded", "double percent-encoding", sp));
        }
        if f.layers.depth() >= 3 || f.layers.hit_cap {
            traits.push(("deep_encoded", "three or more encoding layers", fspan));
        }
        if total.overlong > 0 {
            let sp = ["%c0", "%c1", "%e0"]
                .iter()
                .filter_map(|n| find_ci(&first.bytes, n.as_bytes()))
                .min()
                .or_else(|| first.bytes.iter().position(|&b| b == 0xC0 || b == 0xC1))
                .map_or(fspan, |i| first.raw_span(i, i + 3, f.layers.field_end));
            traits.push(("overlong_utf8", "overlong UTF-8", sp));
        }
        if total.u_escapes > 0 {
            let sp = find_ci(&first.bytes, b"%u")
                .map_or(fspan, |i| first.raw_span(i, i + 6, f.layers.field_end));
            traits.push(("u_escape", "%u escapes", sp));
        }
        if total.unicode_separators > 0 {
            traits.push(("unicode_lookalike", "Unicode look-alike separators", fspan));
        }
        if total.unreserved >= enc.unreserved_min {
            let sp = first_unreserved_escape(&first.bytes)
                .map_or(fspan, |i| first.raw_span(i, i + 3, f.layers.field_end));
            traits.push((
                "needless_percent",
                "needless percent-encoding of letters or digits",
                sp,
            ));
        }
        if total.invalid >= 2 {
            traits.push(("invalid_percent", "malformed percent escapes", fspan));
        }
        let last = f.last();
        let (ent, ent_at) = count_entities(&last.bytes);
        if ent >= enc.html_entity_min {
            let sp = ent_at.map_or(fspan, |i| last.raw_span(i, i + 2, f.layers.field_end));
            traits.push(("html_entities", "HTML numeric entities", sp));
        }
        let (esc, esc_at) = count_escapes(&last.bytes);
        if esc >= enc.escape_min {
            let sp = esc_at.map_or(fspan, |i| last.raw_span(i, i + 2, f.layers.field_end));
            traits.push(("escape_sequences", "\\x or \\u escape sequences", sp));
        }
        if let Some(sp) = wrapped_text(
            f,
            lim.min_b64_run.max(24),
            lim.max_blob_runs,
            lim.max_blob_decode,
        ) {
            traits.push((
                "wrapped_blob",
                "base64 blob decoding to markup or commands",
                sp,
            ));
        }
        for pat in &m.encoding_patterns {
            if let Some(mt) = pat.regex.find(&last.bytes) {
                let sp = last.raw_span(mt.start(), mt.end(), f.layers.field_end);
                c.label(pat.label.clone());
                c.evidence(Evidence::new(p.raw, sp, f.field.clone(), pat.label.clone()));
                sum += m.encoding_strength("pattern");
            }
        }
        for (key, label, sp) in traits {
            sum += m.encoding_strength(key);
            c.label(label);
            c.evidence(Evidence::new(p.raw, sp, f.field.clone(), label));
        }
        c.raise(sum);
    }
    c.finish()
}

/// ASCII case-insensitive search for a short needle.
fn find_ci(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
}

fn hexv(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn first_unreserved_escape(b: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    while i + 2 < b.len() {
        if b.get(i) == Some(&b'%')
            && let (Some(h), Some(l)) = (
                b.get(i + 1).copied().and_then(hexv),
                b.get(i + 2).copied().and_then(hexv),
            )
        {
            let v = (h << 4) | l;
            if v.is_ascii_alphanumeric() {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

/// Counts `&#NN;` / `&#xNN;` entities.
fn count_entities(b: &[u8]) -> (u32, Option<usize>) {
    let mut n = 0u32;
    let mut first = None;
    let mut i = 0usize;
    while i + 3 < b.len() {
        if b.get(i) == Some(&b'&') && b.get(i + 1) == Some(&b'#') {
            let mut j = i + 2;
            if matches!(b.get(j), Some(b'x' | b'X')) {
                j += 1;
            }
            let start = j;
            while j < b.len() && j - start < 8 && b.get(j).is_some_and(|c| c.is_ascii_hexdigit()) {
                j += 1;
            }
            if j > start && b.get(j) == Some(&b';') {
                n = n.saturating_add(1);
                first.get_or_insert(i);
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    (n, first)
}

/// Counts `\xNN` and `\uNNNN` escapes.
fn count_escapes(b: &[u8]) -> (u32, Option<usize>) {
    let mut n = 0u32;
    let mut first = None;
    let mut i = 0usize;
    while i + 3 < b.len() {
        if b.get(i) == Some(&b'\\') {
            let width = match b.get(i + 1) {
                Some(b'x' | b'X') => 2,
                Some(b'u' | b'U') => 4,
                _ => 0,
            };
            if width > 0
                && (0..width).all(|k| b.get(i + 2 + k).is_some_and(|c| c.is_ascii_hexdigit()))
            {
                n = n.saturating_add(1);
                first.get_or_insert(i);
                i += 2 + width;
                continue;
            }
        }
        i += 1;
    }
    (n, first)
}

/// A base64 run that decodes to printable text carrying markup or command punctuation.
fn wrapped_text(f: &FieldScan, min_run: usize, max_runs: usize, max_decode: usize) -> Option<Span> {
    let first = f.first();
    for (s, e) in runs(&first.bytes, min_run, max_runs, is_b64_byte) {
        let run = first.bytes.get(s..e).unwrap_or(&[]);
        // Hex-only and alphanumeric-only runs are usually identifiers, not wrapped text.
        if run.iter().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let Some(dec) = base64_decode_prefix(run, max_decode.min(1024)) else {
            continue;
        };
        if dec.len() < 12 {
            continue;
        }
        let printable = dec
            .iter()
            .filter(|&&b| (0x20..0x7f).contains(&b) || b == b'\n' || b == b'\r' || b == b'\t')
            .count();
        if printable * 10 < dec.len() * 9 {
            continue;
        }
        let punct = dec
            .iter()
            .filter(|&&b| {
                matches!(
                    b,
                    b'<' | b'>' | b'$' | b'{' | b'}' | b'|' | b';' | b'`' | b'\''
                )
            })
            .count();
        // JSON-looking payloads (tokens) are common; markup or command punctuation is not.
        let jsonish = dec.first() == Some(&b'{') && !dec.contains(&b'$') && !dec.contains(&b'<');
        if punct >= 2 && !jsonish {
            return Some(first.raw_span(s, e, f.layers.field_end));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::descriptor::MarkerDescriptor;
    use crate::features::prepare;
    use crate::http::{HttpLimits, parse_http};
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    fn run(req: &[u8]) -> Option<FeatureResult> {
        let m = MarkerDescriptor::starter().unwrap().compile().unwrap();
        let v = parse_http(req, &HttpLimits::default());
        let p = prepare(req, Some(&v), "http", &m);
        extract(&p, &m)
    }

    fn has(req: &[u8], needle: &str) -> bool {
        run(req).is_some_and(|r| r.labels.iter().any(|l| l.contains(needle)))
    }

    #[test]
    fn positives() {
        assert!(has(b"GET /a?x=%2541 HTTP/1.1\r\n\r\n", "double"));
        assert!(has(b"GET /a?x=%252541 HTTP/1.1\r\n\r\n", "three or more"));
        assert!(has(b"GET /a?x=%c0%af HTTP/1.1\r\n\r\n", "overlong"));
        assert!(has(b"GET /a?x=%u0041 HTTP/1.1\r\n\r\n", "%u"));
        assert!(has(b"GET /%61%64%6d%69%6e HTTP/1.1\r\n\r\n", "needless"));
        assert!(has(
            b"GET /a HTTP/1.1\r\nX-A: &#60;&#x3c;&#62;\r\n\r\n",
            "HTML"
        ));
        assert!(has(
            b"GET /a?x=\\x41\\x42\\u0043\\x44 HTTP/1.1\r\n\r\n",
            "escape"
        ));
        assert!(has(
            b"GET /a?x=%2BADw-script%2BAD4- HTTP/1.1\r\n\r\n",
            "UTF-7"
        ));
        let b = STANDARD.encode(b"<x>; $(echo synthetic) | test");
        let req = format!("GET /a?cmd={b} HTTP/1.1\r\n\r\n");
        assert!(has(req.as_bytes(), "base64 blob"));
    }

    #[test]
    fn negatives() {
        assert!(run(b"GET /a/b?x=hello%20world&y=a%2Fb HTTP/1.1\r\nHost: h\r\n\r\n").is_none());
        let token = STANDARD.encode(br#"{"sub":"user","exp":1}"#);
        let req = format!("GET / HTTP/1.1\r\nAuthorization: Bearer {token}\r\n\r\n");
        assert!(run(req.as_bytes()).is_none());
    }

    #[test]
    fn spans_in_bounds() {
        let req = b"GET /a?x=%252e%c0%af%u0041%61%62%63 HTTP/1.1\r\n\r\n";
        let r = run(req).unwrap();
        for e in &r.evidence {
            assert!(e.span.within(req.len()));
        }
        assert!(r.value > 0.9);
    }
}
