//! Protocol-violation shapes in the raw bytes: request-line and line-ending anomalies from the
//! tolerant parser, unknown methods, a second request riding after the declared body, and for
//! text protocols, NUL bytes and over-long lines.

use crate::descriptor::{CompiledMarkers, anomaly_kind_name};
use crate::features::{Collector, FeatureKind, FeatureResult, Prepared};
use crate::span::{Evidence, Field, Span};

/// Strength added per additional distinct violation.
const EXTRA_BONUS: f64 = 0.05;

/// Runs the protocol-violation extractor.
pub fn extract(p: &Prepared<'_>, m: &CompiledMarkers) -> Option<FeatureResult> {
    let pm = &m.desc.protocol;
    let raw = p.raw;
    let mut c = Collector::new(FeatureKind::ProtocolViolation, m.limits().max_evidence);
    let mut strengths: Vec<f64> = Vec::new();
    let mut add = |c: &mut Collector, s: f64, label: String, span: Span, field: Field| {
        if s > 0.0 {
            strengths.push(s);
            c.label(label.clone());
            c.evidence(Evidence::new(raw, span, field, label));
        }
    };
    match p.http {
        Some(v) => {
            let mut seen = std::collections::BTreeSet::new();
            for a in &v.anomalies {
                if !seen.insert(a.kind) {
                    continue;
                }
                let s = m.anomaly_strength(a.kind);
                add(
                    &mut c,
                    s,
                    anomaly_kind_name(a.kind).replace('_', " "),
                    a.span,
                    Field::RequestLine,
                );
            }
            let method = v.method_str(raw);
            let token_like = !method.is_empty() && method.bytes().all(|b| b.is_ascii_uppercase());
            if token_like && !m.known_methods.contains(&method) {
                add(
                    &mut c,
                    pm.unknown_method,
                    format!("unknown method {method}"),
                    v.method,
                    Field::Method,
                );
            }
            // Bytes after the declared body that look like another request.
            let body = v.body.slice(raw);
            let declared = v
                .header_value(raw, &m.desc.headers.content_length)
                .and_then(|b| std::str::from_utf8(b).ok())
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if body.len() > declared {
                let extra = body.get(declared..).unwrap_or(&[]);
                let window = extra.get(..extra.len().min(512)).unwrap_or(&[]);
                if let Some(pos) = find_http_version(window) {
                    let start = v.body.start + declared;
                    let span = Span::new(start, start + pos + 8);
                    add(
                        &mut c,
                        pm.trailing_request,
                        "second request after the declared body".into(),
                        span,
                        Field::Body,
                    );
                }
            }
        }
        None if p.text_protocol => {
            if let Some(pos) = raw.iter().position(|&b| b == 0) {
                add(
                    &mut c,
                    pm.nul_in_text,
                    "NUL byte in a text protocol".into(),
                    Span::new(pos, pos + 1),
                    Field::Raw,
                );
            }
            let mut start = 0usize;
            let mut longest = Span::default();
            for (i, &b) in raw.iter().enumerate() {
                if b == b'\n' {
                    if i - start > longest.len() {
                        longest = Span::new(start, i);
                    }
                    start = i + 1;
                }
            }
            if raw.len() - start > longest.len() {
                longest = Span::new(start, raw.len());
            }
            if longest.len() > pm.max_text_line {
                add(
                    &mut c,
                    pm.long_text_line,
                    format!("{}-byte line", longest.len()),
                    longest,
                    Field::Raw,
                );
            }
        }
        None => {}
    }
    if strengths.is_empty() {
        return None;
    }
    let best = strengths.iter().copied().fold(0.0f64, f64::max);
    let extra = strengths.len().saturating_sub(1) as f64;
    c.raise(best + EXTRA_BONUS * extra);
    c.finish()
}

/// Position of `HTTP/1.` in `b`, if any.
fn find_http_version(b: &[u8]) -> Option<usize> {
    b.windows(7).position(|w| w == b"HTTP/1.")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::descriptor::MarkerDescriptor;
    use crate::features::prepare;
    use crate::http::{HttpLimits, parse_http};

    fn run(raw: &[u8], proto: &str) -> Option<FeatureResult> {
        let m = MarkerDescriptor::starter().unwrap().compile().unwrap();
        let v = crate::observation::is_http_protocol(proto)
            .then(|| parse_http(raw, &HttpLimits::default()));
        let p = prepare(raw, v.as_ref(), proto, &m);
        extract(&p, &m)
    }

    fn has(raw: &[u8], proto: &str, needle: &str) -> bool {
        run(raw, proto).is_some_and(|r| r.labels.iter().any(|l| l.contains(needle)))
    }

    #[test]
    fn http_violations() {
        assert!(has(b"GET /a HTTP/1.1\nHost: x\n\n", "http", "bare lf"));
        assert!(has(
            b"GET /a b HTTP/1.1\r\n\r\n",
            "http",
            "extra request line tokens"
        ));
        assert!(has(b"GET /a HTTP/3.7\r\n\r\n", "http", "unusual version"));
        assert!(has(b"GET /a\r\n\r\n", "http", "missing version"));
        assert!(has(
            b"BREW /pot HTTP/1.1\r\n\r\n",
            "http",
            "unknown method BREW"
        ));
        assert!(has(b"GET /\x00a HTTP/1.1\r\n\r\n", "http", "nul byte"));
        let smug = b"POST / HTTP/1.1\r\nContent-Length: 3\r\n\r\nabcGET /admin HTTP/1.1\r\nHost: x\r\n\r\n";
        let r = run(smug, "http").unwrap();
        assert!(r.labels.iter().any(|l| l.contains("second request")));
        assert!(r.evidence.iter().all(|e| e.span.within(smug.len())));
    }

    #[test]
    fn text_protocol_violations() {
        assert!(has(b"HELO x\r\nMAIL FROM:<\x00>\r\n", "smtp", "NUL"));
        let long = format!("EHLO {}\r\n", "a".repeat(5000));
        assert!(has(long.as_bytes(), "smtp", "line"));
        assert!(run(b"\x00\x00\x00\x00", "smb").is_none());
    }

    #[test]
    fn negatives() {
        assert!(run(b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n", "http").is_none());
        assert!(run(b"POST /a HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc", "http").is_none());
        assert!(run(b"HELO x\r\nQUIT\r\n", "smtp").is_none());
    }
}
