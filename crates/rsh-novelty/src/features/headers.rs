//! Header anomalies: duplicated singleton headers, illegal characters, request-smuggling
//! shapes (conflicting or non-numeric lengths, length plus transfer-coding, obfuscated
//! transfer-coding), `Connection` listing end-to-end or unknown headers, oversized header
//! blocks.

use std::collections::BTreeMap;

use crate::descriptor::CompiledMarkers;
use crate::features::{Collector, FeatureKind, FeatureResult, Prepared};
use crate::http::{AnomalyKind, Header, trim_ows};
use crate::span::{Evidence, Field, Span};

/// Strength added per additional distinct anomaly.
const EXTRA_BONUS: f64 = 0.1;

/// Runs the header extractor (HTTP only).
pub fn extract(p: &Prepared<'_>, m: &CompiledMarkers) -> Option<FeatureResult> {
    let v = p.http?;
    let raw = p.raw;
    let hm = &m.desc.headers;
    let mut c = Collector::new(FeatureKind::HeaderAnomaly, m.limits().max_evidence);
    let mut found: BTreeMap<&'static str, f64> = BTreeMap::new();
    let mut note = |c: &mut Collector, key: &'static str, label: &str, span: Span, field: Field| {
        found.insert(key, m.header_strength(key));
        c.label(label.to_owned());
        c.evidence(Evidence::new(raw, span, field, label.to_owned()));
    };

    // Group headers by lower-case name (bounded by the parser's header cap).
    let mut by_name: BTreeMap<String, Vec<&Header>> = BTreeMap::new();
    for h in &v.headers {
        by_name.entry(v.header_name(raw, h)).or_default().push(h);
    }
    for name in &m.singleton {
        if let Some(hs) = by_name.get(name)
            && hs.len() > 1
            && let Some(second) = hs.get(1)
        {
            note(
                &mut c,
                "duplicate_singleton",
                &format!("duplicate {name} header"),
                second.line,
                Field::HeaderName(name.clone()),
            );
        }
    }

    let cl_name = hm.content_length.to_ascii_lowercase();
    let te_name = hm.transfer_encoding.to_ascii_lowercase();
    let cls = by_name.get(&cl_name).cloned().unwrap_or_default();
    let tes = by_name.get(&te_name).cloned().unwrap_or_default();
    let mut cl_values: Vec<&[u8]> = Vec::new();
    for h in &cls {
        let val = h.value.slice(raw);
        if val.is_empty() || !val.iter().all(|b| b.is_ascii_digit()) {
            note(
                &mut c,
                "non_numeric_content_length",
                "non-numeric Content-Length",
                h.line,
                Field::HeaderValue(cl_name.clone()),
            );
        }
        cl_values.push(val);
    }
    if cl_values.windows(2).any(|w| w.first() != w.get(1)) {
        let span = cls.get(1).map_or(Span::default(), |h| h.line);
        note(
            &mut c,
            "conflicting_content_length",
            "conflicting Content-Length values",
            span,
            Field::HeaderValue(cl_name.clone()),
        );
    }
    if !cls.is_empty() && !tes.is_empty() {
        let span = tes.first().map_or(Span::default(), |h| h.line);
        note(
            &mut c,
            "content_length_and_transfer_encoding",
            "Content-Length together with Transfer-Encoding",
            span,
            Field::HeaderValue(te_name.clone()),
        );
    }
    for h in &tes {
        let val = h.value.slice(raw).to_ascii_lowercase();
        let name_raw = h.name.slice(raw);
        let odd_name = trim_ows(raw, h.name).slice(raw) != name_raw;
        if val != hm.chunked.as_bytes() || odd_name || tes.len() > 1 {
            note(
                &mut c,
                "obfuscated_transfer_encoding",
                "obfuscated Transfer-Encoding",
                h.line,
                Field::HeaderValue(te_name.clone()),
            );
        }
    }

    // Connection options naming end-to-end or unknown headers.
    if let Some(hs) = by_name.get("connection") {
        for h in hs {
            for tok in h.value.slice(raw).split(|&b| b == b',') {
                let t = String::from_utf8_lossy(tok).trim().to_ascii_lowercase();
                if t.is_empty() {
                    continue;
                }
                if m.sensitive_end_to_end.contains(&t) {
                    note(
                        &mut c,
                        "connection_lists_sensitive",
                        &format!("Connection lists end-to-end header {t}"),
                        h.line,
                        Field::HeaderValue("connection".into()),
                    );
                } else if !m.hop_by_hop.contains(&t) {
                    note(
                        &mut c,
                        "connection_lists_unknown",
                        "Connection lists an unknown header",
                        h.line,
                        Field::HeaderValue("connection".into()),
                    );
                }
            }
        }
    }

    if v.headers.len() > hm.max_count {
        note(
            &mut c,
            "too_many_headers",
            "too many header lines",
            v.head,
            Field::Headers,
        );
    }

    for a in &v.anomalies {
        let key = match a.kind {
            AnomalyKind::IllegalHeaderNameChar => "illegal_header_name_char",
            AnomalyKind::ControlCharInHeaderValue => "control_char_in_header_value",
            AnomalyKind::WhitespaceBeforeColon => "whitespace_before_colon",
            AnomalyKind::ObsFold => "obs_fold",
            AnomalyKind::MalformedHeaderLine => "malformed_header_line",
            AnomalyKind::EmptyHeaderName => "empty_header_name",
            _ => continue,
        };
        note(&mut c, key, &key.replace('_', " "), a.span, Field::Headers);
    }

    let positive: Vec<f64> = found.values().copied().filter(|v| *v > 0.0).collect();
    let best = positive.iter().copied().fold(0.0f64, f64::max);
    let extra = positive.len().saturating_sub(1) as f64;
    if best > 0.0 {
        c.raise(best + EXTRA_BONUS * extra);
    }
    c.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::descriptor::MarkerDescriptor;
    use crate::features::prepare;
    use crate::http::{HttpLimits, parse_http};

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
    fn smuggling_shapes() {
        assert!(has(
            b"POST / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nabcdef",
            "conflicting"
        ));
        assert!(has(
            b"POST / HTTP/1.1\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            "together"
        ));
        assert!(has(
            b"POST / HTTP/1.1\r\nTransfer-Encoding: xchunked\r\n\r\n",
            "obfuscated"
        ));
        assert!(has(
            b"POST / HTTP/1.1\r\nTransfer-Encoding : chunked\r\n\r\n",
            "obfuscated"
        ));
        assert!(has(
            b"POST / HTTP/1.1\r\nContent-Length: 1e3\r\n\r\n",
            "non-numeric"
        ));
    }

    #[test]
    fn duplicates_hop_by_hop_and_chars() {
        assert!(has(
            b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
            "duplicate host"
        ));
        assert!(has(
            b"GET / HTTP/1.1\r\nConnection: close, X-Forwarded-For\r\n\r\n",
            "end-to-end"
        ));
        assert!(has(
            b"GET / HTTP/1.1\r\nConnection: keep-alive, X-Thing\r\n\r\n",
            "unknown header"
        ));
        assert!(has(b"GET / HTTP/1.1\r\nX(a): b\r\n\r\n", "illegal"));
        assert!(has(b"GET / HTTP/1.1\r\nX-A: b\x01c\r\n\r\n", "control"));
        let mut many = b"GET / HTTP/1.1\r\n".to_vec();
        for i in 0..150 {
            many.extend_from_slice(format!("X-H{i}: v\r\n").as_bytes());
        }
        many.extend_from_slice(b"\r\n");
        let r = run(&many).unwrap();
        assert!(r.labels.iter().any(|l| l.contains("too many")));
        assert!(r.evidence.iter().all(|e| e.span.within(many.len())));
    }

    #[test]
    fn negatives() {
        assert!(run(b"POST / HTTP/1.1\r\nHost: a\r\nConnection: keep-alive\r\nContent-Length: 3\r\n\r\nabc").is_none());
        assert!(run(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n").is_none());
    }
}
