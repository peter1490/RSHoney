//! Path traversal in its many encodings: literal, percent-encoded, double-encoded, overlong
//! UTF-8, `%uXXXX`, Unicode look-alike separators, mixed separators, path parameters, dot runs
//! and NUL bytes.

use crate::descriptor::CompiledMarkers;
use crate::features::{Collector, FeatureKind, FeatureResult, Prepared, Role};
use crate::span::Evidence;

/// Matches kept per pattern and layer (bounds work on pathological repetition).
const MAX_MATCHES: usize = 64;

/// Runs the traversal extractor.
/// A pattern match: (end, start, pattern index).
type Hit = (usize, usize, usize);

/// Path-traversal extractor: dot-dot steps in any decoded layer, with encoding bonuses.
pub fn extract(p: &Prepared<'_>, m: &CompiledMarkers) -> Option<FeatureResult> {
    let st = &m.desc.traversal.strength;
    let mut c = Collector::new(FeatureKind::Traversal, m.limits().max_evidence);
    for f in &p.fields {
        // Body content may legitimately hold relative references: require two steps there.
        let min_steps = if f.role == Role::Body { 2 } else { 1 };
        let mut found: Option<(usize, Vec<Hit>)> = None;
        for (li, layer) in f.layers.layers.iter().enumerate() {
            let mut ends: Vec<Hit> = Vec::new();
            for (pi, pat) in m.traversal.iter().enumerate() {
                for mt in pat.regex.find_iter(&layer.bytes).take(MAX_MATCHES) {
                    ends.push((mt.end(), mt.start(), pi));
                }
            }
            ends.sort_unstable();
            ends.dedup_by_key(|e| e.0);
            if ends.len() >= min_steps {
                found = Some((li, ends));
                break;
            }
        }
        let last = f.last();
        let nul = last.bytes.contains(&0)
            && matches!(
                f.role,
                Role::Path | Role::QueryValue | Role::BodyParam | Role::HeaderValue
            );
        let Some((layer_idx, matches)) = found else {
            if nul {
                let pos = last.bytes.iter().position(|&b| b == 0).unwrap_or(0);
                let span = last.raw_span(pos, pos + 1, f.layers.field_end);
                c.raise(st.nul_byte * 2.0);
                c.label("NUL byte in a path or parameter");
                c.evidence(Evidence::new(p.raw, span, f.field.clone(), "NUL byte"));
            }
            continue;
        };
        let view = f.layers.layers.get(layer_idx).unwrap_or(last);
        let steps = u32::try_from(matches.len()).unwrap_or(u32::MAX);
        let mut v = st.base + st.per_step * f64::from(steps.min(st.step_cap));
        let mut stats = crate::decode::DecodeStats::default();
        for s in f.layers.stats.iter().take(layer_idx + 1) {
            stats.overlong = stats.overlong.saturating_add(s.overlong);
            stats.u_escapes = stats.u_escapes.saturating_add(s.u_escapes);
            stats.unicode_separators = stats
                .unicode_separators
                .saturating_add(s.unicode_separators);
        }
        if layer_idx >= 1 {
            v += st.encoded;
            c.label("percent-encoded");
        }
        if layer_idx >= 2 {
            v += st.double_encoded;
            c.label("double-encoded");
        }
        if stats.overlong > 0 {
            v += st.overlong;
            c.label("overlong UTF-8");
        }
        if stats.u_escapes > 0 || stats.unicode_separators > 0 {
            v += st.unicode;
            c.label("unicode escapes or look-alike separators");
        }
        let mut slash = false;
        let mut back = false;
        for &(end, start, _) in &matches {
            for &b in view.bytes.get(start..end).unwrap_or(&[]) {
                slash |= b == b'/';
                back |= b == b'\\';
            }
        }
        if slash && back {
            v += st.mixed_separators;
            c.label("mixed separators");
        }
        if nul {
            v += st.nul_byte;
            c.label("NUL byte");
        }
        c.raise(v);
        for &(end, start, pi) in matches.iter().take(4) {
            let label = m
                .traversal
                .get(pi)
                .map(|t| t.label.clone())
                .unwrap_or_default();
            c.label(label.clone());
            let span = view.raw_span(start, end, f.layers.field_end);
            c.evidence(Evidence::new(p.raw, span, f.field.clone(), label));
        }
        c.label(format!("{steps} step(s)"));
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

    fn assert_in_bounds(r: &FeatureResult, len: usize) {
        for e in &r.evidence {
            assert!(e.span.within(len), "{:?} not within {len}", e.span);
            assert!(!e.span.is_empty());
        }
    }

    #[test]
    fn literal_traversal() {
        let req = b"GET /static/../../../etc/x HTTP/1.1\r\n\r\n";
        let r = run(req).unwrap();
        assert!(r.value >= 0.5, "{r:?}");
        assert!(r.labels.iter().any(|l| l == "3 step(s)"));
        assert_in_bounds(&r, req.len());
        assert_eq!(r.evidence[0].span.slice(req), b"../");
    }

    #[test]
    fn encodings_raise_strength() {
        let plain = run(b"GET /a?f=../../x HTTP/1.1\r\n\r\n").unwrap().value;
        let enc = run(b"GET /a?f=%2e%2e%2f%2e%2e%2fx HTTP/1.1\r\n\r\n").unwrap();
        let dbl = run(b"GET /a?f=%252e%252e%252f%252e%252e%252fx HTTP/1.1\r\n\r\n").unwrap();
        let ovl = run(b"GET /a?f=%c0%ae%c0%ae%c0%af%c0%ae%c0%ae%c0%afx HTTP/1.1\r\n\r\n").unwrap();
        assert!(enc.value > plain);
        assert!(dbl.value > enc.value);
        assert!(dbl.labels.iter().any(|l| l == "double-encoded"));
        assert!(ovl.labels.iter().any(|l| l == "overlong UTF-8"));
        let req = b"GET /a?f=%252e%252e%252f%252e%252e%252fx HTTP/1.1\r\n\r\n";
        let r = run(req).unwrap();
        assert_in_bounds(&r, req.len());
        // Evidence covers the encoded sequence in the raw bytes.
        assert_eq!(r.evidence[0].span.slice(req), b"%252e%252e%252f");
    }

    #[test]
    fn mixed_separators_path_params_and_nul() {
        let r = run(b"GET /a?f=..\\../..;/x%00.png HTTP/1.1\r\n\r\n").unwrap();
        assert!(r.labels.iter().any(|l| l == "mixed separators"), "{r:?}");
        assert!(r.labels.iter().any(|l| l == "NUL byte"));
        assert!(r.labels.iter().any(|l| l.contains("path parameter")));
        let r = run(b"GET /a/....//....//x HTTP/1.1\r\n\r\n").unwrap();
        assert!(r.labels.iter().any(|l| l.contains("dot")), "{r:?}");
        let r = run(b"GET /img%00.php HTTP/1.1\r\n\r\n").unwrap();
        assert!(r.labels.iter().any(|l| l.contains("NUL")));
    }

    #[test]
    fn negatives() {
        assert!(run(b"GET /a/b.c/d?x=1.2.3&y=a..b HTTP/1.1\r\nHost: x\r\n\r\n").is_none());
        assert!(run(b"GET /v1.2/../ HTTP/1.1\r\n\r\n").is_some());
        // A single relative reference inside a JSON body is not enough.
        let body = b"POST /a HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"href\":\"../x\"}";
        assert!(run(body).is_none());
    }

    #[test]
    fn nested_encodings_to_the_cap_stay_bounded() {
        let mut seg = b"%2e%2e%2f".to_vec();
        for _ in 0..12 {
            let mut n = Vec::new();
            for &b in &seg {
                if b == b'%' {
                    n.extend_from_slice(b"%25");
                } else {
                    n.push(b);
                }
            }
            seg = n;
        }
        let mut req = b"GET /a?f=".to_vec();
        for _ in 0..20 {
            req.extend_from_slice(&seg);
        }
        req.extend_from_slice(b" HTTP/1.1\r\n\r\n");
        // Beyond the decode cap the traversal is not revealed, and nothing panics.
        let r = run(&req);
        if let Some(r) = r {
            assert_in_bounds(&r, req.len());
        }
    }
}
