//! Serialised-object markers: magic bytes and textual markers of common serialisation
//! formats, found in fields directly and inside base64- or hex-wrapped blobs by bounded,
//! nested decode attempts.

use crate::decode::{base64_decode_prefix, hex_decode_prefix, is_b64_byte, runs};
use crate::descriptor::CompiledMarkers;
use crate::features::{Collector, FeatureKind, FeatureResult, Prepared, Role};
use crate::span::{Evidence, Field, Span};

/// Strength added when the object was wrapped (base64/hex): wrapping is how payloads travel.
const WRAP_BONUS: f64 = 0.1;

struct Ctx<'a> {
    m: &'a CompiledMarkers,
    raw: &'a [u8],
    budget: usize,
}

/// Runs the serialisation extractor.
pub fn extract(p: &Prepared<'_>, m: &CompiledMarkers) -> Option<FeatureResult> {
    let lim = m.limits();
    let mut c = Collector::new(FeatureKind::Serialised, lim.max_evidence);
    let mut ctx = Ctx {
        m,
        raw: p.raw,
        budget: lim.max_blob_budget,
    };
    for f in &p.fields {
        let field_end = f.layers.field_end;
        // Binary units: magic at the very start of the raw bytes.
        if f.role == Role::Raw && !f.text_expected {
            let head = p.raw.get(..p.raw.len().min(64)).unwrap_or(&[]);
            magic(
                &mut ctx,
                &mut c,
                head,
                Span::new(0, head.len()),
                &f.field,
                "",
            );
        }
        let first = f.first();
        let last = f.last();
        // Magic at the start of the field (raw and decoded), after leading whitespace.
        for view in [first, last] {
            let skip = view
                .bytes
                .iter()
                .position(|b| !b.is_ascii_whitespace())
                .unwrap_or(view.bytes.len());
            let head = view.bytes.get(skip..).unwrap_or(&[]);
            let span = view.raw_span(skip, view.len(), field_end);
            magic(&mut ctx, &mut c, head, span, &f.field, "");
        }
        // Textual markers on the decoded field.
        for s in &m.serial {
            for re in &s.text {
                if let Some(mt) = re.find(&last.bytes) {
                    let span = last.raw_span(mt.start(), mt.end(), field_end);
                    hit(&mut ctx, &mut c, s.strength, &s.label, span, &f.field, "");
                }
            }
        }
        // Wrapped blobs, from the raw and the decoded view.
        let views: &[&crate::decode::View] = if first.bytes == last.bytes {
            &[first]
        } else {
            &[first, last]
        };
        for view in views {
            for (s, e) in runs(
                &view.bytes,
                lim.min_b64_run.min(lim.min_hex_run),
                lim.max_blob_runs,
                is_b64_byte,
            ) {
                let run = view.bytes.get(s..e).unwrap_or(&[]);
                let span = view.raw_span(s, e, field_end);
                unwrap_run(&mut ctx, &mut c, run, span, &f.field, 1, "");
            }
        }
    }
    c.finish()
}

/// Decodes one candidate run as hex (when it is all hex) or base64, and analyses the blob.
fn unwrap_run(
    ctx: &mut Ctx<'_>,
    c: &mut Collector,
    run: &[u8],
    span: Span,
    field: &Field,
    depth: usize,
    chain: &str,
) {
    let lim = ctx.m.limits();
    if depth > lim.max_wrap_depth || ctx.budget == 0 {
        return;
    }
    let max_out = lim.max_blob_decode.min(ctx.budget);
    let all_hex = run.iter().all(|b| b.is_ascii_hexdigit());
    let (blob, how) = if all_hex && run.len() >= lim.min_hex_run {
        (hex_decode_prefix(run, max_out), "hex")
    } else if run.len() >= lim.min_b64_run {
        (base64_decode_prefix(run, max_out), "base64")
    } else {
        (None, "")
    };
    let Some(blob) = blob else { return };
    ctx.budget = ctx.budget.saturating_sub(blob.len().max(1));
    let chain = if chain.is_empty() {
        how.to_owned()
    } else {
        format!("{chain}, {how}")
    };
    magic(ctx, c, &blob, span, field, &chain);
    for s in &ctx.m.serial {
        for re in &s.text {
            if re.is_match(&blob) {
                hit(ctx, c, s.strength, &s.label, span, field, &chain);
            }
        }
    }
    if depth < lim.max_wrap_depth {
        for (s, e) in runs(
            &blob,
            lim.min_b64_run.min(lim.min_hex_run),
            lim.max_blob_runs,
            is_b64_byte,
        ) {
            let inner = blob.get(s..e).unwrap_or(&[]);
            unwrap_run(ctx, c, inner, span, field, depth + 1, &chain);
        }
    }
}

fn magic(
    ctx: &mut Ctx<'_>,
    c: &mut Collector,
    head: &[u8],
    span: Span,
    field: &Field,
    chain: &str,
) {
    for s in &ctx.m.serial {
        if s.magic
            .iter()
            .any(|mg| !mg.is_empty() && head.starts_with(mg))
        {
            hit(ctx, c, s.strength, &s.label, span, field, chain);
        }
    }
}

fn hit(
    ctx: &mut Ctx<'_>,
    c: &mut Collector,
    strength: f64,
    label: &str,
    span: Span,
    field: &Field,
    chain: &str,
) {
    let (v, l) = if chain.is_empty() {
        (strength, label.to_owned())
    } else {
        (strength + WRAP_BONUS, format!("{label} ({chain}-wrapped)"))
    };
    c.raise(v);
    c.label(l.clone());
    c.evidence(Evidence::new(ctx.raw, span, field.clone(), l));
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

    fn post(ct: &str, body: &[u8]) -> Vec<u8> {
        let mut r = format!("POST /svc HTTP/1.1\r\nContent-Type: {ct}\r\n\r\n").into_bytes();
        r.extend_from_slice(body);
        r
    }

    #[test]
    fn raw_magic_in_binary_body() {
        let mut body = vec![0xac, 0xed, 0x00, 0x05, 0x73, 0x72];
        body.extend_from_slice(&[0u8; 32]);
        let req = post("application/octet-stream", &body);
        let r = run(&req).unwrap();
        assert!(r.labels.iter().any(|l| l.contains("Java")), "{r:?}");
        assert!(r.evidence.iter().all(|e| e.span.within(req.len())));
    }

    #[test]
    fn base64_and_nested_wrapping() {
        let mut obj = vec![0xac, 0xed, 0x00, 0x05];
        obj.extend_from_slice(b"synthetic-object-graph-not-a-payload");
        let b64 = STANDARD.encode(&obj);
        let req = format!("GET /a?state={b64} HTTP/1.1\r\n\r\n").into_bytes();
        let r = run(&req).unwrap();
        assert!(
            r.labels.iter().any(|l| l.contains("base64-wrapped")),
            "{r:?}"
        );
        let ev = &r.evidence[0];
        assert_eq!(ev.span.slice(&req), b64.as_bytes());

        // base64(hex(object)) — two wrappings.
        let hex: String = obj.iter().map(|b| format!("{b:02x}")).collect();
        let outer = STANDARD.encode(hex.as_bytes());
        let req = post(
            "application/x-www-form-urlencoded",
            format!("v={outer}").as_bytes(),
        );
        let r = run(&req).unwrap();
        assert!(
            r.labels.iter().any(|l| l.contains("base64, hex-wrapped")),
            "{r:?}"
        );
    }

    #[test]
    fn textual_markers() {
        let r = run(&post("application/json", br#"{"@type":"x.y.Z","v":1}"#)).unwrap();
        assert!(r.labels.iter().any(|l| l.contains("type hint")));
        let r = run(&post("text/yaml", b"a: !!python/object:x.Y {}")).unwrap();
        assert!(r.labels.iter().any(|l| l.contains("YAML")));
        let r = run(b"GET /a?d=O%3A8%3A%22Example%22%3A1%3A%7Bs HTTP/1.1\r\n\r\n").unwrap();
        assert!(r.labels.iter().any(|l| l.contains("PHP")), "{r:?}");
    }

    #[test]
    fn negatives() {
        assert!(run(b"GET /a?token=0123456789abcdefABCDEF HTTP/1.1\r\n\r\n").is_none());
        assert!(run(&post("application/json", br#"{"type":"x","name":"y"}"#)).is_none());
        // A JWT-shaped token decodes to JSON without markers.
        let jwt = format!(
            "{}.{}",
            STANDARD.encode(br#"{"alg":"none"}"#),
            STANDARD.encode(br#"{"sub":"u"}"#)
        );
        let req = format!("GET / HTTP/1.1\r\nAuthorization: Bearer {jwt}\r\n\r\n");
        assert!(run(req.as_bytes()).is_none());
    }

    #[test]
    fn decode_budget_bounds_work() {
        // Many base64 runs: bounded by max_blob_runs and the budget, and fast.
        let mut body = Vec::new();
        for _ in 0..20_000 {
            body.extend_from_slice(b"QUFBQUFBQUFBQUFBQUFBQUFB ");
        }
        let req = post("text/plain", &body);
        let t = std::time::Instant::now();
        let _ = run(&req);
        assert!(t.elapsed() < std::time::Duration::from_secs(5));
    }
}
