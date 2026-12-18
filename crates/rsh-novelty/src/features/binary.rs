//! Binary data where text is expected: control-byte share, invalid UTF-8 with many high bytes,
//! and byte entropy, on each text field's decoded view.

use crate::decode::entropy;
use crate::descriptor::CompiledMarkers;
use crate::features::{Collector, FeatureKind, FeatureResult, Prepared};
use crate::span::Evidence;

/// Runs the binary extractor.
pub fn extract(p: &Prepared<'_>, m: &CompiledMarkers) -> Option<FeatureResult> {
    let b = &m.desc.binary;
    let mut c = Collector::new(FeatureKind::Binary, m.limits().max_evidence);
    for f in &p.fields {
        if !f.text_expected {
            continue;
        }
        let v = f.last();
        let n = v.bytes.len();
        if n < b.min_len.max(1) {
            continue;
        }
        let ctl = v
            .bytes
            .iter()
            .filter(|&&x| (x < 0x20 && !matches!(x, b'\t' | b'\r' | b'\n')) || x == 0x7f)
            .count();
        let high = v.bytes.iter().filter(|&&x| x >= 0x80).count();
        let ctl_share = ctl as f64 / n as f64;
        let high_share = high as f64 / n as f64;
        let utf8_ok = std::str::from_utf8(&v.bytes).is_ok();
        let ent = if n >= 256 { entropy(&v.bytes) } else { 0.0 };
        let mut value = 0.0f64;
        let mut reasons = Vec::new();
        if ctl_share >= b.control_share {
            value = value.max(0.5);
            if ctl_share >= 2.0 * b.control_share {
                value += 0.2;
            }
            reasons.push(format!("{:.0}% control bytes", ctl_share * 100.0));
        }
        if !utf8_ok && high_share >= b.high_share {
            value = value.max(0.5) + 0.1;
            reasons.push(format!(
                "{:.0}% high bytes, invalid UTF-8",
                high_share * 100.0
            ));
        }
        if ent >= b.entropy_bits {
            value = value.max(0.5) + 0.2;
            reasons.push(format!("entropy {ent:.2} bits/byte"));
        }
        if value <= 0.0 {
            continue;
        }
        c.raise(value);
        c.label(format!("binary data in {}", f.field.label()));
        // Evidence: from the first non-text byte, up to 32 bytes.
        let pos = v
            .bytes
            .iter()
            .position(|&x| (x < 0x20 && !matches!(x, b'\t' | b'\r' | b'\n')) || x >= 0x7f)
            .unwrap_or(0);
        let end = (pos + 32).min(n);
        let span = v.raw_span(pos, end, f.layers.field_end);
        c.evidence(Evidence::new(
            p.raw,
            span,
            f.field.clone(),
            reasons.join(", "),
        ));
    }
    c.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::descriptor::MarkerDescriptor;
    use crate::features::prepare;
    use crate::http::{HttpLimits, parse_http};

    fn run_proto(raw: &[u8], proto: &str) -> Option<FeatureResult> {
        let m = MarkerDescriptor::starter().unwrap().compile().unwrap();
        let v = crate::observation::is_http_protocol(proto)
            .then(|| parse_http(raw, &HttpLimits::default()));
        let p = prepare(raw, v.as_ref(), proto, &m);
        extract(&p, &m)
    }

    #[test]
    fn binary_in_query_and_json() {
        let r = run_proto(
            b"GET /a?x=%01%02%03%04%05%06%07%08%0e%0f%10%11%12%13%14%15 HTTP/1.1\r\n\r\n",
            "http",
        )
        .unwrap();
        assert!(r.value >= 0.5);
        let mut body = b"POST /a HTTP/1.1\r\nContent-Type: application/json\r\n\r\n".to_vec();
        let mut x: u32 = 12345;
        for _ in 0..1024 {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
            body.push((x >> 16) as u8);
        }
        let r = run_proto(&body, "http").unwrap();
        assert!(r.labels.iter().any(|l| l.contains("body")), "{r:?}");
        assert!(r.evidence.iter().all(|e| e.span.within(body.len())));
    }

    #[test]
    fn text_protocol_binary_and_binary_protocol_ignored() {
        let mut smtp = b"MAIL FROM:<a@b> ".to_vec();
        smtp.extend((0u8..64).map(|i| i % 8 + 1));
        assert!(run_proto(&smtp, "smtp").is_some());
        assert!(run_proto(&smtp, "smb").is_none());
    }

    #[test]
    fn negatives() {
        assert!(run_proto(b"GET /a?x=caf%C3%A9&y=%E2%82%AC HTTP/1.1\r\n\r\n", "http").is_none());
        let text = "The quick brown fox jumps over the lazy dog. ".repeat(40);
        let req = format!("POST /a HTTP/1.1\r\nContent-Type: text/plain\r\n\r\n{text}");
        assert!(run_proto(req.as_bytes(), "http").is_none());
        let octet = b"POST /a HTTP/1.1\r\nContent-Type: application/octet-stream\r\n\r\n\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11";
        assert!(run_proto(octet, "http").is_none());
    }
}
