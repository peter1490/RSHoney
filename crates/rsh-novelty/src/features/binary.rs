//! Binary data where text is expected: control-byte share, invalid UTF-8 with many high bytes,
//! and byte entropy, on each text field's decoded view. Each is judged over the whole field and
//! over every run of a configured length in it, so that filler cannot dilute a binary run.

use crate::decode::entropy;
use crate::descriptor::{BinaryMarkers, CompiledMarkers};
use crate::features::{Collector, FeatureKind, FeatureResult, Prepared};
use crate::span::Evidence;

fn is_control(x: u8) -> bool {
    (x < 0x20 && !matches!(x, b'\t' | b'\r' | b'\n')) || x == 0x7f
}

/// The run of `window` bytes with the most marked bytes: (how many, where it starts). Only runs
/// that also hold `min_needed` bytes marked by `needed` count. Linear in the input.
fn densest_run(
    bytes: &[u8],
    window: usize,
    marked: impl Fn(usize) -> bool,
    needed: impl Fn(usize) -> bool,
    min_needed: usize,
) -> (usize, usize) {
    let mut best = (0usize, 0usize);
    let (mut hits, mut must) = (0usize, 0usize);
    for i in 0..bytes.len() {
        hits += usize::from(marked(i));
        must += usize::from(needed(i));
        if let Some(out) = i.checked_sub(window) {
            hits -= usize::from(marked(out));
            must -= usize::from(needed(out));
        }
        if hits > best.0 && must >= min_needed {
            best = (hits, i.saturating_add(1).saturating_sub(window));
        }
    }
    best
}

/// The share of the densest run, when the run holds enough marked bytes to count: (share of a
/// full window, where the run starts).
fn run_share(
    bytes: &[u8],
    b: &BinaryMarkers,
    threshold: f64,
    marked: impl Fn(usize) -> bool,
    needed: impl Fn(usize) -> bool,
    min_needed: usize,
) -> Option<(f64, usize)> {
    let window = b.window_bytes;
    if window == 0 || bytes.len() <= window {
        // The whole field is one run: its own share says it.
        return None;
    }
    let (hits, at) = densest_run(bytes, window, marked, needed, min_needed);
    let share = hits as f64 / window as f64;
    (hits >= b.window_min_hits.max(1) && share >= threshold).then_some((share, at))
}

/// Which bytes are not part of valid UTF-8.
fn invalid_utf8(bytes: &[u8]) -> Vec<bool> {
    let mut bad = vec![false; bytes.len()];
    let mut start = 0usize;
    while let Some(rest) = bytes.get(start..) {
        let Err(e) = std::str::from_utf8(rest) else {
            break;
        };
        let from = start.saturating_add(e.valid_up_to());
        let to = match e.error_len() {
            Some(n) => from.saturating_add(n),
            None => bytes.len(),
        };
        if let Some(run) = bad.get_mut(from..to) {
            run.fill(true);
        }
        if to <= start {
            break;
        }
        start = to;
    }
    bad
}

/// The highest entropy of a run of `window` bytes, with where the run starts. Linear: the sum
/// of `c·log2(c)` over the byte counts is kept as the run slides.
fn entropy_run(bytes: &[u8], window: usize) -> Option<(f64, usize)> {
    if window == 0 || bytes.len() <= window {
        return None;
    }
    let term: Vec<f64> = (0..=window)
        .map(|c| {
            if c < 2 {
                0.0
            } else {
                c as f64 * (c as f64).log2()
            }
        })
        .collect();
    let of = |c: usize| term.get(c).copied().unwrap_or(0.0);
    let mut counts = [0usize; 256];
    let mut sum = 0.0f64;
    let bits = (window as f64).log2();
    let mut best = (0.0f64, 0usize);
    for (i, &x) in bytes.iter().enumerate() {
        if let Some(c) = counts.get_mut(usize::from(x)) {
            sum += of(*c + 1) - of(*c);
            *c += 1;
        }
        if let Some(out) = i.checked_sub(window)
            && let Some(&y) = bytes.get(out)
            && let Some(c) = counts.get_mut(usize::from(y))
        {
            sum -= of(*c) - of(c.saturating_sub(1));
            *c = c.saturating_sub(1);
        }
        if i + 1 >= window {
            let h = bits - sum / window as f64;
            if h > best.0 {
                best = (h, i + 1 - window);
            }
        }
    }
    Some(best)
}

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
        let ctl = v.bytes.iter().filter(|&&x| is_control(x)).count();
        let high = v.bytes.iter().filter(|&&x| x >= 0x80).count();
        let ctl_share = ctl as f64 / n as f64;
        let high_share = high as f64 / n as f64;
        let utf8_ok = std::str::from_utf8(&v.bytes).is_ok();
        let ent = if n >= 256 { entropy(&v.bytes) } else { 0.0 };
        let mut value = 0.0f64;
        let mut reasons = Vec::new();
        // Where the run that triggered starts, when the whole field did not.
        let mut run_at = None;
        let at = |i: usize| v.bytes.get(i).copied().unwrap_or(0);
        let ctl_run = run_share(
            &v.bytes,
            b,
            b.control_share,
            |i| is_control(at(i)),
            |_| false,
            0,
        );
        let ctl_top = ctl_run.map_or(ctl_share, |(s, _)| s.max(ctl_share));
        if ctl_share >= b.control_share || ctl_run.is_some() {
            value = value.max(0.5);
            if ctl_top >= 2.0 * b.control_share {
                value += 0.2;
            }
            if ctl_share >= b.control_share {
                reasons.push(format!("{:.0}% control bytes", ctl_share * 100.0));
            } else if let Some((share, start)) = ctl_run {
                run_at = Some(start);
                reasons.push(format!("a run of {:.0}% control bytes", share * 100.0));
            }
        }
        if !utf8_ok {
            let bad = invalid_utf8(&v.bytes);
            let whole = high_share >= b.high_share;
            let run = (!whole)
                .then(|| {
                    run_share(
                        &v.bytes,
                        b,
                        b.high_share,
                        |i| at(i) >= 0x80,
                        |i| bad.get(i).copied().unwrap_or(false),
                        b.window_min_hits.max(1),
                    )
                })
                .flatten();
            if whole {
                value = value.max(0.5) + 0.1;
                reasons.push(format!(
                    "{:.0}% high bytes, invalid UTF-8",
                    high_share * 100.0
                ));
            } else if let Some((share, start)) = run {
                value = value.max(0.5) + 0.1;
                run_at = run_at.or(Some(start));
                reasons.push(format!(
                    "a run of {:.0}% high bytes, invalid UTF-8",
                    share * 100.0
                ));
            }
        }
        if ent >= b.entropy_bits {
            value = value.max(0.5) + 0.2;
            reasons.push(format!("entropy {ent:.2} bits/byte"));
        } else if n >= 256
            && let Some((h, start)) = entropy_run(&v.bytes, b.entropy_window_bytes)
            && h >= b.entropy_bits
        {
            value = value.max(0.5) + 0.2;
            run_at = run_at.or(Some(start));
            reasons.push(format!("a run of entropy {h:.2} bits/byte"));
        }
        if value <= 0.0 {
            continue;
        }
        c.raise(value);
        c.label(format!("binary data in {}", f.field.label()));
        // Evidence: from the first non-text byte (of the run, when one triggered), up to 32
        // bytes.
        let from = run_at.unwrap_or(0);
        let pos = v
            .bytes
            .iter()
            .skip(from)
            .position(|&x| is_control(x) || x >= 0x7f)
            .map_or(from, |p| from + p);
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

    fn text_body(body: &[u8]) -> Vec<u8> {
        let mut raw = b"POST /a HTTP/1.1\r\nContent-Type: text/plain\r\n\r\n".to_vec();
        raw.extend_from_slice(body);
        raw
    }

    fn between(run: &[u8], filler: usize) -> Vec<u8> {
        let mut body = b"a ".repeat(filler / 2);
        body.extend_from_slice(run);
        body.extend(b"b ".repeat(filler / 2));
        text_body(&body)
    }

    fn pseudo_random(n: usize) -> Vec<u8> {
        let mut x: u32 = 12345;
        (0..n)
            .map(|_| {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
                (x >> 16) as u8
            })
            .collect()
    }

    #[test]
    fn filler_does_not_dilute_a_binary_run() {
        let control = b"\x01\x02abcdefg\x03\x04def\x05\x06".to_vec();
        let mut high = vec![0xac, 0xed, 0xff, 0xfe];
        high.extend([0x80; 24]);
        for (run, label) in [(&control, "control"), (&high, "high bytes")] {
            for filler in [0, 4_000, 60_000] {
                let raw = between(run, filler);
                let r = run_proto(&raw, "http").unwrap_or_else(|| panic!("{label} in {filler}"));
                assert!(r.value >= 0.5);
                let e = &r.evidence[0];
                assert!(e.label.contains(label), "{}", e.label);
                assert!(e.span.within(raw.len()));
                // The evidence points at the run, not at the filler before it.
                let at = raw.windows(run.len()).position(|w| w == run).unwrap();
                assert!((at..at + run.len()).contains(&e.span.start), "{:?}", e.span);
            }
        }
        // High entropy: 600 unpredictable bytes among 60 KB of text.
        let raw = between(&pseudo_random(600), 60_000);
        let r = run_proto(&raw, "http").unwrap();
        assert!(
            r.evidence[0].label.contains("entropy"),
            "{:?}",
            r.evidence[0].label
        );
    }

    #[test]
    fn scattered_bytes_are_not_a_run() {
        // One control byte every 200 bytes of a long text.
        let mut body = Vec::new();
        for _ in 0..100 {
            body.extend(b"word ".repeat(40));
            body.push(0x01);
        }
        assert!(run_proto(&text_body(&body), "http").is_none());
        // Runs of non-Latin text in mostly English, and one stray byte far from them.
        let mut body = "plain words of a note ".repeat(40).into_bytes();
        body.extend("日本語の長い文章がここに入ります".repeat(3).bytes());
        body.extend("more plain words follow here ".repeat(40).bytes());
        body.push(0xff);
        assert!(run_proto(&text_body(&body), "http").is_none());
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
