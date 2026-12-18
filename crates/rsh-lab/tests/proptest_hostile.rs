//! Hostile-input property tests: arbitrary bytes into every parser must not panic, and every
//! range a parser returns must lie inside its input.

use std::collections::HashMap;

use proptest::prelude::*;
use rsh_base::TestEnv;
use rsh_lab::corpus::load_set_with_diagnostics;
use rsh_lab::escape::{decode_b64, decode_escapes, decode_hex_loose};
use rsh_lab::placeholder::{ExpandCtx, SendTemplate};
use rsh_lab::recognise::{Structure, find_dates, shannon};
use rsh_lab::segment::{SegmentOptions, head_answers, segment};
use rsh_lab::stats::ks_two_sample;
use rsh_lab::target::TargetDef;
use rsh_lab::template::{MPart, induce, match_parts};
use rsh_lab::tools::parse_nmap_xml;

fn http_like() -> impl Strategy<Value = Vec<u8>> {
    let pieces = prop::collection::vec(
        prop_oneof![
            Just(b"HTTP/1.1 200 OK\r\n".to_vec()),
            Just(b"Content-Length: 5\r\n".to_vec()),
            Just(b"Transfer-Encoding: chunked\r\n".to_vec()),
            Just(b"\r\n".to_vec()),
            Just(b"5\r\nhello\r\n0\r\n\r\n".to_vec()),
            Just(b"ffffffffffffffffffff\r\n".to_vec()),
            Just(b" folded\r\n".to_vec()),
            prop::collection::vec(any::<u8>(), 0..24),
        ],
        0..16,
    );
    pieces.prop_map(|v| v.concat())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn escapes_never_panic(s in ".{0,200}") {
        let _ = decode_escapes(&s);
        let _ = decode_hex_loose(&s);
        let _ = decode_b64(&s);
    }

    #[test]
    fn templates_never_panic(s in "(\\{\\{|\\}\\}|rand\\.(alnum|hex|digits):[0-9]{1,5}|#[a-z]|target\\.(host|addr|port)|client\\.(addr|port)|\\\\x[0-9a-fA-F]{0,2}|\\\\.|.){0,40}") {
        if let Ok(t) = SendTemplate::parse(&s) {
            let env = TestEnv::new(1_797_273_540, 7);
            let mut named = HashMap::new();
            let mut ctx = ExpandCtx {
                target_host: "h",
                target_addr: "127.0.0.1",
                target_port: 80,
                client_addr: "127.0.0.1",
                client_port: 4000,
                env: &env,
                named: &mut named,
            };
            let (bytes, exps) = t.expand(&mut ctx);
            for e in exps {
                prop_assert!(e.off + e.len <= bytes.len());
            }
        }
    }

    #[test]
    fn segmentation_stays_in_bounds(data in prop_oneof![http_like(), prop::collection::vec(any::<u8>(), 0..600)], window in prop::option::of(1usize..64), generic in any::<bool>()) {
        let opts = SegmentOptions { window, datagrams: None, force_generic: generic, bodiless: Vec::new() };
        let seg = segment(&data, &opts);
        for r in seg.all_ranges() {
            prop_assert!(r.start <= r.end && r.end <= data.len());
        }
        let dg = SegmentOptions { window, datagrams: Some(vec![0..data.len() / 2, data.len() / 2..data.len() + 9]), force_generic: generic, bodiless: Vec::new() };
        for r in segment(&data, &dg).all_ranges() {
            prop_assert!(r.start <= r.end && r.end <= data.len());
        }
    }

    #[test]
    fn head_answers_stay_in_bounds(data in prop_oneof![http_like(), prop::collection::vec(any::<u8>(), 0..600)], heads in prop::collection::vec(any::<bool>(), 0..8)) {
        let methods: Vec<&[u8]> = heads.iter().map(|&h| if h { &b"HEAD"[..] } else { &b"GET"[..] }).collect();
        let offsets = head_answers(&data, &methods);
        for &o in &offsets {
            prop_assert!(o < data.len());
        }
        let opts = SegmentOptions { bodiless: offsets, ..SegmentOptions::default() };
        for r in segment(&data, &opts).all_ranges() {
            prop_assert!(r.start <= r.end && r.end <= data.len());
        }
    }

    #[test]
    fn induction_tiles_every_value(values in prop::collection::vec(prop::collection::vec(prop_oneof![Just(b'a'), Just(b'-'), Just(b'0'), any::<u8>()], 0..60), 1..6)) {
        let refs: Vec<&[u8]> = values.iter().map(Vec::as_slice).collect();
        let ind = induce(&refs);
        for (run, v) in values.iter().enumerate() {
            let mut pos = 0usize;
            for k in 0..ind.parts.len() {
                let s = ind.span(run, k);
                prop_assert_eq!(s.start, pos);
                pos = s.end;
            }
            prop_assert_eq!(pos, v.len());
        }
    }

    #[test]
    fn matching_never_panics(value in prop::collection::vec(any::<u8>(), 0..80), lits in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..4), 0..5), bounds in prop::collection::vec((0usize..10, 0usize..20), 0..5)) {
        let mut parts = Vec::new();
        for (i, l) in lits.iter().enumerate() {
            parts.push(MPart::Lit(l.as_slice()));
            if let Some((a, b)) = bounds.get(i) {
                parts.push(MPart::Slot { min: *a, max: *b });
            }
        }
        if let Ok(spans) = match_parts(&parts, &value) {
            prop_assert_eq!(spans.len(), parts.len());
            for s in spans {
                prop_assert!(s.start <= s.end && s.end <= value.len());
            }
        }
    }

    #[test]
    fn recognisers_never_panic(data in prop_oneof![
        prop::collection::vec(any::<u8>(), 0..200),
        "(Mon|Sun), [0-9]{1,2} (Jan|Dec|Xyz) [0-9]{1,4} [0-9]{1,2}:[0-9]{1,2}:[0-9]{1,2} (GMT|\\+0100|Z)".prop_map(String::into_bytes),
        "[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}(:[0-9]{2}(\\.[0-9]{1,9})?)?(Z|[+-][0-9]{2}:?[0-9]{2})?".prop_map(String::into_bytes),
    ]) {
        for d in find_dates(&data) {
            prop_assert!(d.range.end <= data.len());
            let _ = d.unix(2026);
            let _ = d.seconds_of_day();
        }
        let _ = Structure::of(&[data.as_slice()]);
        let _ = shannon(&[data.as_slice()]);
    }

    #[test]
    fn corpus_and_target_loaders_never_panic(text in prop_oneof![
        ".{0,300}",
        "set: [a-z-]{0,8}\nversion: [0-9]{1,3}\nprobes:\n  - id: [a-z-]{0,6}\n    steps:\n      - (send|recv|sleep_ms|close|starttls|send_hex|send_b64): .{0,30}\n",
    ]) {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("x.yaml");
        std::fs::write(&p, &text).unwrap();
        let _ = load_set_with_diagnostics(&p);
        let _ = TargetDef::from_yaml(&text, "r");
    }

    #[test]
    fn nmap_and_stats_never_panic(xml in "(<port [a-z=\" 0-9]{0,30}>|<state [a-z=\"]{0,20}/>|<service [a-z=\" .0-9&;]{0,40}/>|</port>|.){0,60}", a in prop::collection::vec(any::<f64>(), 0..30), b in prop::collection::vec(any::<f64>(), 0..30)) {
        let _ = parse_nmap_xml(&xml);
        if let Some(r) = ks_two_sample(&a, &b) {
            prop_assert!((0.0..=1.0).contains(&r.p_value));
        }
    }
}
