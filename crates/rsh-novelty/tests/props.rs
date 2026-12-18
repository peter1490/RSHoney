//! Property tests: arbitrary bytes never panic, scores stay consistent, spans stay in range,
//! templates are stable across variable parts, and pathological inputs finish in bounded time.

mod common;

use std::time::{Duration, Instant};

use common::*;
use proptest::prelude::*;
use rsh_novelty::{Engine, Millis, NoveltyScore, Observation, ObservationContext, SourceClass};

fn check_score(sc: &NoveltyScore, raw_len: usize, max_total: f64) -> Result<(), TestCaseError> {
    prop_assert!(
        sc.total.is_finite() && sc.total >= 0.0 && sc.total <= max_total + 1e-9,
        "total {}",
        sc.total
    );
    let sum: f64 = sc.terms.iter().map(|t| t.points).sum();
    prop_assert!(
        (sum - sc.total).abs() < 1e-6,
        "terms sum {sum} != total {}",
        sc.total
    );
    prop_assert!(!sc.explanation.is_empty());
    for ev in sc
        .evidence
        .iter()
        .chain(sc.terms.iter().flat_map(|t| t.evidence.iter()))
    {
        prop_assert!(
            ev.span.start <= ev.span.end && ev.span.end <= raw_len,
            "span {:?} raw {raw_len}",
            ev.span
        );
    }
    Ok(())
}

fn check_engine(e: &Engine) -> Result<(), TestCaseError> {
    let max = e.config().scoring.max_total;
    let ranked = e.ranked();
    for w in ranked.windows(2) {
        prop_assert!(w[0].score.total >= w[1].score.total);
    }
    for c in e.candidates() {
        check_score(&c.score, c.best.obs.raw.len(), max)?;
        prop_assert!(c.count >= 1 && c.first_seen <= c.last_seen);
    }
    Ok(())
}

fn ctx_for(i: u8) -> ObservationContext {
    let mut c = Ctx::new(
        ["p-a", "p-b", "p-c"][usize::from(i % 3)],
        &format!("192.0.2.{}", i % 7),
    )
    .0;
    c.pre_auth = i.is_multiple_of(2);
    c.edge_device = i.is_multiple_of(4);
    c.source_class = SourceClass::ALL[usize::from(i) % SourceClass::ALL.len()];
    c
}

fn http_shaped() -> impl Strategy<Value = Vec<u8>> {
    (
        prop::sample::select(vec!["GET", "POST", "PUT", "X-WEIRD", ""]),
        prop::collection::vec(any::<u8>(), 0..256),
        prop::collection::vec(
            (
                prop::collection::vec(any::<u8>(), 0..32),
                prop::collection::vec(any::<u8>(), 0..128),
            ),
            0..8,
        ),
        prop::collection::vec(any::<u8>(), 0..1024),
    )
        .prop_map(|(m, target, headers, body)| {
            let mut r = Vec::new();
            r.extend_from_slice(m.as_bytes());
            r.extend_from_slice(b" /");
            r.extend_from_slice(&target);
            r.extend_from_slice(b" HTTP/1.1\r\n");
            for (n, v) in headers {
                r.extend_from_slice(&n);
                r.extend_from_slice(b": ");
                r.extend_from_slice(&v);
                r.extend_from_slice(b"\r\n");
            }
            r.extend_from_slice(b"\r\n");
            r.extend_from_slice(&body);
            r
        })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    #[test]
    fn arbitrary_bytes_as_http(raw in prop::collection::vec(any::<u8>(), 0..4096), i in any::<u8>()) {
        let mut e = engine();
        let o = Observation::new("x", Millis(1), "http", raw.clone(), ctx_for(i));
        let (_, sc) = e.assess(&o);
        check_score(&sc, raw.len(), 100.0)?;
        e.observe(&o);
        e.tick(Millis(10));
        check_engine(&e)?;
    }

    #[test]
    fn http_shaped_requests(raw in http_shaped(), i in any::<u8>()) {
        let e = engine();
        let o = Observation::new("x", Millis(1), "http", raw.clone(), ctx_for(i));
        let (a, sc) = e.assess(&o);
        check_score(&sc, raw.len(), 100.0)?;
        for f in &a.features {
            prop_assert!(f.value.is_finite() && (0.0..=1.0).contains(&f.value));
            for ev in &f.evidence {
                prop_assert!(ev.span.end <= raw.len());
            }
        }
        // Analysis is a pure function of the observation and the state.
        let (a2, sc2) = e.assess(&o);
        prop_assert_eq!(a2.template.id, a.template.id);
        prop_assert_eq!(sc2, sc);
    }

    #[test]
    fn arbitrary_bytes_as_other_protocols(
        raw in prop::collection::vec(any::<u8>(), 0..4096),
        proto in prop::sample::select(vec!["smb", "smtp", "ssh", "telnet", "ldap", "rdp", ""]),
        i in any::<u8>(),
    ) {
        let mut e = engine();
        let mut c = ctx_for(i);
        c.operation = Some(format!("op{}", i % 5));
        let o = Observation::new("x", Millis(1), proto, raw.clone(), c);
        let (_, sc) = e.assess(&o);
        check_score(&sc, raw.len(), 100.0)?;
        e.observe(&o);
        check_engine(&e)?;
    }

    #[test]
    fn engine_invariants_over_sequences(
        reqs in prop::collection::vec((http_shaped(), any::<u8>(), 0u64..120_000), 1..24),
    ) {
        let mut e = engine();
        let mut t = 1_000u64;
        for (k, (raw, i, dt)) in reqs.into_iter().enumerate() {
            t += dt;
            e.observe(&Observation::new(format!("o{k}"), Millis(t), "http", raw, ctx_for(i)));
            check_engine(&e)?;
        }
        e.tick(Millis(t + 1));
        check_engine(&e)?;
        // Snapshots always restore.
        let snap = e.snapshot();
        let r = Engine::restore(e.config().clone(), &markers(), snap.clone());
        prop_assert!(r.is_ok());
        prop_assert_eq!(r.unwrap().snapshot(), snap);
    }

    #[test]
    fn templates_ignore_addresses_tokens_and_padding(
        token in "[a-z]{3}[0-9]{3}[a-z0-9]{2,10}",
        long_token in "[a-f0-9]{17,200}",
        ip in (1u8..255, 0u8..255, 0u8..255, 1u8..255),
        pad in 0usize..12,
        n in 1u32..99_999,
    ) {
        let e = engine();
        let make = |token: &str, ip: (u8, u8, u8, u8), pad: usize, n: u32| {
            let path = format!(
                "/api/{n}/item?session={token}&host={}.{}.{}.{}&cb=x;id",
                ip.0, ip.1, ip.2, ip.3
            );
            let mut raw = get(&path);
            // Optional whitespace padding inside a header value.
            let pos = raw.windows(9).position(|w| w == b"synthetic").unwrap_or(0);
            raw.splice(pos..pos, std::iter::repeat_n(b' ', pad));
            Observation::new("x", Millis(1), "http", raw, Ctx::new("p", "192.0.2.1").0)
        };
        // Same length bucket (≤16): same template.
        let a = e.analyse(&make(&token, ip, pad, n));
        let b = e.analyse(&make("zzz999abcdefgh", (10, 0, 0, 1), 0, 7));
        prop_assert_eq!(&a.template.id, &b.template.id, "{} vs {}", a.template.text, b.template.text);
        // Another length bucket: another template, same family.
        let c = e.analyse(&make(&long_token, ip, pad, n));
        prop_assert_eq!(&a.template.family, &c.template.family, "{} vs {}", a.template.text, c.template.text);
    }
}

fn timed(raw: Vec<u8>, protocol: &str) -> (Duration, NoveltyScore, bool) {
    let mut e = engine();
    let o = Observation::new(
        "big",
        Millis(1),
        protocol,
        raw,
        Ctx::new("p", "192.0.2.1").0,
    );
    let start = Instant::now();
    let (a, sc) = e.assess(&o);
    e.observe(&o);
    (start.elapsed(), sc, a.truncated)
}

/// Generous bound: debug builds on a loaded machine.
const LIMIT: Duration = Duration::from_secs(20);

#[test]
fn megabyte_fields_are_bounded() {
    let big = "A".repeat(1 << 20);
    let cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "header",
            format!("GET / HTTP/1.1\r\nX-Big: {big}\r\n\r\n").into_bytes(),
        ),
        ("path", format!("GET /{big} HTTP/1.1\r\n\r\n").into_bytes()),
        (
            "query",
            format!("GET /?q={big} HTTP/1.1\r\n\r\n").into_bytes(),
        ),
        ("body", {
            let mut r =
                b"POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\na="
                    .to_vec();
            r.extend_from_slice(big.as_bytes());
            r
        }),
        (
            "many headers",
            "GET / HTTP/1.1\r\n"
                .bytes()
                .chain("X-A: b\r\n".repeat(100_000).bytes())
                .chain(*b"\r\n")
                .collect(),
        ),
        (
            "many params",
            format!("GET /?{} HTTP/1.1\r\n\r\n", "a=b&".repeat(200_000)).into_bytes(),
        ),
    ];
    for (name, raw) in cases {
        let len = raw.len();
        let (d, sc, truncated) = timed(raw, "http");
        assert!(d < LIMIT, "{name}: {d:?}");
        assert!(sc.evidence.iter().all(|e| e.span.end <= len), "{name}");
        eprintln!("{name}: {len} bytes in {d:?} (truncated: {truncated})");
    }
}

#[test]
fn pathological_repetition_is_bounded() {
    let cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "dot-dot",
            format!("GET /{} HTTP/1.1\r\n\r\n", "../".repeat(300_000)).into_bytes(),
        ),
        (
            "nested percent",
            format!("GET /?q={}2e HTTP/1.1\r\n\r\n", "%25".repeat(300_000)).into_bytes(),
        ),
        (
            "expression nesting",
            format!("GET /?q={} HTTP/1.1\r\n\r\n", "${".repeat(300_000)).into_bytes(),
        ),
        (
            "quotes",
            format!("GET /?q={} HTTP/1.1\r\n\r\n", "'".repeat(1 << 20)).into_bytes(),
        ),
        (
            "braces",
            format!(
                "POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{}",
                "{\"a\":".repeat(200_000)
            )
            .into_bytes(),
        ),
        (
            "crlf",
            "GET / HTTP/1.1\r\n"
                .bytes()
                .chain(std::iter::repeat_n(b'\n', 1 << 20))
                .collect(),
        ),
        ("nul", std::iter::repeat_n(0u8, 1 << 20).collect()),
        (
            "base64ish",
            format!("GET /?q={} HTTP/1.1\r\n\r\n", "QUFB".repeat(300_000)).into_bytes(),
        ),
    ];
    for (name, raw) in cases {
        let (d, _, truncated) = timed(raw, "http");
        assert!(d < LIMIT, "{name}: {d:?}");
        eprintln!("{name}: {d:?} (truncated: {truncated})");
    }
    let (d, _, _) = timed(std::iter::repeat_n(b'A', 4 << 20).collect(), "smb");
    assert!(d < LIMIT, "binary protocol: {d:?}");
}

#[test]
fn nested_encodings_are_unwrapped_to_the_cap_only() {
    use base64::Engine as _;
    // A textual serialisation marker wrapped in base64 eight times.
    let mut v = br#"{"@type":"x.y.Z","v":1}"#.to_vec();
    for _ in 0..8 {
        v = base64::engine::general_purpose::STANDARD
            .encode(&v)
            .into_bytes();
    }
    let raw = [
        b"POST / HTTP/1.1\r\nContent-Type: text/plain\r\n\r\n".as_slice(),
        &v,
    ]
    .concat();
    let (d, sc, _) = timed(raw, "http");
    assert!(d < LIMIT);
    // Beyond max_wrap_depth (3) the marker is not reached: no serialised term.
    assert!(
        !sc.terms.iter().any(|t| matches!(
            t.signal,
            rsh_novelty::Signal::Feature(rsh_novelty::FeatureKind::Serialised)
        )),
        "{}",
        sc.explanation
    );
    // Two levels deep it is found, with the wrapping named.
    let mut v = br#"{"@type":"x.y.Z","v":1}"#.to_vec();
    for _ in 0..2 {
        v = base64::engine::general_purpose::STANDARD
            .encode(&v)
            .into_bytes();
    }
    let raw = [
        b"POST / HTTP/1.1\r\nContent-Type: text/plain\r\n\r\n".as_slice(),
        &v,
    ]
    .concat();
    let (_, sc, _) = timed(raw, "http");
    assert!(sc.explanation.contains("base64"), "{}", sc.explanation);
}
