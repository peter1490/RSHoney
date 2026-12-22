//! Classification and alignment tests on synthetic captures.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::model::{FieldClass, IssueKind, StateSource};
use super::*;
use crate::capture::model::{
    BlobRef, ChunkEvent, Condition, ConditionKind, CorpusRef, Dir, Endpoint, ExpansionRecord,
    Outcome, OutcomeKind, Party, ProbeRun, StepRecord, Timing,
};
use crate::capture::view::{CaptureMeta, Captures, RunView};
use crate::recognise::{Alphabet, DateFormat, Structure, Transform};
use crate::target::{ServiceDef, TargetDef};

pub(crate) const T0: i64 = 1_797_273_540_000; // 2026-12-14T18:39:00Z in ms

pub(crate) fn http_date(ms: i64) -> String {
    let t = time::OffsetDateTime::from_unix_timestamp(ms / 1000).unwrap();
    let wd = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
        [usize::from(t.weekday().number_days_from_monday())];
    let mon = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ][usize::from(u8::from(t.month())) - 1];
    format!(
        "{wd}, {:02} {mon} {} {:02}:{:02}:{:02} GMT",
        t.day(),
        t.year(),
        t.hour(),
        t.minute(),
        t.second()
    )
}

pub(crate) fn meta(
    id: &str,
    variant: &str,
    kind: ConditionKind,
    facts: &[(&str, &str)],
) -> CaptureMeta {
    let mut f: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (k, v) in facts {
        f.entry((*k).to_owned()).or_default().push((*v).to_owned());
    }
    let mut services = BTreeMap::new();
    services.insert(
        "http".to_owned(),
        ServiceDef {
            host: "127.0.0.1".into(),
            port: 80,
            sni: None,
            vhost: None,
        },
    );
    CaptureMeta {
        dir: std::path::PathBuf::from(id),
        probes: Vec::new(),
        running: None,
        id: id.to_owned(),
        condition: Condition {
            kind,
            label: id.to_owned(),
            note: None,
        },
        target: Arc::new(TargetDef {
            ref_id: "ref".into(),
            variant: variant.into(),
            description: None,
            product: None,
            host: Some("www.example.test".into()),
            services,
            facts: f,
            unknown_keys: Vec::new(),
        }),
        corpus: CorpusRef {
            set: "s".into(),
            version: 1,
            sha256: "x".into(),
            held_out: false,
        },
        created_at: String::new(),
    }
}

/// A run with alternating send/recv steps: `exchanges` is a list of (request, response).
pub(crate) fn run(
    capture: usize,
    seq: u64,
    probe: &str,
    t_ms: i64,
    exchanges: &[(Vec<u8>, Vec<u8>)],
    exps: &[(&str, &str)],
) -> RunView {
    let mut tx = Vec::new();
    let mut rx = Vec::new();
    let mut steps = Vec::new();
    let mut events = Vec::new();
    let mut expansions = Vec::new();
    for (i, (req, resp)) in exchanges.iter().enumerate() {
        let ts = u64::try_from(i).unwrap() * 1000;
        for (expr, value) in exps {
            if let Some(p) = crate::util::find(req, value.as_bytes())
                && (i == 0 || !expansions.iter().any(|e: &ExpansionRecord| e.expr == *expr))
            {
                expansions.push(ExpansionRecord {
                    expr: (*expr).to_owned(),
                    value: (*value).to_owned(),
                    step: i * 2,
                    off: (tx.len() + p) as u64,
                    len: value.len() as u64,
                });
            }
        }
        steps.push(StepRecord {
            index: i * 2,
            kind: "send".into(),
            t_start_us: ts,
            t_end_us: ts,
            tx: Some([tx.len() as u64, (tx.len() + req.len()) as u64]),
            rx: None,
            end: None,
            response_us: None,
            error: None,
        });
        events.push(ChunkEvent {
            t_us: ts,
            dir: Dir::Tx,
            off: tx.len() as u64,
            len: req.len() as u64,
        });
        tx.extend_from_slice(req);
        events.push(ChunkEvent {
            t_us: ts + 100,
            dir: Dir::Rx,
            off: rx.len() as u64,
            len: resp.len() as u64,
        });
        steps.push(StepRecord {
            index: i * 2 + 1,
            kind: "recv".into(),
            t_start_us: ts,
            t_end_us: ts + 200,
            tx: None,
            rx: Some([rx.len() as u64, (rx.len() + resp.len()) as u64]),
            end: Some(crate::capture::model::RecvEnd::Idle),
            response_us: Some(100 + seq),
            error: None,
        });
        rx.extend_from_slice(resp);
    }
    RunView {
        capture,
        run: ProbeRun {
            v: 1,
            run: format!("c{capture}/{seq}"),
            seq,
            set: "s".into(),
            probe: probe.into(),
            rep: 0,
            transport: crate::corpus::TransportKind::Tcp,
            target: Endpoint {
                service: "http".into(),
                host: "127.0.0.1".into(),
                port: 80,
                addr: Some("127.0.0.1:80".into()),
                vhost: "www.example.test".into(),
                sni: None,
            },
            client: Some("192.0.2.7:40000".into()),
            started_at: String::new(),
            started_unix_ms: t_ms,
            steps,
            tx: BlobRef::default(),
            rx: BlobRef::default(),
            events,
            expansions,
            extractions: Vec::new(),
            tls: Vec::new(),
            wire: None,
            outcome: Outcome {
                kind: OutcomeKind::Open,
                by: Party::None,
                t_us: 0,
                detail: None,
            },
            timing: Timing::default(),
        },
        tx,
        rx,
    }
}

pub(crate) fn one(req: &str, resp: String) -> Vec<(Vec<u8>, Vec<u8>)> {
    vec![(req.as_bytes().to_vec(), resp.into_bytes())]
}

fn field_by_segment<'a>(a: &'a Analysis, seg: &str) -> &'a Field {
    a.fields
        .iter()
        .find(|f| f.segment == seg)
        .unwrap_or_else(|| panic!("no field in {seg}: {:#?}", a.fields))
}

pub(crate) fn hex32(seed: u64) -> String {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0x5851_F42D_4C95_7F2D;
    let mut s = String::new();
    for _ in 0..32 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        s.push(char::from(b"0123456789abcdef"[(x % 16) as usize]));
    }
    s
}

/// The canonical synthetic reference: A (5 immediate), A time-shifted (3), B persona (3).
pub(crate) fn reference() -> Captures {
    let mut caps = Captures::default();
    caps.meta.push(meta(
        "a",
        "A",
        ConditionKind::Immediate,
        &[("hostname", "web-a01")],
    ));
    caps.meta.push(meta(
        "a-later",
        "A",
        ConditionKind::TimeShift,
        &[("hostname", "web-a01")],
    ));
    caps.meta.push(meta(
        "b",
        "B",
        ConditionKind::PersonaVariant,
        &[("hostname", "web-b07")],
    ));
    let mut counter = 1000u64;
    let mut seq = 0u64;
    for (cap, host, base, n) in [
        (0usize, "web-a01", T0, 5),
        (1, "web-a01", T0 + 3 * 3_600_000, 3),
        (2, "web-b07", T0 + 60_000, 3),
    ] {
        for i in 0..n {
            let t = base + i * 1_234;
            counter += 1;
            let path = format!("p{}x{}", seq, hex32(seq).get(..5).unwrap());
            let resp = format!(
                "HTTP/1.1 200 OK\r\nDate: {}\r\nServer: demo/1.0\r\nSet-Cookie: SID={}; Path=/\r\nX-Served-By: {host}\r\nX-Request-Id: {counter}\r\nContent-Length: 7\r\n\r\nhello\r\n",
                http_date(t),
                hex32(seq + 77)
            );
            caps.runs.push(run(
                cap,
                seq,
                "get-root",
                t,
                &one("GET / HTTP/1.1\r\n\r\n", resp),
                &[],
            ));
            let body = format!("<p>no /{path} here on www.example.test</p>\n");
            let resp404 = format!(
                "HTTP/1.1 404 Not Found\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let req = format!("GET /{path} HTTP/1.1\r\n\r\n");
            caps.runs.push(run(
                cap,
                seq + 1000,
                "get-missing",
                t + 10,
                &one(&req, resp404),
                &[("rand.alnum:10#p", &path)],
            ));
            seq += 1;
        }
    }
    caps
}

#[test]
fn classifies_every_kind() {
    let caps = reference();
    let a = analyze(&caps, &AnalyzeOptions::default()).unwrap();
    assert!(a.verdict.ok, "issues: {:#?}", a.issues);
    let date = field_by_segment(&a, "m0/h/date/0");
    match &date.class {
        FieldClass::Time {
            style, offset_s, ..
        } => {
            assert_eq!(style.format, DateFormat::Imf);
            assert_eq!(style.zone.as_deref(), Some("GMT"));
            assert!(offset_s.abs() < 1.5, "{offset_s}");
        }
        c => panic!("date: {c:?}"),
    }
    let cookie = field_by_segment(&a, "m0/h/set-cookie/0");
    match &cookie.class {
        FieldClass::Random {
            alphabet,
            len_min,
            len_max,
            structure,
            ..
        } => {
            assert_eq!(*alphabet, Alphabet::HexLower);
            assert_eq!((*len_min, *len_max), (32, 32));
            assert_eq!(*structure, Structure::Hex);
        }
        c => panic!("cookie: {c:?}"),
    }
    let served = field_by_segment(&a, "m0/h/x-served-by/0");
    assert_eq!(
        served.class,
        FieldClass::Persona {
            fact: "hostname".into(),
            transform: Transform::Identity,
            confirmed: true,
            alternatives: Vec::new(),
            index: None
        }
    );
    let counter = field_by_segment(&a, "m0/h/x-request-id/0");
    assert!(
        matches!(counter.class, FieldClass::Counter { step_min: 1, .. }),
        "{:?}",
        counter.class
    );
    // 404: path reflected in the body and the content length follows it.
    let refl = a
        .fields
        .iter()
        .find(|f| {
            f.probe == "get-missing"
                && matches!(f.class, FieldClass::Client { .. })
                && f.segment.contains("/b")
        })
        .unwrap_or_else(|| panic!("{:#?}", a.fields));
    assert_eq!(
        refl.class,
        FieldClass::Client {
            source: "placeholder:rand.alnum:10#p@0".into(),
            transform: Transform::Identity,
            confirmed: true
        }
    );
    // The host name in the 404 body is constant but bound to target.host.
    assert!(a.fields.iter().any(|f| f.probe == "get-missing"
        && matches!(&f.class, FieldClass::Client { source, confirmed: false, .. } if source == "target.host")));
    // Server header is a literal.
    let root = a.probe("get-root").unwrap();
    let server = root.responses[0].messages[0]
        .head
        .iter()
        .find(|s| s.key == "m0/h/server/0")
        .unwrap();
    assert!(server.is_constant());
    assert_eq!(
        root.responses[0].messages[0].header_order[0],
        crate::util::ByteString::from("Date")
    );
    assert!(a.verdict.by_class.contains_key("random"));
}

#[test]
fn variable_length_is_length_derived() {
    let mut caps = Captures::default();
    caps.meta
        .push(meta("a", "A", ConditionKind::Immediate, &[]));
    for i in 0..4u64 {
        let reflected = "x".repeat(usize::try_from(i).unwrap() + 3);
        let body = format!("you asked for {reflected}\n");
        let resp = format!(
            "HTTP/1.1 404 Not Found\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let req = format!("GET /{reflected}");
        caps.runs.push(run(
            0,
            i,
            "p",
            T0 + i64::try_from(i).unwrap(),
            &one(&req, resp),
            &[],
        ));
    }
    let a = analyze(&caps, &AnalyzeOptions::default()).unwrap();
    let cl = field_by_segment(&a, "m0/h/content-length/0");
    assert_eq!(
        cl.class,
        FieldClass::Length {
            of: "body".into(),
            base: 10
        }
    );
}

#[test]
fn per_instance_value_is_unclassified_until_explained() {
    let mut caps = Captures::default();
    caps.meta.push(meta(
        "a",
        "A",
        ConditionKind::Immediate,
        &[("hostname", "h1")],
    ));
    caps.meta.push(meta(
        "b",
        "B",
        ConditionKind::PersonaVariant,
        &[("hostname", "h2")],
    ));
    for (cap, id) in [(0usize, "9f8e7d6c"), (1, "1a2b3c4d")] {
        for i in 0..3u64 {
            let resp = format!("HTTP/1.1 200 OK\r\nX-Install: {id}\r\n\r\n");
            caps.runs
                .push(run(cap, i, "p", T0, &one("GET /", resp), &[]));
        }
    }
    let a = analyze(&caps, &AnalyzeOptions::default()).unwrap();
    assert!(!a.verdict.ok);
    assert_eq!(a.verdict.unclassified, 1);
    let issue = &a.issues[0];
    assert_eq!(issue.kind, IssueKind::UnclassifiedField);
    assert!(issue.hint.contains("persona fact"), "{}", issue.hint);
    let opts = AnalyzeOptions {
        explanations: vec![super::model::Explanation {
            probe: "p".into(),
            step: None,
            segment: Some("m0/h/x-install/*".into()),
            kind: None,
            class: Some("random-per-instance".into()),
            note: "install id generated at setup".into(),
        }],
        ..AnalyzeOptions::default()
    };
    let a = analyze(&caps, &opts).unwrap();
    assert!(a.verdict.ok);
    assert_eq!(a.verdict.explained, 1);
    assert!(matches!(a.fields[0].class, FieldClass::Explained { .. }));
}

#[test]
fn state_echo_across_steps() {
    let mut caps = Captures::default();
    caps.meta
        .push(meta("a", "A", ConditionKind::Immediate, &[]));
    for i in 0..4u64 {
        let tok = hex32(i);
        let ex = vec![
            (
                b"LOGIN\r\n".to_vec(),
                format!("TOKEN {tok}\r\n").into_bytes(),
            ),
            (
                b"WHO\r\n".to_vec(),
                format!("YOU ARE {tok}\r\n").into_bytes(),
            ),
        ];
        caps.runs.push(run(0, i, "p", T0, &ex, &[]));
    }
    let a = analyze(&caps, &AnalyzeOptions::default()).unwrap();
    assert!(a.verdict.ok, "{:#?}", a.issues);
    let echo = a.fields.iter().find(|f| f.step == 3).unwrap();
    assert_eq!(
        echo.class,
        FieldClass::State {
            source: StateSource::Echo {
                field: "p/1/m0/b0/0".into()
            }
        }
    );
}

/// The `i`-th permutation (factorial number system) of `items`.
fn nth_permutation<T: Clone>(items: &[T], mut i: usize) -> Vec<T> {
    let mut left = items.to_vec();
    let mut out = Vec::new();
    while !left.is_empty() {
        let f: usize = (1..left.len()).product();
        out.push(left.remove(i / f));
        i %= f;
    }
    out
}

#[test]
fn structural_variance_is_an_issue_and_header_order_variance_is_modelled_up_to_the_cap() {
    // Two header sequences: modelled on the message (no issue); structure variance: an issue.
    let mut caps = Captures::default();
    caps.meta
        .push(meta("a", "A", ConditionKind::Immediate, &[]));
    let r1 = "HTTP/1.1 200 OK\r\nA: 1\r\nB: 2\r\n\r\n".to_owned();
    let r2 = "HTTP/1.1 200 OK\r\nB: 2\r\nA: 1\r\n\r\n".to_owned();
    caps.runs.push(run(0, 0, "p", T0, &one("x", r1), &[]));
    caps.runs.push(run(0, 1, "p", T0, &one("x", r2), &[]));
    caps.runs.push(run(
        0,
        2,
        "q",
        T0,
        &one("x", "HTTP/1.1 200 OK\r\n\r\n".into()),
        &[],
    ));
    caps.runs
        .push(run(0, 3, "q", T0, &one("x", "garbage\r\n".into()), &[]));
    let a = analyze(&caps, &AnalyzeOptions::default()).unwrap();
    let kinds: Vec<IssueKind> = a.issues.iter().map(|i| i.kind).collect();
    assert!(!kinds.contains(&IssueKind::HeaderOrder), "{kinds:?}");
    assert!(kinds.contains(&IssueKind::Structure), "{kinds:?}");
    assert!(a.issues.iter().all(|i| i.probe != "p"), "{:#?}", a.issues);
    assert!(!a.verdict.ok);
    let names = |v: &[&str]| -> Vec<crate::util::ByteString> {
        v.iter()
            .map(|&n| crate::util::ByteString::from(n))
            .collect()
    };
    let m = &a.probe("p").unwrap().responses[0].messages[0];
    assert_eq!(m.header_order, names(&["A", "B"]));
    assert_eq!(
        m.header_orders,
        vec![names(&["A", "B"]), names(&["B", "A"])]
    );
    assert_eq!(
        m.header_sequences(),
        vec![names(&["A", "B"]).as_slice(), names(&["B", "A"]).as_slice()]
    );

    // One sequence more than the cap: the order variance is an issue again.
    let shapes = MAX_SHAPES + 1;
    let mut caps = Captures::default();
    caps.meta
        .push(meta("a", "A", ConditionKind::Immediate, &[]));
    let headers = ["A: 1", "B: 2", "C: 3", "D: 4"];
    for i in 0..shapes {
        let resp = format!(
            "HTTP/1.1 200 OK\r\n{}\r\n\r\n",
            nth_permutation(&headers, i).join("\r\n")
        );
        caps.runs
            .push(run(0, i as u64, "p", T0, &one("x", resp), &[]));
    }
    let a = analyze(&caps, &AnalyzeOptions::default()).unwrap();
    let order: Vec<&Issue> = a
        .issues
        .iter()
        .filter(|i| i.kind == IssueKind::HeaderOrder)
        .collect();
    assert_eq!(order.len(), 1, "{:#?}", a.issues);
    assert_eq!(order[0].probe, "p");
    assert_eq!(order[0].segment.as_deref(), Some("m0/headers"));
    assert!(
        order[0]
            .reason
            .contains(&format!("{shapes} different header sequences")),
        "{}",
        order[0].reason
    );
    assert!(!a.verdict.ok);
}

#[test]
fn time_shift_and_enumerated() {
    let mut caps = Captures::default();
    caps.meta
        .push(meta("a", "A", ConditionKind::Immediate, &[]));
    caps.meta
        .push(meta("later", "A", ConditionKind::TimeShift, &[]));
    let backends = ["be1", "be2", "be1", "be2", "be1", "be2"];
    for (i, be) in backends.iter().enumerate() {
        let cap = usize::from(i >= 3);
        let t = T0 + i64::try_from(cap).unwrap() * 7_200_000 + i64::try_from(i).unwrap() * 500;
        let resp = format!("220 {} ESMTP ready {be}\r\n", http_date(t));
        caps.runs
            .push(run(cap, i as u64, "banner", t, &one("", resp), &[]));
    }
    let a = analyze(&caps, &AnalyzeOptions::default()).unwrap();
    assert!(a.verdict.ok, "{:#?}", a.issues);
    assert!(
        a.fields
            .iter()
            .any(|f| matches!(f.class, FieldClass::Time { .. })),
        "{:#?}",
        a.fields
    );
    assert!(
        a.fields
            .iter()
            .any(|f| matches!(&f.class, FieldClass::Enumerated { values } if values.len() == 2)),
        "{:#?}",
        a.fields
    );
}

#[test]
fn unix_epoch_and_uptime() {
    let mut caps = Captures::default();
    caps.meta
        .push(meta("a", "A", ConditionKind::Immediate, &[]));
    for i in 0..5i64 {
        let t = T0 + i * 1500;
        let resp = format!("now={} up={}\n", t / 1000, 5000 + (t - T0) / 10);
        caps.runs
            .push(run(0, i as u64, "p", t, &one("", resp), &[]));
    }
    let a = analyze(&caps, &AnalyzeOptions::default()).unwrap();
    assert!(
        a.fields
            .iter()
            .any(|f| matches!(&f.class, FieldClass::Epoch { unit, .. } if unit == "s")),
        "{:#?}",
        a.fields
    );
    assert!(
        a.fields.iter().any(
            |f| matches!(&f.class, FieldClass::Elapsed { per_second, .. } if *per_second == 100.0)
        ),
        "{:#?}",
        a.fields
    );
}

#[test]
fn constant_date_close_to_capture_time_is_time() {
    let mut caps = Captures::default();
    caps.meta
        .push(meta("a", "A", ConditionKind::Immediate, &[]));
    for i in 0..5u64 {
        let t = T0 + i64::try_from(i).unwrap() * 100; // all in the same second
        let resp = format!(
            "HTTP/1.1 200 OK\r\nDate: {}\r\nLast-Modified: {}\r\nContent-Length: 0\r\n\r\n",
            http_date(T0),
            http_date(T0 - 30 * 86_400_000)
        );
        caps.runs
            .push(run(0, i, "p", t, &one("GET / HTTP/1.1\r\n\r\n", resp), &[]));
    }
    let a = analyze(&caps, &AnalyzeOptions::default()).unwrap();
    assert!(a.verdict.ok, "{:#?}", a.issues);
    match &field_by_segment(&a, "m0/h/date/0").class {
        FieldClass::Time { style, .. } => assert_eq!(style.format, DateFormat::Imf),
        c => panic!("{c:?}"),
    }
    assert!(a.fields.iter().all(|f| f.segment != "m0/h/last-modified/0"));
}

mod hostile {
    use super::*;
    use crate::differ::{DiffOptions, diff};
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// Arbitrary responses (reference and candidate) never panic analysis or diff.
        #[test]
        fn analysis_and_diff_never_panic(
            refs in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..300), 1..5),
            cands in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..300), 1..3),
            http in any::<bool>(),
        ) {
            let wrap = |b: &Vec<u8>| -> Vec<u8> {
                if http {
                    let mut v = b"HTTP/1.1 200 OK\r\nX: ".to_vec();
                    v.extend_from_slice(b);
                    v
                } else {
                    b.clone()
                }
            };
            let mut caps = Captures::default();
            caps.meta.push(meta("a", "A", ConditionKind::Immediate, &[("hostname", "web-a01")]));
            for (i, r) in refs.iter().enumerate() {
                let seq = u64::try_from(i).unwrap();
                caps.runs.push(run(0, seq, "p", T0 + i64::try_from(i).unwrap() * 777, &[(b"GET / HTTP/1.1\r\n\r\n".to_vec(), wrap(r))], &[]));
            }
            let Ok(a) = analyze(&caps, &AnalyzeOptions::default()) else { return Ok(()) };
            let mut cand = Captures::default();
            cand.meta.push(meta("c", "C", ConditionKind::Immediate, &[("hostname", "web-c03")]));
            for (i, r) in cands.iter().enumerate() {
                let seq = u64::try_from(i).unwrap();
                cand.runs.push(run(0, seq, "p", T0 + 5_000 + i64::try_from(i).unwrap() * 500, &[(b"GET / HTTP/1.1\r\n\r\n".to_vec(), wrap(r))], &[]));
            }
            let d = diff(&a, &cand, &DiffOptions::default());
            prop_assert_eq!(d.probes.len(), a.probes.len());
            let _ = crate::report::diff_markdown(&d);
            let _ = crate::report::analysis_markdown(&a);
        }
    }
}
