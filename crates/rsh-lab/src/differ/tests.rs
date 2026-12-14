//! Differ tests on synthetic captures (same reference as the analysis tests).

use super::*;
use crate::analysis::tests::{T0, hex32, http_date, meta, one, reference, run};
use crate::analysis::{AnalyzeOptions, analyze};
use crate::capture::model::{ConditionKind, OutcomeKind, Party};
use crate::capture::view::RunView;

/// How a candidate deviates from the reference behaviour.
#[derive(Clone, Copy, Default)]
struct Faults {
    lower_served_by: bool,
    upper_cookie: bool,
    rfc850_date: bool,
    wrong_length: bool,
    reset: bool,
    fixed_cookie: bool,
    slow: bool,
    extra_header: bool,
    hour_late: bool,
}

fn candidate(faults: Faults) -> Captures {
    let mut caps = Captures::default();
    caps.meta.push(meta(
        "cand",
        "C",
        ConditionKind::Immediate,
        &[("hostname", "web-c03")],
    ));
    let mut counter = 52_000u64;
    for i in 0..5u64 {
        let t = T0 + 86_400_000 + i64::try_from(i).unwrap() * 2_000;
        counter += 3;
        let seq = 500 + i;
        let mut cookie = hex32(seq * 13 + 5);
        if faults.upper_cookie {
            cookie = cookie.to_ascii_uppercase();
        }
        if faults.fixed_cookie {
            cookie = hex32(1);
        }
        let date = if faults.rfc850_date {
            "Monday, 14-Dec-26 18:39:00 GMT".to_owned()
        } else if faults.hour_late {
            http_date(t - 3_600_000)
        } else {
            http_date(t)
        };
        let served = if faults.lower_served_by {
            "x-served-by"
        } else {
            "X-Served-By"
        };
        let extra = if faults.extra_header {
            "X-Powered-By: rust\r\n"
        } else {
            ""
        };
        let cl = if faults.wrong_length { 9 } else { 7 };
        let resp = format!(
            "HTTP/1.1 200 OK\r\nDate: {date}\r\nServer: demo/1.0\r\nSet-Cookie: SID={cookie}; Path=/\r\n{served}: web-c03\r\nX-Request-Id: {counter}\r\n{extra}Content-Length: {cl}\r\n\r\nhello\r\n"
        );
        let mut r = run(
            0,
            seq,
            "get-root",
            t,
            &one("GET / HTTP/1.1\r\n\r\n", resp),
            &[],
        );
        if faults.reset {
            r.run.outcome.kind = OutcomeKind::Rst;
            r.run.outcome.by = Party::Server;
        }
        set_response_us(&mut r, if faults.slow { 30_000 + i } else { 100 + i * 2 });
        caps.runs.push(r);
        let path = format!("q{}z{}", i * 7, hex32(seq).get(..5).unwrap());
        let body = format!("<p>no /{path} here on www.example.test</p>\n");
        let resp404 = format!(
            "HTTP/1.1 404 Not Found\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let req = format!("GET /{path} HTTP/1.1\r\n\r\n");
        let mut r = run(
            0,
            seq + 1000,
            "get-missing",
            t + 10,
            &one(&req, resp404),
            &[("rand.alnum:10#p", &path)],
        );
        set_response_us(&mut r, 1_101 + i * 2);
        caps.runs.push(r);
    }
    caps
}

/// Response times drawn from the reference range (the reference uses `100 + seq` µs).
fn set_response_us(r: &mut RunView, us: u64) {
    for s in &mut r.run.steps {
        if s.response_us.is_some() {
            s.response_us = Some(us);
        }
    }
}

fn model() -> Analysis {
    let a = analyze(&reference(), &AnalyzeOptions::default()).unwrap();
    assert!(a.verdict.ok, "{:#?}", a.issues);
    a
}

fn findings_of(r: &DiffReport, probe: &str, check: Check) -> Vec<Finding> {
    r.probes
        .iter()
        .find(|p| p.probe == probe)
        .unwrap()
        .findings
        .iter()
        .filter(|f| f.check == check)
        .cloned()
        .collect()
}

#[test]
fn faithful_candidate_passes() {
    let r = diff(
        &model(),
        &candidate(Faults::default()),
        &DiffOptions::default(),
    );
    for p in &r.probes {
        assert!(p.passed, "{}: {:#?}", p.probe, p.findings);
    }
    assert_eq!(r.byte_parity.ratio, 1.0);
    assert_eq!(r.timing_passed, Some(true), "{:#?}", r.timing);
}

#[test]
fn header_casing_is_reported_once() {
    let r = diff(
        &model(),
        &candidate(Faults {
            lower_served_by: true,
            ..Faults::default()
        }),
        &DiffOptions::default(),
    );
    let names = findings_of(&r, "get-root", Check::HeaderNames);
    assert_eq!(names.len(), 5, "{names:#?}");
    let f = names.first().unwrap();
    assert!(f.message.contains("casing"), "{f:?}");
    assert_eq!(f.expected.as_deref(), Some("X-Served-By"));
    assert_eq!(f.actual.as_deref(), Some("x-served-by"));
    assert!(findings_of(&r, "get-root", Check::HeaderValues).is_empty());
    assert!(
        r.probes
            .iter()
            .find(|p| p.probe == "get-missing")
            .unwrap()
            .passed
    );
    assert_eq!(r.byte_parity.passed, 1);
}

#[test]
fn random_alphabet_and_reuse_are_reported() {
    let r = diff(
        &model(),
        &candidate(Faults {
            upper_cookie: true,
            ..Faults::default()
        }),
        &DiffOptions::default(),
    );
    let v = findings_of(&r, "get-root", Check::HeaderValues);
    assert!(!v.is_empty());
    assert!(
        v.iter()
            .all(|f| f.segment.as_deref() == Some("m0/h/set-cookie/0")),
        "{v:#?}"
    );
    let r = diff(
        &model(),
        &candidate(Faults {
            fixed_cookie: true,
            ..Faults::default()
        }),
        &DiffOptions::default(),
    );
    let v = findings_of(&r, "get-root", Check::Variables);
    assert_eq!(v.len(), 1, "{v:#?}");
    assert!(v.first().unwrap().message.contains("repeats"));
}

#[test]
fn date_format_and_offset_are_checked() {
    let r = diff(
        &model(),
        &candidate(Faults {
            rfc850_date: true,
            ..Faults::default()
        }),
        &DiffOptions::default(),
    );
    let v = findings_of(&r, "get-root", Check::HeaderValues);
    assert_eq!(v.len(), 5, "{v:#?}");
    assert!(
        v.iter()
            .all(|f| f.segment.as_deref() == Some("m0/h/date/0"))
    );
    let r = diff(
        &model(),
        &candidate(Faults {
            hour_late: true,
            ..Faults::default()
        }),
        &DiffOptions::default(),
    );
    let v = findings_of(&r, "get-root", Check::HeaderValues);
    assert_eq!(v.len(), 5, "{v:#?}");
    assert!(v.first().unwrap().message.contains("time offset"), "{v:#?}");
}

#[test]
fn length_outcome_extra_header_and_timing() {
    let r = diff(
        &model(),
        &candidate(Faults {
            wrong_length: true,
            reset: true,
            extra_header: true,
            slow: true,
            ..Faults::default()
        }),
        &DiffOptions::default(),
    );
    let outcome = findings_of(&r, "get-root", Check::Outcome);
    assert_eq!(outcome.len(), 5);
    assert!(
        outcome
            .first()
            .unwrap()
            .actual
            .as_deref()
            .unwrap()
            .starts_with("rst")
    );
    let names = findings_of(&r, "get-root", Check::HeaderNames);
    assert!(
        names
            .iter()
            .any(|f| f.message.contains("unexpected header x-powered-by"))
    );
    // Content-Length 9 for a 7-byte body: the framing parser sees an incomplete message.
    let framing = findings_of(&r, "get-root", Check::Framing);
    assert!(!framing.is_empty(), "{:#?}", r.probes);
    let timing: Vec<&TimingClass> = r.timing.iter().filter(|t| t.class == "get-root").collect();
    assert_eq!(
        timing.first().unwrap().passed,
        Some(false),
        "{:#?}",
        r.timing
    );
    assert_eq!(r.timing_passed, Some(false));
    let missing = r.timing.iter().find(|t| t.class == "get-missing").unwrap();
    assert_eq!(missing.passed, Some(true));
}

#[test]
fn missing_probe_is_reported() {
    let mut c = candidate(Faults::default());
    c.runs.retain(|r| r.run.probe != "get-missing");
    let r = diff(&model(), &c, &DiffOptions::default());
    let p = r.probes.iter().find(|p| p.probe == "get-missing").unwrap();
    assert!(!p.passed);
    assert_eq!(p.runs, 0);
    let t = r.timing.iter().find(|t| t.class == "get-missing").unwrap();
    assert_eq!(t.passed, None);
}

#[test]
fn report_roundtrips_as_json() {
    let r = diff(
        &model(),
        &candidate(Faults::default()),
        &DiffOptions::default(),
    );
    let j = serde_json::to_string(&r).unwrap();
    let back: DiffReport = serde_json::from_str(&j).unwrap();
    assert_eq!(back, r);
    assert_eq!(back.schema, DIFF_SCHEMA);
}
