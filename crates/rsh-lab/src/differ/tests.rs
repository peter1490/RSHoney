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
fn reference_samples_of_probes_the_candidate_did_not_run_are_not_compared() {
    let an = model();
    let mut c = candidate(Faults::default());
    c.runs.retain(|r| r.run.probe != "get-missing");
    let r = diff(&an, &c, &DiffOptions::default());
    // `get-missing` is a class of its own: listed with the reference's samples, not tested.
    let missing = r.timing.iter().find(|t| t.class == "get-missing").unwrap();
    assert_eq!(missing.candidate_n, 0);
    assert_eq!(missing.passed, None);
    let root = r.timing.iter().find(|t| t.class == "get-root").unwrap();
    let ref_n: usize = an
        .probes
        .iter()
        .filter(|p| p.probe == "get-root")
        .flat_map(|p| p.responses.iter().map(|x| x.response_us.len()))
        .sum();
    assert_eq!(root.reference_n, ref_n);
    // The missing probe fails the byte comparison instead.
    let missing = r.probes.iter().find(|p| p.probe == "get-missing").unwrap();
    assert!(!missing.passed);
    // In a class shared with probes the candidate ran, the missing probe's samples are left out.
    let mut an = an;
    for p in &mut an.probes {
        p.route_class = "shared".into();
    }
    let r = diff(&an, &c, &DiffOptions::default());
    let shared = r.timing.iter().find(|t| t.class == "shared").unwrap();
    assert_eq!(shared.reference_n, ref_n);
    assert_eq!(shared.candidate_n, root.candidate_n);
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

fn spread(base: u64, n: usize) -> Vec<u64> {
    (0..n as u64).map(|i| base + i * 7).collect()
}

#[test]
fn timing_family_is_trimmed_by_sample_size() {
    let opts = DiffOptions::default();
    let mut r = BTreeMap::new();
    let mut c = BTreeMap::new();
    // 3 vs 3: smallest p 0.1, can never reach the class level — omnibus only.
    r.insert("small".to_owned(), spread(100, 3));
    c.insert("small".to_owned(), spread(10_000, 3));
    // 10 vs 10, same distribution: tested, passes.
    r.insert("same".to_owned(), spread(500, 10));
    c.insert("same".to_owned(), spread(500, 10));
    let (classes, passed, proc_) = timing_family(&r, &c, &opts);
    let proc_ = proc_.unwrap();
    assert_eq!(proc_.method, "holm");
    assert_eq!(proc_.classes_tested, 1);
    assert_eq!(proc_.classes_untested, 1);
    // One class plus the omnibus test.
    assert_eq!(proc_.family, 2);
    let small = classes.iter().find(|t| t.class == "small").unwrap();
    assert_eq!(small.passed, None);
    assert!(small.test.contains("not in the family"), "{}", small.test);
    let same = classes.iter().find(|t| t.class == "same").unwrap();
    assert_eq!(same.passed, Some(true));
    assert_eq!(same.test, "ks-exact");
    assert!(same.critical_d.is_some());
    // The 3-vs-3 stratum is fully separated, but alone it cannot carry the omnibus test
    // against an identical 10-vs-10 stratum.
    assert_eq!(passed, Some(true), "{proc_:#?}");
}

#[test]
fn timing_family_fails_a_shifted_class_and_a_diffuse_shift() {
    let opts = DiffOptions::default();
    // One clearly shifted 10-vs-10 class among identical ones fails alone.
    let mut r = BTreeMap::new();
    let mut c = BTreeMap::new();
    for i in 0..20u64 {
        r.insert(format!("k{i:02}"), spread(1000 + i, 10));
        c.insert(format!("k{i:02}"), spread(1000 + i, 10));
    }
    c.insert("k07".to_owned(), spread(5000, 10));
    let (classes, passed, _) = timing_family(&r, &c, &opts);
    assert_eq!(passed, Some(false));
    let k7 = classes.iter().find(|t| t.class == "k07").unwrap();
    assert_eq!(k7.passed, Some(false));
    assert!(k7.p_adjusted.unwrap() <= opts.timing_alpha);
    assert_eq!(
        classes.iter().filter(|t| t.passed == Some(false)).count(),
        1
    );
    // A small shift in every 5-vs-5 class: no class can fail alone, the omnibus test does.
    let mut r = BTreeMap::new();
    let mut c = BTreeMap::new();
    for i in 0..60u64 {
        r.insert(format!("s{i:02}"), vec![100, 110, 120, 130, 140]);
        c.insert(format!("s{i:02}"), vec![112, 122, 132, 142, 152]);
    }
    let (classes, passed, proc_) = timing_family(&r, &c, &opts);
    let proc_ = proc_.unwrap();
    assert_eq!(proc_.classes_tested, 0);
    assert!(classes.iter().all(|t| t.passed.is_none()));
    let om = proc_.omnibus.unwrap();
    assert!(!om.passed, "{om:#?}");
    assert!(om.superiority > 0.5);
    assert_eq!(passed, Some(false));
}

#[test]
fn timing_family_holds_its_level_on_identical_distributions() {
    // Many identically distributed classes drawn from one deterministic generator: the
    // family-wise procedure must not fail any of them.
    let opts = DiffOptions::default();
    let mut state = 0x2545_f491_4f6c_dd1du64;
    let mut draw = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        800 + state % 400
    };
    let mut r = BTreeMap::new();
    let mut c = BTreeMap::new();
    for i in 0..100 {
        r.insert(
            format!("c{i:03}"),
            (0..10).map(|_| draw()).collect::<Vec<_>>(),
        );
        c.insert(
            format!("c{i:03}"),
            (0..10).map(|_| draw()).collect::<Vec<_>>(),
        );
    }
    let (_, passed, proc_) = timing_family(&r, &c, &opts);
    let proc_ = proc_.unwrap();
    assert_eq!(proc_.family, 101);
    assert_eq!(passed, Some(true), "{:#?}", proc_.omnibus);
}

/// An embed page: one random id, written four times. `ids(run)` gives what each place holds.
fn embed(capture_id: &str, ids: impl Fn(u64) -> [String; 4]) -> Captures {
    let mut caps = Captures::default();
    caps.meta.push(meta(
        capture_id,
        "A",
        ConditionKind::Immediate,
        &[("hostname", "web-a01")],
    ));
    for i in 0..5u64 {
        let [a, b, c, d] = ids(i);
        let body = format!(
            "<blockquote id=\"e-{a}\"></blockquote><a href=\"#?s={b}\"></a>\
             <iframe data-s=\"{c}\" name=\"e-{d}\"></iframe>\n"
        );
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let mut r = run(
            0,
            i,
            "embed",
            T0 + i64::try_from(i).unwrap() * 2_000,
            &one("GET /embed HTTP/1.1\r\n\r\n", resp),
            &[],
        );
        set_response_us(&mut r, 100 + i * 2);
        caps.runs.push(r);
    }
    caps
}

#[test]
fn values_the_reference_writes_identically_must_be_identical() {
    let same = |seed: u64| {
        let v = hex32(seed)[..10].to_owned();
        [v.clone(), v.clone(), v.clone(), v]
    };
    let an = analyze(&embed("a", |i| same(i + 1)), &AnalyzeOptions::default()).unwrap();
    assert!(an.verdict.ok, "{:#?}", an.issues);
    let linked: Vec<_> = an.fields.iter().filter(|f| f.same_as.is_some()).collect();
    assert_eq!(linked.len(), 3, "{:#?}", an.fields);
    let faithful = diff(&an, &embed("c", |i| same(i + 100)), &DiffOptions::default());
    assert!(faithful.probes[0].passed, "{:#?}", faithful.probes[0]);
    // Every value of its class, fresh in every run, and the page is still wrong.
    let drawn_apart = embed("c", |i| {
        [0, 1, 2, 3].map(|k| hex32(i * 4 + k + 200)[..10].to_owned())
    });
    let r = diff(&an, &drawn_apart, &DiffOptions::default());
    let v = findings_of(&r, "embed", Check::Variables);
    assert!(
        !r.probes[0].passed && v.iter().filter(|f| f.run.is_some()).count() == 15,
        "{v:#?}"
    );
}
