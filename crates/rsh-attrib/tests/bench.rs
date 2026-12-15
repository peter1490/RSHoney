//! Benchmark-style test: several thousand generated rules load fast, every unit is behind the
//! literal prefilter, and observations are attributed quickly and correctly.
//!
//! Thresholds are generous (debug build, shared machine); the printed figures are the
//! interesting part (`cargo test --release --test bench -- --nocapture`).

mod common;

use std::fmt::Write as _;
use std::time::{Duration, Instant};

use common::*;
use rsh_attrib::*;

const RULES: usize = 5_000;

fn vuln(i: usize) -> String {
    format!("CVE-2098-{:05}", 10_000 + i)
}

fn generated_rules() -> String {
    let mut y = String::from("version: 1\nsignatures:\n");
    for i in 0..RULES {
        let v = vuln(i);
        let body = match i % 5 {
            0 => format!(
                "    when: {{field: http.path, transforms: [url_decode_all, lowercase, normalize_path], prefix: /gen-{i}/admin}}\n    yields: {{vulns: [{v}], stage: check, confidence: 0.7}}\n"
            ),
            1 => format!(
                "    when:\n      all:\n        - {{field: http.header.x-gen-{i}, exists: true}}\n        - {{field: http.header.user-agent, case_insensitive: true, contains: genagent-{i}/}}\n    yields: {{vulns: [{v}], stage: trigger, confidence: 0.8}}\n"
            ),
            2 => format!(
                "    when: {{field: http.query, transforms: [url_decode_all, lowercase], regex: 'gen{i}=[0-9a-f]{{8}}(&|$)'}}\n    yields: {{vulns: [{v}], stage: trigger, techniques: [T1190], confidence: 0.8}}\n"
            ),
            3 => format!(
                "    when:\n      all:\n        - {{field: http.method, equals: POST}}\n        - {{field: http.body, contains: genbody-{i}-marker}}\n    yields: {{vulns: [{v}], stage: payload_delivery, confidence: 0.9}}\n"
            ),
            _ => format!(
                "    sequence:\n      ordered: true\n      within_ms: 60000\n      steps:\n        - {{when: {{field: http.path, equals: /seq-{i}/a}}}}\n        - {{when: {{field: http.path, equals: /seq-{i}/b}}}}\n    yields: {{vulns: [{v}], stage: execution, confidence: 0.9}}\n"
            ),
        };
        let _ = write!(y, "  - id: gen-{i}\n{body}");
    }
    y
}

fn background(n: usize) -> Observation {
    let target = format!(
        "/static/js/app.{n}.js?v={n}&lang=en&gen{}=nothex!&q=genagent",
        n % 97
    );
    let obs = http(
        if n.is_multiple_of(3) { "POST" } else { "GET" },
        target.as_bytes(),
    );
    let obs = with_header(obs, "Host", b"decoy.example");
    let obs = with_header(
        obs,
        "User-Agent",
        b"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko)",
    );
    let obs = with_header(obs, "Accept", b"*/*");
    with_body(
        obs,
        format!("form=1&genbody-{n}=marker&x=%2e%2e").as_bytes(),
    )
}

#[test]
fn thousands_of_rules() {
    let yaml = generated_rules();
    let t0 = Instant::now();
    let mut lib = Library::new();
    let summary = lib
        .add_yaml("generated.yaml", &yaml, &Limits::default())
        .unwrap();
    let loaded = t0.elapsed();
    assert_eq!(summary.signatures, RULES);
    let t1 = Instant::now();
    let a = Attributor::new(lib, TemplateIndex::default(), AttributorConfig::default()).unwrap();
    let compiled = t1.elapsed();
    let stats = a.stats();
    eprintln!(
        "{RULES} rules ({} KiB): parse+validate {loaded:?}, compile {compiled:?}, {:?}",
        yaml.len() / 1024,
        stats.matcher
    );
    assert_eq!(
        stats.matcher.unfiltered_units, 0,
        "every generated unit has a literal"
    );
    assert!(
        loaded + compiled < Duration::from_secs(60),
        "load {loaded:?} + compile {compiled:?}"
    );

    // Background traffic: nothing matches.
    let n_obs = 2_000;
    let t2 = Instant::now();
    let mut hits = 0;
    for n in 0..n_obs {
        hits += a.attribute(&background(n)).findings.len();
    }
    let per = t2.elapsed() / n_obs as u32;
    eprintln!("background: {per:?} per observation");
    assert_eq!(hits, 0);
    assert!(per < Duration::from_millis(20), "{per:?} per observation");

    // Each family hits exactly its own rule, obfuscated where transforms allow it.
    let r = a.attribute(&http("GET", b"/GEN-1235/%2561dmin/./x"));
    assert_eq!(r.vulns, vec![vuln(1235)]);
    let r = a.attribute(&with_header(
        with_header(http("GET", b"/"), "X-Gen-4001", b""),
        "User-Agent",
        b"GenAgent-4001/1.0",
    ));
    assert_eq!(r.vulns, vec![vuln(4001)]);
    let r = a.attribute(&http("GET", b"/q?a=1&GEN2222%3Ddeadbeef"));
    assert_eq!(r.vulns, vec![vuln(2222)]);
    assert!(
        a.attribute(&http("GET", b"/q?gen2222=deadbeefa"))
            .vulns
            .is_empty()
    );
    let r = a.attribute(&with_body(http("POST", b"/u"), b"..genbody-3333-marker.."));
    assert_eq!(r.vulns, vec![vuln(3333)]);
    assert!(
        a.attribute(&with_body(http("GET", b"/u"), b"genbody-3333-marker"))
            .vulns
            .is_empty()
    );
    let mut s = a.new_session();
    a.attribute_in_session(&at(http("GET", b"/seq-4444/a"), 1_000), &mut s);
    let r = a.attribute_in_session(&at(http("GET", b"/seq-4444/b"), 2_000), &mut s);
    assert_eq!(r.vulns, vec![vuln(4444)]);

    // Worst case: a 64 KiB body full of near-literals, every header present.
    let mut body = Vec::with_capacity(64 * 1024);
    let mut n = 0;
    while body.len() < 64 * 1024 - 32 {
        body.extend_from_slice(format!("genbody-{n}-marke ").as_bytes());
        n += 1;
    }
    let mut obs = with_body(http("POST", b"/gen-1/admi"), &body);
    for i in 0..64 {
        obs = with_header(obs, &format!("X-Gen-{i}"), b"genagent-");
    }
    let t3 = Instant::now();
    let r = a.attribute(&obs);
    let worst = t3.elapsed();
    eprintln!("64 KiB near-miss body: {worst:?}");
    assert!(r.findings.is_empty());
    assert!(worst < Duration::from_secs(2), "{worst:?}");
}
