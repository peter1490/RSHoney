//! Multi-step signatures: ordered and unordered, windows, stateful and stateless use.

mod common;

use common::*;
use rsh_attrib::*;

const CHAIN: &str = "illustrative-examplegate-upload-chain";

fn upload(ts: u64) -> Observation {
    at(
        with_body(
            http("POST", b"/eg-api/upload"),
            b"--b\r\nContent-Disposition: form-data; name=f; filename=x.php\r\n\r\n<?php echo 1; ?>",
        ),
        ts,
    )
}

fn invoke(ts: u64) -> Observation {
    at(http("GET", b"/eg-uploads/x.php?c=id"), ts)
}

#[test]
fn ordered_sequence_in_session() {
    let a = fixture_attributor();
    let mut s = a.new_session();
    assert!(!matched(
        &a.attribute_in_session(&upload(1_000), &mut s),
        CHAIN
    ));
    assert!(!matched(
        &a.attribute_in_session(&at(http("GET", b"/unrelated"), 2_000), &mut s),
        CHAIN
    ));
    let r = a.attribute_in_session(&invoke(3_000), &mut s);
    assert!(matched(&r, CHAIN));
    let c = r.contributions.iter().find(|c| c.id == CHAIN).unwrap();
    assert_eq!(
        c.sequence,
        vec![
            StepEvidence {
                step: "upload".into(),
                observation_index: 0,
                ts_ms: 1_000
            },
            StepEvidence {
                step: "invoke".into(),
                observation_index: 2,
                ts_ms: 3_000
            },
        ]
    );
    assert_eq!(r.vulns, vec!["CVE-2099-0003".to_owned()]);
    assert_eq!(r.stage, Some(Stage::Execution));
    assert_eq!(r.session_furthest_stage, Some(Stage::Execution));
    assert_eq!(s.observations(), 3);
    let t = &s.stages().transitions;
    assert_eq!(t.last().map(|x| x.to), Some(Stage::Execution));
    assert_eq!(t.last().map(|x| x.observation_index), Some(2));
    assert!(
        t.last()
            .unwrap()
            .evidence
            .iter()
            .any(|e| e == &format!("signature:{CHAIN}"))
    );
}

#[test]
fn wrong_order_does_not_match() {
    let a = fixture_attributor();
    let mut s = a.new_session();
    assert!(!matched(
        &a.attribute_in_session(&invoke(1_000), &mut s),
        CHAIN
    ));
    assert!(!matched(
        &a.attribute_in_session(&upload(2_000), &mut s),
        CHAIN
    ));
    // A later invocation completes it.
    assert!(matched(
        &a.attribute_in_session(&invoke(3_000), &mut s),
        CHAIN
    ));
}

#[test]
fn window_is_enforced() {
    let a = fixture_attributor();
    let mut s = a.new_session();
    a.attribute_in_session(&upload(0), &mut s);
    assert!(!matched(
        &a.attribute_in_session(&invoke(600_001), &mut s),
        CHAIN
    ));
    let mut s = a.new_session();
    a.attribute_in_session(&upload(0), &mut s);
    assert!(matched(
        &a.attribute_in_session(&invoke(600_000), &mut s),
        CHAIN
    ));
}

#[test]
fn stateless_with_prior_observations() {
    let a = fixture_attributor();
    let mut obs = invoke(5_000);
    assert!(!matched(&a.attribute(&obs), CHAIN));
    obs.prior = vec![upload(1_000), at(http("GET", b"/x"), 2_000)];
    let r = a.attribute(&obs);
    assert!(matched(&r, CHAIN));
    assert_eq!(r.session_furthest_stage, None);
}

#[test]
fn prior_list_is_bounded() {
    let a = Attributor::new(
        fixture_library(),
        TemplateIndex::default(),
        AttributorConfig {
            limits: Limits {
                max_prior_observations: 2,
                ..Limits::default()
            },
            ..AttributorConfig::default()
        },
    )
    .unwrap();
    let mut obs = invoke(10_000);
    obs.prior = vec![
        upload(1_000),
        at(http("GET", b"/a"), 2_000),
        at(http("GET", b"/b"), 3_000),
    ];
    let r = a.attribute(&obs);
    assert!(
        !matched(&r, CHAIN),
        "the upload fell outside the prior limit"
    );
    assert!(
        r.notes
            .iter()
            .any(|n| n.contains("1 older prior observations ignored"))
    );
}

const UNORDERED: &str = r#"
version: 1
signatures:
  - id: pair
    sequence:
      ordered: false
      within_ms: 10000
      steps:
        - id: a
          when: {field: http.path, prefix: /pair}
        - id: b
          when: {field: http.header.x-pair, exists: true}
    yields: {vulns: [CVE-2099-0101], stage: trigger, confidence: 0.7}
"#;

#[test]
fn unordered_sequence() {
    let a = attributor_from(UNORDERED);
    // b then a.
    let mut s = a.new_session();
    a.attribute_in_session(
        &at(with_header(http("GET", b"/x"), "X-Pair", b"1"), 0),
        &mut s,
    );
    assert!(matched(
        &a.attribute_in_session(&at(http("GET", b"/pair"), 5_000), &mut s),
        "pair"
    ));
    // One observation matching both steps is not a sequence.
    let mut s = a.new_session();
    let both = at(with_header(http("GET", b"/pair"), "X-Pair", b"1"), 0);
    assert!(!matched(&a.attribute_in_session(&both, &mut s), "pair"));
    // ... but a second one completes it.
    assert!(matched(
        &a.attribute_in_session(&at(http("GET", b"/pair2"), 1), &mut s),
        "pair"
    ));
    // Outside the window.
    let mut s = a.new_session();
    a.attribute_in_session(&at(http("GET", b"/pair"), 0), &mut s);
    let late = at(with_header(http("GET", b"/x"), "X-Pair", b"1"), 20_000);
    assert!(!matched(&a.attribute_in_session(&late, &mut s), "pair"));
}

#[test]
fn session_progress_resets_with_another_attributor() {
    let a = fixture_attributor();
    let b = fixture_attributor();
    let mut s = a.new_session();
    a.attribute_in_session(&upload(0), &mut s);
    // Rule indexes of `b` are not those of `a`: progress is dropped, not misapplied.
    assert!(!matched(&b.attribute_in_session(&invoke(1), &mut s), CHAIN));
    assert_eq!(s.observations(), 2);
}

#[test]
fn session_rule_progress_is_bounded() {
    // 40 two-step sequences, a session allowed to track only 8.
    let mut yaml = String::from("version: 1\nsignatures:\n");
    for i in 0..40 {
        yaml.push_str(&format!(
            "  - id: s{i}\n    sequence:\n      steps:\n        - when: {{field: http.path, equals: /s{i}/1}}\n        - when: {{field: http.path, equals: /s{i}/2}}\n    yields: {{stage: check, confidence: 0.5}}\n"
        ));
    }
    let mut lib = Library::new();
    let limits = Limits {
        max_session_sequence_rules: 8,
        ..Limits::default()
    };
    lib.add_yaml("many.yaml", &yaml, &limits).unwrap();
    let a = Attributor::new(
        lib,
        TemplateIndex::default(),
        AttributorConfig {
            limits,
            ..AttributorConfig::default()
        },
    )
    .unwrap();
    let mut s = a.new_session();
    for i in 0..40u64 {
        a.attribute_in_session(&at(http("GET", format!("/s{i}/1").as_bytes()), i), &mut s);
    }
    // The most recent ones are still tracked; the oldest were evicted.
    assert!(matched(
        &a.attribute_in_session(&at(http("GET", b"/s39/2"), 100), &mut s),
        "s39"
    ));
    assert!(!matched(
        &a.attribute_in_session(&at(http("GET", b"/s0/2"), 101), &mut s),
        "s0"
    ));
}
