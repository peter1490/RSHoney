//! Request bodies: parameters of multipart and JSON bodies, the body byte limit, and
//! organisation names that arrive escaped.

mod common;

use common::*;
use rsh_attrib::{FeatureConfig, FeatureExtractor, Limits, Observation};
use rsh_base::{CapturedCredential, CapturedSecret};

fn post(content_type: &str, body: &[u8]) -> Observation {
    with_body(
        with_header(http("POST", b"/x"), "Content-Type", content_type.as_bytes()),
        body,
    )
}

#[test]
fn signatures_see_json_and_multipart_parameters() {
    let a = attributor_from(
        "version: 1\nsignatures:\n\
         - id: json\n  when: {all: [{field: http.param.user.name, equals: admin}, {field: http.param.cmd, contains: whoami}]}\n  yields: {stage: check, confidence: 0.5}\n\
         - id: upload\n  when: {all: [{field: http.param.file.filename, suffix: .jsp}, {field: http.args, contains: marker-content}]}\n  yields: {stage: check, confidence: 0.5}\n",
    );
    let json = br#"{"user": {"name": "\u0061dmin"}, "cmd": "whoami"}"#;
    for media in ["application/json", "Application/VND.x+JSON; charset=utf-8"] {
        assert!(matched(&a.attribute(&post(media, json)), "json"), "{media}");
    }
    assert!(!matched(&a.attribute(&post("text/plain", json)), "json"));

    let form = b"--q7\r\nContent-Disposition: form-data; name=\"file\"; filename=\"x.jsp\"\r\n\r\nmarker-content\r\n--q7--\r\n";
    let obs = post("multipart/form-data; boundary=q7", form);
    assert!(matched(&a.attribute(&obs), "upload"));
    // Without a boundary there is nothing to split.
    let obs = post("multipart/form-data", form);
    assert!(!matched(&a.attribute(&obs), "upload"));
}

fn extractor() -> FeatureExtractor {
    FeatureExtractor::new(FeatureConfig {
        org_terms: vec!["Acme Widgets".into(), "Société".into()],
        org_domains: vec!["corp.example".into()],
        org_usernames: vec!["svc-backup".into()],
        ..FeatureConfig::default()
    })
    .unwrap()
}

fn names(x: &FeatureExtractor, obs: &Observation) -> u64 {
    let mut t = x.new_tracker();
    x.observe(&mut t, obs, None);
    x.features(&t).org_specific_names
}

#[test]
fn escaped_organisation_names_are_found() {
    let x = extractor();
    for target in [
        &b"/q?s=acme%20widgets"[..],
        b"/q?s=ACME+Widgets",
        b"/q?s=acme%2520widgets",
        b"/r?to=ops%40corp%2Eexample",
        b"/q?s=Soci%C3%A9t%C3%A9",
    ] {
        assert_eq!(
            names(&x, &http("GET", target)),
            1,
            "{}",
            String::from_utf8_lossy(target)
        );
    }
    let json = br#"{"q": "Soci\u00e9t\u00e9", "d": "corp\u002eexample"}"#;
    assert_eq!(names(&x, &post("application/json", json)), 2);
    assert_eq!(names(&x, &http("GET", b"/q?s=acmewidgets&t=%zz\\u12")), 0);
}

#[test]
fn an_escaped_name_the_decoy_disclosed_does_not_count() {
    let x = extractor();
    for (disclosed, sent) in [
        (&b"Welcome to Acme Widgets"[..], &b"/q?s=acme%20widgets"[..]),
        (b"Location: /sites/Acme%20Widgets/", b"/q?s=acme+widgets"),
        (
            br#"{"org": "Soci\u00e9t\u00e9"}"#,
            b"/q?s=Soci%C3%A9t%C3%A9",
        ),
    ] {
        let mut t = x.new_tracker();
        x.observe_response(&mut t, disclosed);
        x.observe(&mut t, &http("GET", sent), None);
        assert_eq!(x.features(&t).org_specific_names, 0);
    }
}

#[test]
fn a_large_body_does_not_push_credentials_out_of_the_budget() {
    let x = extractor();
    let mut obs = post("application/octet-stream", &vec![b'a'; 200_000]);
    obs.credentials.push(CapturedCredential {
        mechanism: "basic".into(),
        username: Some("x".into()),
        domain: Some("corp.example".into()),
        workstation: None,
        secret: CapturedSecret::Plaintext {
            password: "p".into(),
        },
    });
    assert_eq!(names(&x, &obs), 1);
}

#[test]
fn body_parameters_stop_at_the_body_limit() {
    let limits = Limits {
        max_body_bytes: 64,
        ..Limits::default()
    };
    let mut library = rsh_attrib::Library::new();
    library
        .add_yaml(
            "l.yaml",
            "version: 1\nsignatures:\n- id: late\n  when: {field: http.param.late, exists: true}\n  yields: {stage: check, confidence: 0.5}\n- id: early\n  when: {field: http.param.early, exists: true}\n  yields: {stage: check, confidence: 0.5}\n",
            &limits,
        )
        .unwrap();
    let a = rsh_attrib::Attributor::new(
        library,
        rsh_attrib::TemplateIndex::default(),
        rsh_attrib::AttributorConfig {
            limits,
            ..Default::default()
        },
    )
    .unwrap();
    let body = format!("early=1&pad={}&late=1", "p".repeat(100));
    let got = a.attribute(&post("application/x-www-form-urlencoded", body.as_bytes()));
    assert!(matched(&got, "early"));
    assert!(!matched(&got, "late"));
}

/// The class of one session made of one request.
fn classify_one(cfg: FeatureConfig, obs: &Observation) -> rsh_attrib::SourceClass {
    let c = rsh_attrib::ClassifierConfig {
        features: cfg,
        ..Default::default()
    };
    let c = rsh_attrib::Classifier::new(c).unwrap();
    let mut t = c.feature_extractor().new_tracker();
    c.feature_extractor().observe(&mut t, obs, None);
    c.classify_tracked(&t).class
}

fn branded() -> FeatureConfig {
    FeatureConfig {
        org_terms: vec!["Acme".into()],
        org_domains: vec!["corp.example".into()],
        branded_decoys: vec!["dcy_vpn".into()],
        ..FeatureConfig::default()
    }
}

/// A name the client has to send to reach the decoy says nothing about what it looks for.
#[test]
fn the_name_the_decoy_was_reached_by_is_no_evidence_of_targeting() {
    use rsh_attrib::SourceClass;
    let visit = |target: &[u8]| {
        let mut obs = with_header(http("GET", target), "Host", b"vpn.acme.corp.example");
        obs.decoy.id = Some("dcy_vpn".into());
        obs
    };
    let plain = visit(b"/");
    // The name may arrive without a `Host` header: as the TLS server name, or in the target.
    // (The server name is only evidence if the client repeats it, as a browser does.)
    let mut sni = with_header(
        http("GET", b"/"),
        "Referer",
        b"https://vpn.acme.corp.example/",
    );
    sni.decoy.id = Some("dcy_vpn".into());
    sni.connection.sni = Some("vpn.acme.corp.example".into());
    let mut absolute = http("GET", b"https://vpn.acme.corp.example/?q=1");
    absolute.decoy.id = Some("dcy_vpn".into());
    // A browser sends the name back.
    let referred = with_header(visit(b"/"), "Referer", b"https://vpn.acme.corp.example/");
    for obs in [&plain, &sni, &absolute, &referred] {
        assert_ne!(classify_one(branded(), obs), SourceClass::Targeted);
        let x = FeatureExtractor::new(branded()).unwrap();
        assert_eq!(names(&x, obs), 0);
    }
    // The same names count where the client did not have to send them.
    let mut asked = http("GET", b"/search?q=acme");
    asked.decoy.id = Some("dcy_vpn".into());
    assert_eq!(classify_one(branded(), &asked), SourceClass::Targeted);
    // Unless the decoy is known to present them.
    let cfg = FeatureConfig {
        own_names: vec!["vpn.acme.corp.example".into()],
        ..branded()
    };
    assert_eq!(names(&FeatureExtractor::new(cfg).unwrap(), &asked), 0);
}

/// Whatever is put in front of a parameter, a rule still sees it, the attribution says the
/// parameters were out of the ordinary, and a rule can match on that alone.
#[test]
fn hiding_a_parameter_neither_works_nor_goes_unnoticed() {
    let a = attributor_from(
        "version: 1\nsignatures:\n\
         - id: cmd\n  when: {field: http.param.cmd, contains: whoami}\n  yields: {stage: trigger, confidence: 0.9}\n\
         - id: odd\n  when: {field: http.params_incomplete, exists: true}\n  yields: {stage: check, confidence: 0.3}\n\
         - id: args\n  when: {field: http.args, contains: whoami}\n  yields: {stage: check, confidence: 0.3}\n",
    );
    let deep = |n: usize| {
        format!(
            r#"{{"z":{}1{},"cmd":"whoami"}}"#,
            "[".repeat(n),
            "]".repeat(n)
        )
    };
    let many = |n: usize| {
        let others: String = (0..n).map(|i| format!("\"a{i}\":1,")).collect();
        format!(r#"{{{others}"cmd":"whoami"}}"#)
    };
    let form = |n: usize| {
        let others: String = (0..n).map(|i| format!("a{i}=1&")).collect();
        format!("{others}cmd=whoami")
    };
    let multipart = |n: usize| {
        let others: String = (0..n)
            .map(|i| format!("--b\r\nContent-Disposition: form-data; name=\"a{i}\"\r\n\r\n1\r\n"))
            .collect();
        format!(
            "{others}--b\r\nContent-Disposition: form-data; name=\"cmd\"\r\n\r\nwhoami\r\n--b--\r\n"
        )
    };
    let json = "application/json";
    let urlencoded = "application/x-www-form-urlencoded";
    let parts = "multipart/form-data; boundary=b";
    let odd: Vec<(&str, String, &str)> = vec![
        (json, deep(130), "irregular"),
        (json, r#"{"z":1e400,"cmd":"whoami"}"#.into(), "irregular"),
        (json, r#"{"z":"\ud800","cmd":"whoami"}"#.into(), "irregular"),
        (json, many(256), "limit"),
        (json, many(400), "limit"),
        (urlencoded, form(256), "limit"),
        (parts, multipart(256), "limit"),
    ];
    for (n, (media, body, why)) in odd.iter().enumerate() {
        let r = a.attribute(&post(media, body.as_bytes()));
        assert!(matched(&r, "cmd"), "case {n}");
        assert!(matched(&r, "odd"), "case {n}");
        let note = format!("parameters incomplete: {why}");
        assert!(r.notes.contains(&note), "case {n}: {:?}", r.notes);
    }
    assert_eq!(a.stats().params_incomplete, odd.len() as u64);

    // `http.args` is not cut off at the number of values other fields are limited to.
    for n in [70, 200] {
        let r = a.attribute(&post(json, many(n).as_bytes()));
        assert!(matched(&r, "args") && !matched(&r, "odd"), "{n}");
    }

    // Ordinary requests carry no note.
    for (media, body) in [
        (json, deep(100)),
        (json, format!("\u{feff}{}", r#"{"cmd":"whoami"}"#)),
        (json, many(255)),
        (urlencoded, form(255)),
        (parts, multipart(255)),
    ] {
        let r = a.attribute(&post(media, body.as_bytes()));
        assert!(matched(&r, "cmd") && !matched(&r, "odd"), "{media}");
        assert!(r.notes.is_empty(), "{:?}", r.notes);
    }
    // The same parameter repeated past the limit hides, and says so.
    let flood = format!("{}cmd=whoami", "cmd=x&".repeat(600));
    let r = a.attribute(&post(urlencoded, flood.as_bytes()));
    assert!(!matched(&r, "cmd") && matched(&r, "odd"));
    // A body the sensor kept only the start of.
    let mut cut = post(json, br#"{"a":1}"#);
    cut.http.as_mut().unwrap().body_len = Some(5_000_000);
    let r = a.attribute(&cut);
    assert!(
        r.notes
            .contains(&"parameters incomplete: body_limit".to_owned())
    );
}
