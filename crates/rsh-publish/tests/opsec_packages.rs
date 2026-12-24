//! The opsec filter, and evidence / disclosure packages (deterministic archives, manifest,
//! custody, tamper detection).

mod common;

use common::ts;
use rsh_publish::net::Cidr;
use rsh_publish::opsec::{OpsecPolicy, REDACTED, RedactionMode};
use rsh_publish::package::{
    DisclosureInput, DisclosureOptions, EvidencePackageBuilder, PackageError, build_disclosure,
    read_archive, valid_name, verify_package,
};
use serde_json::{Value, json};

fn event() -> Value {
    json!({
        "event_id": "ev-1",
        "rshoney": {"decoy": "fw-edge-03", "persona": "vendor-x-7.2", "sensor": "s-17", "rule": "r1"},
        "source": {"ip": "198.18.0.1", "port": 51515},
        "destination": {"ip": "198.18.200.7", "port": 443, "domain": "vpn.decoy-gw-17.zz"},
        "observer": {"name": "sensor-17"},
        "nested": [{"host": {"name": "decoy-gw-17"}, "keep": true}],
        "message": "GET /login from 198.18.0.1 to 198.18.200.7 (DECOY-GW-17) and [2001:2:0:99::5]",
        "decoy-gw-17": "key carrying a sensitive name"
    })
}

fn sensor_policy() -> OpsecPolicy {
    OpsecPolicy {
        sensor_networks: vec![
            Cidr::parse("198.18.200.0/24").unwrap(),
            Cidr::parse("2001:2:0:99::/64").unwrap(),
        ],
        sensitive_strings: vec!["decoy-gw-17".into()],
        ..OpsecPolicy::strict_default()
    }
}

#[test]
fn strict_default_removes_decoy_internals() {
    let out = OpsecPolicy::strict_default().compile().apply(&event());
    assert_eq!(
        out["rshoney"],
        json!({"persona": "vendor-x-7.2", "rule": "r1"})
    );
    assert_eq!(out["destination"], json!({"port": 443}));
    assert!(out.get("observer").is_none());
    assert_eq!(out["nested"], json!([{"keep": true}]));
    assert_eq!(out["source"]["ip"], "198.18.0.1");
}

#[test]
fn sensor_addresses_and_names_are_scrubbed_everywhere() {
    let out = sensor_policy().compile().apply(&event());
    let text = out.to_string().to_ascii_lowercase();
    assert!(!text.contains("198.18.200.7"), "{text}");
    assert!(!text.contains("2001:2:0:99::5"), "{text}");
    assert!(!text.contains("decoy-gw-17"), "{text}");
    // The attacker's own address is kept.
    let msg = out["message"].as_str().unwrap();
    assert!(msg.contains("from 198.18.0.1 to [redacted]"), "{msg}");
    // Keys are scrubbed too.
    assert!(out.get(REDACTED).is_some(), "{out}");
}

#[test]
fn replace_mode_keeps_the_shape() {
    let p = OpsecPolicy {
        mode: RedactionMode::Replace,
        ..OpsecPolicy::strict_default()
    };
    let out = p.compile().apply(&event());
    assert_eq!(out["destination"]["ip"], REDACTED);
    assert_eq!(out["observer"], REDACTED);
}

#[test]
fn allow_list_keeps_only_listed_fields() {
    let p = OpsecPolicy {
        allow_fields: Some(vec![
            "event_id".into(),
            "source.**".into(),
            "nested.*.keep".into(),
        ]),
        ..sensor_policy()
    };
    let out = p.compile().apply(&event());
    assert_eq!(
        out,
        json!({"event_id": "ev-1", "source": {"ip": "198.18.0.1", "port": 51515}, "nested": [{"keep": true}]})
    );
    // Redaction still wins inside an allowed subtree.
    let p = OpsecPolicy {
        allow_fields: Some(vec!["destination".into()]),
        ..OpsecPolicy::strict_default()
    };
    assert_eq!(
        p.compile().apply(&event()),
        json!({"destination": {"port": 443}})
    );
}

#[test]
fn depth_is_bounded() {
    let mut v = json!("leaf");
    for _ in 0..200 {
        v = json!({ "a": v });
    }
    let p = OpsecPolicy {
        max_depth: 8,
        ..OpsecPolicy::none()
    };
    let out = p.compile().apply(&v);
    let mut depth = 0;
    let mut cur = &out;
    while let Some(next) = cur.get("a") {
        depth += 1;
        cur = next;
    }
    assert_eq!(depth, 8);
    assert_eq!(cur, &json!(REDACTED));
}

#[test]
fn none_policy_passes_documents_through() {
    assert_eq!(OpsecPolicy::none().compile().apply(&event()), event());
}

// ---------------------------------------------------------------------------------------------
// evidence packages

fn package() -> (Vec<u8>, rsh_publish::package::Manifest) {
    let mut b = EvidencePackageBuilder::new("case-2025-001", "analyst-1", ts(0));
    b.add_file(
        "pcap/session.pcap",
        "application/vnd.tcpdump.pcap",
        vec![0xd4, 0xc3, 0xb2, 0xa1, 0, 1, 2],
    )
    .unwrap();
    b.redact_json_with(&sensor_policy());
    b.add_json("events.json", &event()).unwrap();
    b.add_file("notes.txt", "text/plain", b"first look".to_vec())
        .unwrap();
    b.custody(ts(10), "analyst-1", "exported", "for the CERT");
    let mut out = Vec::new();
    let m = b.write_to(&mut out).unwrap();
    (out, m)
}

#[test]
fn evidence_package_is_deterministic_and_verifiable() {
    let (a, m) = package();
    let (b, _) = package();
    assert_eq!(a, b, "byte-identical archives");
    assert_eq!(m.case_id, "case-2025-001");
    let verified = verify_package(&a).unwrap();
    assert_eq!(verified, m);
    let names: Vec<_> = read_archive(&a)
        .unwrap()
        .into_iter()
        .map(|(n, _)| n)
        .collect();
    assert_eq!(
        names,
        vec![
            "events.json",
            "notes.txt",
            "pcap/session.pcap",
            "custody.json",
            "manifest.json",
            "manifest.sha256"
        ]
    );
    // JSON added after redact_json_with went through the opsec filter and is marked so.
    let entries = read_archive(&a).unwrap();
    let events = &entries.iter().find(|(n, _)| n == "events.json").unwrap().1;
    assert!(!String::from_utf8_lossy(events).contains("198.18.200.7"));
    let f = m.files.iter().find(|f| f.name == "events.json").unwrap();
    assert!(f.redacted);
    assert!(
        !m.files
            .iter()
            .find(|f| f.name == "notes.txt")
            .unwrap()
            .redacted
    );
}

#[test]
fn tampering_is_detected() {
    let (a, _) = package();
    // Flip one byte inside the notes content.
    let pos = a.windows(10).position(|w| w == b"first look").unwrap();
    let mut t = a.clone();
    t[pos] ^= 0x20;
    assert!(matches!(verify_package(&t), Err(PackageError::Verify(_))));
    // Truncation.
    assert!(verify_package(&a[..a.len() / 2]).is_err());
    assert!(verify_package(b"").is_err());
    assert!(verify_package(&[0u8; 1024]).is_err());
}

#[test]
fn package_names_are_validated() {
    for bad in [
        "",
        "/abs",
        "../up",
        "a/../b",
        "a\\b",
        "a\0b",
        "manifest.json",
        "custody.json",
    ] {
        let mut b = EvidencePackageBuilder::new("c", "a", ts(0));
        assert!(b.add_file(bad, "text/plain", vec![]).is_err(), "{bad:?}");
    }
    assert!(valid_name("dir/file-1.txt"));
    assert!(!valid_name(&"x".repeat(200)));
    let mut b = EvidencePackageBuilder::new("c", "a", ts(0));
    b.add_file("x.txt", "text/plain", vec![]).unwrap();
    assert!(matches!(
        b.add_file("x.txt", "text/plain", vec![]),
        Err(PackageError::Duplicate(_))
    ));
}

// ---------------------------------------------------------------------------------------------
// disclosure packages

#[test]
fn disclosure_package_scrubs_decoy_details() {
    let input = DisclosureInput {
        reference: "rsh-2025-0042".into(),
        title: "Pre-auth path traversal\nin login handler".into(),
        summary: "Seen against decoy-gw-17 (198.18.200.7) from 3 sources.".into(),
        product: "Example VPN".into(),
        affected_builds: vec!["7.2.1".into()],
        unaffected_builds: vec![],
        protocol: "https".into(),
        request: b"GET /../../etc/passwd HTTP/1.1\r\nHost: 198.18.200.7\r\n\r\n\xff\x00".to_vec(),
        lab_result: "reproduced on 7.2.1".into(),
        first_seen: ts(-86_400),
        sources: 3,
        related: vec!["CVE-2025-0001".into()],
        contact: "psirt@soc.zz".into(),
    };
    let opts = DisclosureOptions {
        opsec: sensor_policy(),
        include_raw_request: false,
    };
    let mut out = Vec::new();
    let m = build_disclosure(&input, &opts, "analyst-1", ts(0), &mut out).unwrap();
    verify_package(&out).unwrap();
    let entries = read_archive(&out).unwrap();
    let names: Vec<_> = m.files.iter().map(|f| f.name.as_str()).collect();
    assert!(!names.contains(&"request.bin"));
    for (name, content) in &entries {
        let text = String::from_utf8_lossy(content).to_ascii_lowercase();
        assert!(!text.contains("198.18.200.7"), "{name}: {text}");
        assert!(!text.contains("decoy-gw-17"), "{name}: {text}");
    }
    let request = &entries.iter().find(|(n, _)| n == "request.txt").unwrap().1;
    let request = String::from_utf8(request.clone()).unwrap();
    assert!(request.contains("GET /../../etc/passwd"), "{request}");
    assert!(
        !request.contains('\0'),
        "non-printable bytes are shown, not embedded"
    );
    let report = &entries.iter().find(|(n, _)| n == "report.md").unwrap().1;
    let report = String::from_utf8(report.clone()).unwrap();
    assert!(report.starts_with("# Pre-auth path traversal"), "{report}");
    // The newline in the title is shown, not obeyed: the title stays on one line.
    assert!(
        report.lines().next().unwrap().ends_with("login handler"),
        "{report}"
    );
    assert_eq!(report.lines().nth(1), Some(""));
    let details: Value =
        serde_json::from_slice(&entries.iter().find(|(n, _)| n == "details.json").unwrap().1)
            .unwrap();
    assert_eq!(details["request_bytes"], input.request.len());

    // With the raw request: present, byte for byte.
    let opts = DisclosureOptions {
        include_raw_request: true,
        ..opts
    };
    let mut out = Vec::new();
    build_disclosure(&input, &opts, "analyst-1", ts(0), &mut out).unwrap();
    let raw = read_archive(&out)
        .unwrap()
        .into_iter()
        .find(|(n, _)| n == "request.bin")
        .unwrap()
        .1;
    assert_eq!(raw, input.request);
}

/// Every field of a disclosure is scrubbed whole and then cut to its length: the cut does not
/// leave the start of a name or an address that the filter no longer recognises.
#[test]
fn a_disclosure_field_is_scrubbed_before_it_is_cut() {
    // Where the cut falls inside the value, wherever the marker of a cut field ends.
    for before_limit in 1..40 {
        let straddling = |limit: usize, value: &str| {
            let before = "x".repeat(limit.saturating_sub(before_limit));
            format!("{before} {value} and {}", "y".repeat(60))
        };
        for value in ["decoy-gw-17", "198.18.200.7"] {
            let input = DisclosureInput {
                reference: "rsh-2025-0042".into(),
                title: straddling(300, value),
                summary: straddling(20_000, value),
                product: straddling(200, value),
                affected_builds: vec![straddling(200, value)],
                unaffected_builds: vec![straddling(200, value)],
                protocol: straddling(32, value),
                request: b"GET / HTTP/1.1\r\n\r\n".to_vec(),
                lab_result: straddling(20_000, value),
                first_seen: ts(-86_400),
                sources: 3,
                related: vec![straddling(200, value)],
                contact: straddling(300, value),
            };
            let opts = DisclosureOptions {
                opsec: sensor_policy(),
                include_raw_request: false,
            };
            let mut out = Vec::new();
            build_disclosure(&input, &opts, "analyst-1", ts(0), &mut out).unwrap();
            for (name, content) in read_archive(&out).unwrap() {
                let text = String::from_utf8_lossy(&content).to_ascii_lowercase();
                for piece in ["decoy-gw", "decoy-", "198.18.200", "198.18.2"] {
                    assert!(
                        !text.contains(piece),
                        "{name}, {before_limit} before the limit: {piece:?} left"
                    );
                }
            }
        }
    }
}
