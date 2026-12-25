//! The three sources (pack signatures, IDS alerts, scanner templates), their combination,
//! and stage tracking.

mod common;

use std::net::IpAddr;

use common::*;
use rsh_attrib::*;

const TRAVERSAL: &str = "illustrative-examplegate-traversal";
const PACK: &str = "illustrative-pack-examplegate-fileread";

fn traversal() -> Observation {
    http("GET", b"/eg-api/download?file=../../eg-secrets.conf")
}

fn annotate(mut obs: Observation, pack: &str, stage: Option<Stage>) -> Observation {
    obs.annotations.push(RouteAnnotation {
        pack: Some(pack.into()),
        route: Some("download".into()),
        stage,
    });
    obs
}

// ---------------------------------------------------------------------------------------------
// (a) Vuln pack signatures
// ---------------------------------------------------------------------------------------------

#[test]
fn pack_signature_on_its_route_is_certain() {
    let a = fixture_attributor();
    let r = a.attribute(&annotate(traversal(), PACK, Some(Stage::Trigger)));
    assert_eq!(r.confidence, 1.0);
    let f = &r.findings[0];
    assert!(f.certain);
    assert_eq!(f.best_source, SourceKind::PackSignature);
    assert_eq!(f.vuln.as_deref(), Some("CVE-2099-0001"));
    assert_eq!(r.contributions[0].source, SourceKind::PackSignature);
    assert_eq!(r.contributions[0].id, TRAVERSAL);
}

#[test]
fn pack_signature_elsewhere_uses_its_own_confidence() {
    let a = fixture_attributor();
    let r = a.attribute(&traversal());
    assert!((r.confidence - 0.9).abs() < 1e-9);
    assert!(!r.findings[0].certain);
    assert_eq!(r.findings[0].best_source, SourceKind::Signature);
    // Another pack's route does not make it certain either.
    let r = a.attribute(&annotate(
        traversal(),
        "illustrative-pack-examplegate-cmd",
        None,
    ));
    assert!(!r.findings.iter().any(|f| f.certain));
}

#[test]
fn pack_route_without_signature_is_weak_evidence() {
    let a = fixture_attributor();
    // The pack's route answered a request its signature does not recognise.
    let r = a.attribute(&annotate(
        http("GET", b"/eg-api/download?file=report.pdf"),
        PACK,
        Some(Stage::Trigger),
    ));
    let f = &r.findings[0];
    assert_eq!(f.best_source, SourceKind::PackRoute);
    assert_eq!(f.vuln.as_deref(), Some("CVE-2099-0001"));
    assert!((f.confidence - 0.3).abs() < 1e-9);
    assert_eq!(f.stage, Some(Stage::Trigger));
    // An unknown pack is still reported, without identifiers.
    let r = a.attribute(&annotate(http("GET", b"/x"), "unknown-pack", None));
    assert_eq!(r.findings[0].key, "pack_route:unknown-pack");
    assert!(r.contributions[0].evidence[0].contains("unknown to the library"));
    assert!(r.vulns.is_empty());
}

#[test]
fn file_level_pack_default() {
    let a = attributor_from(
        "version: 1\npack: filepack\nsignatures:\n  - id: s\n    when: {field: http.path, equals: /p}\n    yields: {vulns: [CVE-2099-0200], stage: trigger, confidence: 0.4}\n",
    );
    let r = a.attribute(&annotate(http("GET", b"/p"), "filepack", None));
    assert!(r.findings[0].certain);
}

// ---------------------------------------------------------------------------------------------
// (b) IDS alerts
// ---------------------------------------------------------------------------------------------

const EVE: &str = r#"{"timestamp":"2026-12-14T03:12:44.218000+0000","flow_id":1,"event_type":"alert","src_ip":"203.0.113.57","src_port":51844,"dest_ip":"198.51.100.20","dest_port":443,"proto":"TCP","alert":{"action":"allowed","gid":1,"signature_id":9000001,"rev":2,"signature":"ILLUSTRATIVE Portal exploit attempt (CVE-2099-2001)","category":"Attempted Administrator Privilege Gain","severity":1,"metadata":{"cve":["CVE_2099_2001"],"mitre_technique_id":["T1190"],"mitre_tactic_id":["TA0001"]}},"http":{"url":"/portal/x","http_method":"GET"}}
{"timestamp":"2026-12-14T03:12:44.300000+0000","flow_id":1,"event_type":"flow","src_ip":"203.0.113.57"}
{"timestamp":"2026-12-14T03:12:45.000000+0000","event_type":"alert","src_ip":"198.51.100.20","src_port":443,"dest_ip":"203.0.113.57","dest_port":51844,"proto":"TCP","alert":{"gid":1,"signature_id":9000002,"rev":1,"signature":"ILLUSTRATIVE response leak","category":"Potentially Bad Traffic","severity":2,"references":["cve,2099-2002","url,example.invalid/x"]}}
{"event_type":"alert","alert":{"signature_id":9000003,"signature":"ILLUSTRATIVE scan for CVE-2099-2003 probe"}}

{"event_type":"alert","alert":{"signature":"no identifier"}}
this is not json
"#;

fn ts_of_first() -> u64 {
    parse_timestamp_ms("2026-12-14T03:12:44.218Z").unwrap()
}

#[test]
fn eve_records_parse() {
    let (alerts, errors) = IdsAlert::parse_eve_lines(EVE.as_bytes(), 1000);
    assert_eq!(alerts.len(), 3);
    assert_eq!(errors.len(), 2);
    assert_eq!(errors[0].0, 6);
    assert!(matches!(
        errors[0].1,
        IdsError::Missing("alert.signature_id")
    ));
    assert!(matches!(errors[1].1, IdsError::Json(_)));
    let a = &alerts[0];
    assert_eq!(a.sid, 9_000_001);
    assert_eq!(a.rule_label(), "1:9000001:2");
    assert_eq!(a.ts_ms, Some(ts_of_first()));
    assert_eq!(a.proto.as_deref(), Some("tcp"));
    assert_eq!(a.http_url.as_deref(), Some("/portal/x"));
    assert_eq!(
        a.metadata.get("cve").unwrap(),
        &vec!["CVE_2099_2001".to_owned()]
    );
    assert_eq!(alerts[1].references.len(), 2);
    assert_eq!(
        IdsAlert::from_eve_json(br#"{"event_type":"dns"}"#),
        Ok(None)
    );
    assert!(matches!(
        IdsAlert::from_eve_json(&vec![b' '; MAX_ALERT_RECORD_BYTES + 1]),
        Err(IdsError::TooLarge(..))
    ));
}

#[test]
fn ids_mapping() {
    let (alerts, _) = IdsAlert::parse_eve_lines(EVE.as_bytes(), 1000);
    let mut m = IdsMapping::default();
    m.stage_by_rule.insert("1:9000001".into(), Stage::Trigger);
    m.stage_by_category
        .insert("Potentially Bad Traffic".into(), Stage::Check);
    let c = m.contribution(&alerts[0]).unwrap();
    assert_eq!(c.source, SourceKind::Ids);
    assert_eq!(c.vulns, vec!["CVE-2099-2001".to_owned()]);
    assert_eq!(c.techniques, vec!["T1190".to_owned()]);
    assert_eq!(c.stage, Some(Stage::Trigger));
    assert!((c.confidence - defaults::IDS_STRUCTURED_CONFIDENCE).abs() < 1e-9);
    assert!(c.evidence[0].contains("rule metadata"));
    let c = m.contribution(&alerts[1]).unwrap();
    assert_eq!(c.vulns, vec!["CVE-2099-2002".to_owned()]);
    assert_eq!(c.references, vec!["url,example.invalid/x".to_owned()]);
    assert_eq!(c.stage, Some(Stage::Check));
    let c = m.contribution(&alerts[2]).unwrap();
    assert_eq!(c.vulns, vec!["CVE-2099-2003".to_owned()]);
    assert!(
        (c.confidence - defaults::IDS_MESSAGE_CONFIDENCE).abs() < 1e-9,
        "message text is weaker"
    );
    m.ignore_rules.push("9000003".into());
    assert!(m.contribution(&alerts[2]).is_none());
    // An alert naming nothing.
    let bare = IdsAlert {
        sid: 7,
        message: "ILLUSTRATIVE generic scan".into(),
        ..Default::default()
    };
    let c = IdsMapping::default().contribution(&bare).unwrap();
    assert!(c.vulns.is_empty());
    assert!((c.confidence - 0.3).abs() < 1e-9);
}

fn conn() -> ConnectionFacts {
    ConnectionFacts {
        src_ip: Some("203.0.113.57".parse::<IpAddr>().unwrap()),
        src_port: Some(51844),
        dst_ip: Some("198.51.100.20".parse().unwrap()),
        dst_port: Some(443),
        transport: Some("tcp".into()),
        ..Default::default()
    }
}

#[test]
fn alert_index_joins_by_flow_target_and_time() {
    let (alerts, _) = IdsAlert::parse_eve_lines(EVE.as_bytes(), 1000);
    let mut idx = IdsAlertIndex::new(100, 5_000);
    let inserted: Vec<bool> = alerts.into_iter().map(|a| idx.insert(a)).collect();
    assert_eq!(inserted, vec![true, true, false], "the third has no flow");
    assert_eq!(idx.len(), 2);
    let t = ts_of_first();
    // Both directions; the HTTP alert's URL equals the target.
    let m = idx.matching(&conn(), Some(b"/portal/x"), t, 16);
    assert_eq!(
        m.iter().map(|a| a.sid).collect::<Vec<_>>(),
        vec![9_000_001, 9_000_002]
    );
    // Another request on the same connection: the HTTP alert does not apply.
    let m = idx.matching(&conn(), Some(b"/other"), t, 16);
    assert_eq!(m.iter().map(|a| a.sid).collect::<Vec<_>>(), vec![9_000_002]);
    // Too far in time.
    assert!(
        idx.matching(&conn(), Some(b"/portal/x"), t + 60_000, 16)
            .is_empty()
    );
    // Another flow.
    let mut other = conn();
    other.src_port = Some(1);
    assert!(idx.matching(&other, None, t, 16).is_empty());
    // Capacity evicts the oldest.
    let mut small = IdsAlertIndex::new(1, 5_000);
    let (alerts, _) = IdsAlert::parse_eve_lines(EVE.as_bytes(), 1000);
    for a in alerts {
        small.insert(a);
    }
    assert_eq!(small.len(), 1);
    assert_eq!(small.matching(&conn(), None, t, 16)[0].sid, 9_000_002);
}

#[test]
fn ids_alerts_in_attribution() {
    let (alerts, _) = IdsAlert::parse_eve_lines(EVE.as_bytes(), 1000);
    let mut idx = IdsAlertIndex::new(100, 5_000);
    for a in alerts {
        idx.insert(a);
    }
    let a = fixture_attributor();
    let mut obs = http("GET", b"/portal/x");
    obs.connection = conn();
    obs.ts_ms = ts_of_first();
    obs.ids_alerts = idx.matching(&obs.connection, Some(b"/portal/x"), obs.ts_ms, 64);
    let r = a.attribute(&obs);
    assert_eq!(
        r.vulns,
        vec!["CVE-2099-2001".to_owned(), "CVE-2099-2002".to_owned()]
    );
    assert!(r.findings.iter().all(|f| f.best_source == SourceKind::Ids));
    assert_eq!(r.techniques, vec!["T1190".to_owned()]);
}

// ---------------------------------------------------------------------------------------------
// (c) Scanner templates
// ---------------------------------------------------------------------------------------------

const T_CONFIG: &str = r#"
id: CVE-2099-1001
info:
  name: Illustrative Portal configuration disclosure
  author: test
  severity: high
  reference:
    - https://example.invalid/advisory/1001
  classification:
    cve-id: CVE-2099-1001
    cwe-id: CWE-200
  metadata:
    vendor: illustrative
    product: portal
  tags: cve,cve2099,exposure
http:
  - method: GET
    path:
      - "{{BaseURL}}/portal/admin/config.backup.json"
    matchers:
      - type: word
        words: ["secret"]
"#;

const T_BYPASS: &str = r#"
id: illustrative-login-bypass
info:
  name: Illustrative login bypass header
  severity: critical
  classification:
    cve-id: [cve-2099-1002]
http:
  - raw:
      - |
        POST /login HTTP/1.1
        Host: {{Hostname}}
        X-Illustrative-Bypass: {{randstr}}-true
        Content-Type: application/json

        {"user":"admin","illustrative_flag":"{{randstr}}"}
"#;

const T_PAYLOADS: &str = r#"
id: illustrative-multi-path
info: {name: multi, severity: info}
http:
  - method: GET
    path:
      - "{{BaseURL}}{{p}}"
    payloads:
      p:
        - /illustrative/one/status.cgi
        - /illustrative/two/status.cgi
"#;

const T_GENERIC: &str = r#"
id: illustrative-generic
info: {name: generic}
http:
  - method: GET
    path: ["{{BaseURL}}/", "{{BaseURL}}/{{randstr}}"]
"#;

const T_TCP: &str = r#"
id: illustrative-network
info: {name: net, classification: {cve-id: CVE-2099-1005}}
tcp:
  - inputs:
      - data: "ILLUSTRATIVE-HELLO {{randstr}}\r\n"
    host: ["{{Hostname}}"]
"#;

const T_HEX: &str = r#"
id: illustrative-hex
info: {name: hex}
network:
  - inputs:
      - data: "fe4547ff0001aabb"
        type: hex
"#;

const T_VARS: &str = r#"
id: illustrative-vars
info: {name: vars}
variables:
  dir: "illustrative-vars-dir"
  token: "{{rand_base(6)}}"
http:
  - method: POST
    path: ["{{RootURL}}/{{dir}}/run.action?t={{token}}"]
"#;

fn index() -> (TemplateIndex, TemplateLoadReport) {
    let mut b = TemplateIndexBuilder::new(TemplateConfig::default(), Limits::default());
    for (name, t) in [
        ("config.yaml", T_CONFIG),
        ("bypass.yaml", T_BYPASS),
        ("payloads.yaml", T_PAYLOADS),
        ("generic.yaml", T_GENERIC),
        ("tcp.yaml", T_TCP),
        ("hex.yaml", T_HEX),
        ("vars.yaml", T_VARS),
        ("broken.yaml", "id: [unclosed"),
        ("noid.yaml", "info: {name: x}\nhttp: []\n"),
        ("dup.yaml", T_HEX),
    ] {
        let _ = b.add_yaml(name, t);
    }
    b.build()
}

fn template_hits(idx: &TemplateIndex, obs: &Observation) -> Vec<Contribution> {
    idx.match_observation(obs)
}

#[test]
fn template_load_report() {
    let (idx, report) = index();
    assert_eq!(report.loaded, 6);
    assert_eq!(idx.templates().len(), 6);
    let reasons: Vec<(&str, &str)> = report
        .skipped
        .iter()
        .map(|s| (s.origin.as_str(), s.reason.as_str()))
        .collect();
    assert!(
        reasons
            .iter()
            .any(|(o, r)| *o == "generic.yaml" && r.contains("no distinctive request shape"))
    );
    assert!(
        reasons
            .iter()
            .any(|(o, r)| *o == "broken.yaml" && r.contains("not YAML"))
    );
    assert!(
        reasons
            .iter()
            .any(|(o, r)| *o == "noid.yaml" && r.contains("missing `id`"))
    );
    assert!(
        reasons
            .iter()
            .any(|(o, r)| *o == "dup.yaml" && r.contains("duplicate template id"))
    );
    let info = idx
        .templates()
        .iter()
        .find(|t| t.id == "CVE-2099-1001")
        .unwrap();
    assert_eq!(info.vulns, vec!["CVE-2099-1001".to_owned()]);
    assert_eq!(info.cwe, vec!["CWE-200".to_owned()]);
    assert_eq!(info.product.as_deref(), Some("illustrative portal"));
    assert_eq!(info.tags.len(), 3);
    let bypass = idx
        .templates()
        .iter()
        .find(|t| t.id == "illustrative-login-bypass")
        .unwrap();
    assert_eq!(bypass.vulns, vec!["CVE-2099-1002".to_owned()]);
}

#[test]
fn template_shapes_match() {
    let (idx, _) = index();
    let ids = |obs: &Observation| -> Vec<String> {
        template_hits(&idx, obs).into_iter().map(|c| c.id).collect()
    };
    let hit = template_hits(&idx, &http("GET", b"/portal/admin/config.backup.json"));
    assert_eq!(hit.len(), 1);
    assert_eq!(hit[0].vulns, vec!["CVE-2099-1001".to_owned()]);
    assert_eq!(hit[0].stage, Some(Stage::Check));
    assert!((hit[0].confidence - defaults::TEMPLATE_BASE_CONFIDENCE).abs() < 1e-9);
    assert_eq!(
        hit[0].references,
        vec!["https://example.invalid/advisory/1001".to_owned()]
    );
    // Base path in front ({{BaseURL}}), percent-encoding, absolute-form.
    assert_eq!(
        ids(&http("GET", b"/app/portal/admin/config.backup.json")),
        vec!["CVE-2099-1001"]
    );
    assert_eq!(
        ids(&http("GET", b"/portal/admin/config%2Ebackup.json")),
        vec!["CVE-2099-1001"]
    );
    assert_eq!(
        ids(&http(
            "GET",
            b"https://decoy.example/portal/admin/config.backup.json"
        )),
        vec!["CVE-2099-1001"]
    );
    // Near misses: suffix, method.
    assert!(ids(&http("GET", b"/portal/admin/config.backup.json.bak")).is_empty());
    assert!(ids(&http("POST", b"/portal/admin/config.backup.json")).is_empty());

    // Weak path: needs a marker.
    assert!(ids(&http("POST", b"/login")).is_empty());
    let with_marker = with_header(
        http("POST", b"/login"),
        "X-Illustrative-Bypass",
        b"abc-true",
    );
    let hit = template_hits(&idx, &with_marker);
    assert_eq!(hit.len(), 1);
    let marked = defaults::TEMPLATE_BASE_CONFIDENCE + defaults::TEMPLATE_MARKER_BONUS;
    assert!((hit[0].confidence - marked).abs() < 1e-9);
    assert!(hit[0].evidence[0].contains("header x-illustrative-bypass"));
    let body_only = with_body(
        http("POST", b"/login"),
        br#"{"user":"admin","illustrative_flag":"zz"}"#,
    );
    assert_eq!(ids(&body_only), vec!["illustrative-login-bypass"]);
    assert!(
        ids(&with_header(
            http("POST", b"/login"),
            "X-Illustrative-Bypass",
            b"abc-false"
        ))
        .is_empty()
    );

    // Payload expansion.
    assert_eq!(
        ids(&http("GET", b"/illustrative/two/status.cgi")),
        vec!["illustrative-multi-path"]
    );
    assert!(ids(&http("GET", b"/illustrative/three/status.cgi")).is_empty());

    // Variables substituted, root-anchored, expression variables as wildcards.
    assert_eq!(
        ids(&http("POST", b"/illustrative-vars-dir/run.action?t=Ab12xY")),
        vec!["illustrative-vars"]
    );
    assert!(ids(&http("POST", b"/x/illustrative-vars-dir/run.action?t=1")).is_empty());

    // Network templates.
    let mut o = Observation {
        protocol: "example-bin".into(),
        payload: b"ILLUSTRATIVE-HELLO q1w2e3\r\n".to_vec(),
        ..Default::default()
    };
    assert_eq!(ids(&o), vec!["illustrative-network"]);
    o.payload = vec![0, 0xfe, 0x45, 0x47, 0xff, 0x00, 0x01, 0xaa, 0xbb, 9];
    assert_eq!(ids(&o), vec!["illustrative-hex"]);
    o.payload = b"ILLUSTRATIVE-HELL".to_vec();
    assert!(ids(&o).is_empty());
}

#[test]
fn templates_from_a_directory() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("http/cves")).unwrap();
    std::fs::write(dir.path().join("http/cves/a.yaml"), T_CONFIG).unwrap();
    std::fs::write(dir.path().join("b.yml"), T_PAYLOADS).unwrap();
    std::fs::write(dir.path().join("README.md"), "not a template").unwrap();
    std::fs::write(dir.path().join("c.yaml"), T_GENERIC).unwrap();
    let mut b = TemplateIndexBuilder::new(TemplateConfig::default(), Limits::default());
    b.add_dir(dir.path()).unwrap();
    let (idx, report) = b.build();
    assert_eq!(report.loaded, 2);
    assert_eq!(report.skipped.len(), 1);
    assert_eq!(idx.templates().len(), 2);
}

// ---------------------------------------------------------------------------------------------
// Combination and stages
// ---------------------------------------------------------------------------------------------

const PORTAL_SIG: &str = r#"
version: 1
signatures:
  - id: portal-config-read
    pack: portal-pack
    when:
      all:
        - field: http.path
          transforms: [url_decode_all]
          suffix: /portal/admin/config.backup.json
        - field: http.header.x-illustrative-exploit
          exists: true
    yields:
      vulns: [CVE-2099-1001]
      stage: trigger
      techniques: [T1190]
      confidence: 0.8
"#;

fn portal_attributor() -> Attributor {
    let mut lib = Library::new();
    lib.add_yaml("portal.yaml", PORTAL_SIG, &Limits::default())
        .unwrap();
    let (idx, _) = index();
    Attributor::new(lib, idx, AttributorConfig::default()).unwrap()
}

#[test]
fn sources_combine_with_precedence() {
    let a = portal_attributor();
    let mut obs = with_header(
        http("GET", b"/portal/admin/config.backup.json"),
        "X-Illustrative-Exploit",
        b"1",
    );
    obs.decoy.product = Some("Illustrative Portal".into());
    obs.ids_alerts.push(IdsAlert {
        sid: 42,
        message: "ILLUSTRATIVE portal config read".into(),
        metadata: [("cve".to_owned(), vec!["CVE-2099-1001".to_owned()])]
            .into_iter()
            .collect(),
        ..Default::default()
    });
    let r = a.attribute(&obs);
    assert_eq!(r.findings.len(), 1);
    let f = &r.findings[0];
    // Template 0.7, IDS 0.8, signature 0.8: 1 - 0.3 * 0.2 * 0.2 = 0.988.
    let expected = 1.0
        - (1.0 - defaults::TEMPLATE_BASE_CONFIDENCE)
            * (1.0 - defaults::IDS_STRUCTURED_CONFIDENCE)
            * (1.0 - 0.8);
    assert!((f.confidence - expected).abs() < 1e-9, "{}", f.confidence);
    assert_eq!(f.best_source, SourceKind::Signature);
    assert_eq!(
        f.stage,
        Some(Stage::Trigger),
        "signature stage outranks template `check`"
    );
    assert_eq!(f.contributions.len(), 3);
    assert_eq!(f.product_matches_decoy, Some(true));
    let sources: Vec<SourceKind> = f
        .contributions
        .iter()
        .map(|i| r.contributions[*i].source)
        .collect();
    assert_eq!(
        sources,
        vec![
            SourceKind::Signature,
            SourceKind::Ids,
            SourceKind::ScannerTemplate
        ]
    );
    // With the pack's route annotated the finding becomes certain.
    obs.annotations.push(RouteAnnotation {
        pack: Some("portal-pack".into()),
        ..Default::default()
    });
    let r = a.attribute(&obs);
    assert!(r.findings[0].certain);
    assert_eq!(r.confidence, 1.0);
    assert_eq!(r.findings[0].best_source, SourceKind::PackSignature);
}

#[test]
fn low_confidence_findings_are_not_reported_at_top_level() {
    let a = Attributor::new(
        Library::new(),
        index().0,
        AttributorConfig {
            combine: CombineConfig {
                // Just above what one template match gives.
                min_report_confidence: defaults::TEMPLATE_BASE_CONFIDENCE + 0.01,
                ..CombineConfig::default()
            },
            ..AttributorConfig::default()
        },
    )
    .unwrap();
    let r = a.attribute(&http("GET", b"/portal/admin/config.backup.json"));
    assert_eq!(r.findings.len(), 1);
    assert!(r.vulns.is_empty());
    assert_eq!(r.primary.as_deref(), Some("CVE-2099-1001"));
}

#[test]
fn stage_tracking_records_transitions_with_evidence() {
    let a = portal_attributor();
    let mut s = a.new_session();
    // Scanner check.
    let r = a.attribute_in_session(
        &at(http("GET", b"/portal/admin/config.backup.json"), 10),
        &mut s,
    );
    assert_eq!(r.session_furthest_stage, Some(Stage::Check));
    // A weak pack-route hit claiming execution does not advance the stage (0.3 < 0.4).
    let mut weak = at(http("GET", b"/nothing"), 20);
    weak.annotations.push(RouteAnnotation {
        pack: Some("portal-pack".into()),
        stage: Some(Stage::Execution),
        ..Default::default()
    });
    a.attribute_in_session(&weak, &mut s);
    assert_eq!(s.stages().furthest, Some(Stage::Check));
    // The exploit itself.
    let exploit = at(
        with_header(
            http("GET", b"/portal/admin/config.backup.json"),
            "X-Illustrative-Exploit",
            b"1",
        ),
        30,
    );
    a.attribute_in_session(&exploit, &mut s);
    // Another check does not move it back.
    a.attribute_in_session(
        &at(http("GET", b"/portal/admin/config.backup.json"), 40),
        &mut s,
    );
    let st = s.stages();
    assert_eq!(st.furthest, Some(Stage::Trigger));
    assert_eq!(st.transitions.len(), 2);
    assert_eq!(st.transitions[0].to, Stage::Check);
    assert_eq!(
        st.transitions[0].evidence,
        vec!["scanner_template:CVE-2099-1001".to_owned()]
    );
    assert_eq!(st.transitions[1].from, Some(Stage::Check));
    assert_eq!(st.transitions[1].to, Stage::Trigger);
    assert_eq!(st.transitions[1].observation_index, 2);
    assert_eq!(st.transitions[1].ts_ms, 30);
    assert!(
        st.transitions[1]
            .evidence
            .contains(&"signature:portal-config-read".to_owned())
    );
    assert_eq!(st.per_vuln.get("CVE-2099-1001"), Some(&Stage::Trigger));
}

#[test]
fn attribution_serialises() {
    let a = portal_attributor();
    let r = a.attribute(&http("GET", b"/portal/admin/config.backup.json"));
    let j = serde_json::to_value(&r).unwrap();
    assert_eq!(j["stage"], "check");
    assert_eq!(j["findings"][0]["best_source"], "scanner_template");
    let back: Attribution = serde_json::from_value(j).unwrap();
    assert_eq!(back, r);
}
