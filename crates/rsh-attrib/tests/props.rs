//! Property tests: arbitrary observations, rule files, IDS records and templates never
//! panic and are handled in bounded time; plus a few hand-made pathological inputs.

mod common;

use std::fmt::Write as _;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use common::*;
use proptest::prelude::*;
use rsh_attrib::*;
use rsh_base::{CapturedCredential, CapturedSecret};

/// Generous: debug build on a loaded machine. Real figures are in the microseconds.
const BUDGET: Duration = Duration::from_secs(3);

/// The fixture plus one signature per field × transform and per operator, so arbitrary
/// observations reach every code path.
fn kitchen_sink_yaml() -> String {
    let fields = FIELD_NAMES
        .iter()
        .map(|f| f.replace("<name>", "x-a"))
        .collect::<Vec<_>>();
    let mut transforms: Vec<String> = TRANSFORM_NAMES
        .iter()
        .filter(|t| !matches!(**t, "remove_chars" | "length"))
        .map(|t| (*t).to_owned())
        .collect();
    transforms.push("{remove_chars: \"/.%\"}".into());
    let mut y = String::from("version: 1\npack: ks\nsignatures:\n");
    let mut n = 0;
    let mut sig = |y: &mut String, when: String| {
        let _ = write!(
            y,
            "  - id: ks-{n}\n    when: {when}\n    yields: {{stage: check, techniques: [T1190], confidence: 0.5}}\n"
        );
        n += 1;
    };
    for f in &fields {
        sig(&mut y, format!("{{field: {f}, exists: true}}"));
        sig(
            &mut y,
            format!("{{field: {f}, transforms: [length], gt: 2}}"),
        );
        sig(
            &mut y,
            format!("{{field: {f}, case_insensitive: true, contains: a}}"),
        );
        for t in &transforms {
            sig(
                &mut y,
                format!("{{field: {f}, transforms: [{t}], regex: 'a.?b|\\.\\./'}}"),
            );
        }
    }
    let all_transforms = transforms.join(", ");
    for op in [
        "equals: abc",
        "prefix: /a",
        "suffix: .php",
        "contains: '../'",
        "in: [GET, POST, a, '404']",
        "regex: '(?i)(a|aa)*b'",
        "bytes: '41 ?? 43'",
        "bytes_prefix: 'ff fe'",
        "gt: 1",
        "ge: 0",
        "lt: 100000",
        "le: 1",
        "eq: 404",
    ] {
        for f in [
            "http.target",
            "http.args",
            "payload",
            "http.status",
            "command",
        ] {
            sig(
                &mut y,
                format!("{{field: {f}, transforms: [{all_transforms}], {op}}}"),
            );
            sig(&mut y, format!("{{field: {f}, {op}}}"));
        }
    }
    sig(
        &mut y,
        "{all: [{any: [{field: http.method, equals: GET}, {not: {field: payload, exists: true}}]}, {at_least: {n: 1, of: [{field: http.path, prefix: /}, {field: banner, contains: SSH}]}}]}".into(),
    );
    y.push_str(
        "  - id: ks-seq-o\n    sequence: {within_ms: 1000, steps: [{when: {field: http.path, prefix: /a}}, {when: {field: http.path, prefix: /b}}, {when: {field: command, contains: id}}]}\n    yields: {stage: execution, confidence: 0.6}\n",
    );
    y.push_str(
        "  - id: ks-seq-u\n    sequence: {ordered: false, steps: [{when: {field: http.path, prefix: /a}}, {when: {field: http.path, prefix: /a}}]}\n    yields: {stage: trigger, confidence: 0.6}\n",
    );
    y
}

fn attributor() -> &'static Attributor {
    static A: OnceLock<Attributor> = OnceLock::new();
    A.get_or_init(|| {
        let limits = Limits::default();
        let mut lib = fixture_library();
        lib.add_yaml("kitchen-sink.yaml", &kitchen_sink_yaml(), &limits)
            .unwrap_or_else(|e| panic!("{e}"));
        let mut t = TemplateIndexBuilder::new(TemplateConfig::default(), limits);
        let _ = t.add_yaml(
            "t.yaml",
            "id: t\ninfo: {name: t}\nhttp:\n  - raw:\n      - |\n        POST /a/{{x}}/b HTTP/1.1\n        X-A: bcdefghijk\n\n        abcdefghij\n",
        );
        Attributor::new(lib, t.build().0, AttributorConfig::default())
            .unwrap_or_else(|e| panic!("{e}"))
    })
}

fn bytes(max: usize) -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        prop::collection::vec(any::<u8>(), 0..max),
        "[/%.a-fA-F0-9?&=\\\\+; uU<>#-]{0,200}".prop_map(String::into_bytes),
        "(/|\\.\\.|%2[eEfF]|%25|%u002e|%c0%ae|&#x2f;|eg-api|a|b)*".prop_map(String::into_bytes),
    ]
}

fn http_strategy() -> impl Strategy<Value = HttpObservation> {
    (
        prop_oneof![
            prop::sample::select(vec!["GET", "POST", "PUT", ""]).prop_map(str::to_owned),
            ".{0,12}",
        ],
        bytes(400),
        prop::collection::vec(
            (
                prop_oneof![
                    prop::sample::select(vec![
                        "Host",
                        "User-Agent",
                        "Content-Type",
                        "X-A",
                        "Cookie",
                    ])
                    .prop_map(str::to_owned),
                    "[ -~]{0,16}",
                ],
                bytes(200),
            ),
            0..6,
        ),
        prop_oneof![bytes(1500), Just(b"a=%41&b=YWJj&c=%2e%2e%2f&a=2".to_vec()),],
        any::<Option<u16>>(),
        any::<bool>(),
    )
        .prop_map(|(method, target, headers, body, status, form)| {
            let mut headers: Vec<HttpHeader> = headers
                .into_iter()
                .map(|(n, v)| HttpHeader::new(&n, v))
                .collect();
            if form {
                headers.push(HttpHeader::new(
                    "Content-Type",
                    b"application/x-www-form-urlencoded".to_vec(),
                ));
            }
            HttpObservation {
                method,
                body_len: Some(body.len() as u64),
                target,
                headers,
                body_prefix: body,
                status,
                ..Default::default()
            }
        })
}

fn observation_strategy() -> impl Strategy<Value = Observation> {
    (
        prop::sample::select(vec!["http", "ssh", "example-bin", "smtp", ""]),
        prop::option::of(http_strategy()),
        prop::collection::vec(".{0,40}", 0..3),
        prop::collection::vec(".{0,40}", 0..2),
        bytes(600),
        any::<u64>(),
        prop::collection::btree_map("[a-z0-9]{1,6}", ".{0,30}", 0..3),
        prop::option::of(prop::sample::select(vec![
            "ks",
            "illustrative-pack-examplegate-fileread",
            "unknown",
        ])),
        prop::option::of((".{0,10}", any::<Vec<u8>>())),
    )
        .prop_map(
            |(protocol, http, commands, banners, payload, ts, fingerprints, pack, cred)| {
                Observation {
                    protocol: protocol.into(),
                    ts_ms: ts,
                    http,
                    commands,
                    banners,
                    payload,
                    fingerprints,
                    annotations: pack
                        .map(|p| RouteAnnotation {
                            pack: Some(p.into()),
                            ..Default::default()
                        })
                        .into_iter()
                        .collect(),
                    credentials: cred
                        .map(|(u, p)| CapturedCredential {
                            mechanism: "password".into(),
                            username: Some(u),
                            domain: None,
                            workstation: None,
                            secret: CapturedSecret::PlaintextBytes { password: p },
                        })
                        .into_iter()
                        .collect(),
                    ..Default::default()
                }
            },
        )
}

/// Applies random edits to a valid text.
fn mutate(text: &str, edits: &[(usize, u8, u8)]) -> String {
    let mut b = text.as_bytes().to_vec();
    for (pos, kind, byte) in edits {
        if b.is_empty() {
            break;
        }
        let p = pos % b.len();
        match kind % 4 {
            0 => b[p] = *byte,
            1 => b.insert(p, *byte),
            2 => {
                b.remove(p);
            }
            _ => {
                let end = (p + 1 + usize::from(*byte) % 40).min(b.len());
                let chunk = b[p..end].to_vec();
                b.splice(p..p, chunk);
            }
        }
    }
    String::from_utf8_lossy(&b).into_owned()
}

fn edits() -> impl Strategy<Value = Vec<(usize, u8, u8)>> {
    prop::collection::vec(
        (
            any::<usize>(),
            any::<u8>(),
            prop_oneof![
                Just(b' '),
                Just(b'\n'),
                Just(b':'),
                Just(b'-'),
                Just(b'{'),
                Just(b'['),
                Just(b'*'),
                Just(b'&'),
                any::<u8>()
            ],
        ),
        1..8,
    )
}

/// Loads a rule file; when it loads, compiles it and runs a few observations through it.
fn exercise_rules(text: &str, obs: &[Observation]) {
    let start = Instant::now();
    let mut lib = Library::new();
    if lib.add_yaml("fuzz.yaml", text, &Limits::default()).is_ok()
        && let Ok(a) = Attributor::new(lib, TemplateIndex::default(), AttributorConfig::default())
    {
        let mut s = a.new_session();
        for o in obs {
            a.attribute_in_session(o, &mut s);
        }
    }
    assert!(start.elapsed() < BUDGET, "{:?}", start.elapsed());
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    #[test]
    fn arbitrary_observations(obs in observation_strategy(), priors in prop::collection::vec(observation_strategy(), 0..3)) {
        let a = attributor();
        let start = Instant::now();
        let mut o = obs.clone();
        o.prior = priors;
        let r = a.attribute(&o);
        prop_assert!(r.confidence >= 0.0 && r.confidence <= 1.0);
        for f in &r.findings {
            prop_assert!(f.confidence >= 0.0 && f.confidence <= 1.0);
        }
        let mut s = a.new_session();
        for _ in 0..3 {
            a.attribute_in_session(&obs, &mut s);
        }
        prop_assert!(start.elapsed() < BUDGET, "{:?}", start.elapsed());
        prop_assert!(serde_json::to_string(&r).is_ok());
    }

    #[test]
    fn sessions_stay_bounded(obs in prop::collection::vec(observation_strategy(), 1..40)) {
        let a = attributor();
        let limits = &a.config().limits;
        let mut s = a.new_session();
        for (i, o) in obs.iter().enumerate() {
            let mut o = o.clone();
            o.ts_ms = i as u64 * 10;
            a.attribute_in_session(&o, &mut s);
        }
        prop_assert!(s.stages().transitions.len() <= limits.max_stage_transitions);
        prop_assert!(s.stages().per_vuln.len() <= limits.max_tracked_vulns);
        prop_assert_eq!(s.observations(), obs.len() as u64);
    }

    #[test]
    fn mutated_rule_files(e in edits(), obs in prop::collection::vec(observation_strategy(), 0..3)) {
        let base = fixture("illustrative-signatures.yaml");
        exercise_rules(&mutate(&base, &e), &obs);
        let tools = fixture("illustrative-tools.yaml");
        exercise_rules(&mutate(&tools, &e), &obs);
    }

    #[test]
    fn arbitrary_rule_text(text in ".{0,400}", structured in "(version: 1\n|signatures:\n|  - id: [a-z]{1,3}\n|    when: |\\{field: [a-z.]{1,12}, (equals|regex|bytes|gt|contains): [^\n]{0,12}\\}\n|    yields: \\{confidence: 0.5, stage: check\\}\n|sequence: \\{steps: \\[\\]\\}\n)*") {
        exercise_rules(&text, &[]);
        exercise_rules(&structured, &[http("GET", b"/a")]);
    }

    #[test]
    fn arbitrary_ids_records(raw in prop::collection::vec(any::<u8>(), 0..400), e in edits()) {
        let _ = IdsAlert::from_eve_json(&raw);
        let sample = r#"{"timestamp":"2026-12-14T03:12:44.218+0100","event_type":"alert","src_ip":"203.0.113.5","src_port":1,"dest_ip":"198.51.100.1","dest_port":80,"proto":"TCP","alert":{"gid":1,"signature_id":5,"rev":1,"signature":"ILLUSTRATIVE CVE-2099-0001 x","category":"c","severity":2,"metadata":{"cve":["CVE_2099_0001"]},"references":["cve,2099-0002"]},"http":{"url":"/a"}}"#;
        let mutated = mutate(sample, &e);
        let (alerts, _) = IdsAlert::parse_eve_lines(format!("{mutated}\n{sample}").as_bytes(), 10);
        let mapping = IdsMapping::default();
        let mut idx = IdsAlertIndex::new(4, 1_000);
        for a in alerts {
            let _ = mapping.contribution(&a);
            idx.insert(a);
        }
        let _ = idx.matching(&ConnectionFacts::default(), Some(b"/a"), u64::MAX, 4);
    }

    #[test]
    fn arbitrary_timestamps(s in ".{0,40}", t in "[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]{1,12})?(Z|[+-][0-9]{2}:?[0-9]{2})") {
        let _ = parse_timestamp_ms(&s);
        let _ = parse_timestamp_ms(&t);
    }

    #[test]
    fn arbitrary_templates(e in edits(), obs in observation_strategy()) {
        let base = "id: CVE-2099-1001\ninfo:\n  name: t\n  classification: {cve-id: CVE-2099-1001}\nvariables: {d: x}\nhttp:\n  - raw:\n      - |\n        POST /{{d}}/{{BaseURL}}/a.cgi?§p§ HTTP/1.1\n        X-Marker: abcdefghijklmn\n\n        body-marker-12345\n    payloads: {p: [one, two]}\n  - method: GET\n    path: ['{{RootURL}}/x/{{p}}/y.json']\nnetwork:\n  - inputs: [{data: '00ff', type: hex}, {data: \"HELLO {{x}}\"}]\n";
        let start = Instant::now();
        let mut b = TemplateIndexBuilder::new(TemplateConfig::default(), Limits::default());
        let _ = b.add_yaml("m.yaml", &mutate(base, &e));
        let _ = b.add_yaml("b.yaml", base);
        let (idx, _) = b.build();
        let _ = idx.match_observation(&obs);
        prop_assert!(start.elapsed() < BUDGET);
    }
}

/// Pieces a template string may be built from: placeholders, helpers (complete or cut
/// off), quoting and plain text.
const TEMPLATE_PIECES: &str = "(\\{\\{|\\}\\}|base64\\(|url_encode\\(|hex_decode\\(|concat\\(|repeat\\(|replace\\(|md5\\(|rand_base\\(|\\)|,|'|\"|\\+|[0-9]{1,6}|BaseURL|RootURL|Hostname|p|v|w| |/|\\?|=|&|%[0-9a-f]{2}|HTTP/1\\.1|GET|§|@|é|[a-z]{1,6}){0,24}";

fn quoted(s: &str) -> String {
    let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn arbitrary_template_expressions(
        a in TEMPLATE_PIECES,
        b in TEMPLATE_PIECES,
        c in TEMPLATE_PIECES,
        d in ".{0,60}",
        obs in observation_strategy(),
    ) {
        let (a, b, c, d) = (quoted(&a), quoted(&b), quoted(&c), quoted(&d));
        let template = format!(
            "id: CVE-2099-1002\ninfo: {{name: t}}\nvariables: {{v: {a}, w: {b}}}\nhttp:\n  \
             - raw: [{c}, {d}]\n    payloads: {{p: [{a}, {d}, {b}]}}\n  - method: GET\n    \
             path: [{b}, {d}]\n    headers: {{X-M: {c}}}\n    body: {a}\n    \
             payloads: {{p: {d}}}\nheadless:\n  - steps: [{{action: navigate, args: {{url: {c}}}}}]\n\
             network:\n  - inputs: [{{data: {a}}}, {{data: {d}, type: hex}}]\n"
        );
        let start = Instant::now();
        let mut builder = TemplateIndexBuilder::new(TemplateConfig::default(), Limits::default());
        let _ = builder.add_yaml("e.yaml", &template);
        let (index, _) = builder.build();
        let _ = index.match_observation(&obs);
        prop_assert!(start.elapsed() < BUDGET);
    }

    #[test]
    fn arbitrary_vulnerability_fields(
        value in "(CVE|cve|CAN)?[-_,:]?(19|20)?[0-9]{0,4}[-_]?[0-9]{0,16}(_|-| |é){0,3}.{0,60}",
        reference in "(cve,|url,|https?://[a-z.]{0,20}/)?(cvename\\.cgi\\?name=|cve/|CVERecord\\?id=)?.{0,60}",
    ) {
        let record = serde_json::json!({
            "event_type": "alert",
            "alert": {
                "signature_id": 1,
                "signature": value,
                "metadata": {"cve": [value, reference]},
                "references": [reference, value],
            },
        });
        if let Ok(Some(alert)) = IdsAlert::from_eve_json(record.to_string().as_bytes()) {
            let start = Instant::now();
            let c = IdsMapping::default().contribution(&alert);
            prop_assert!(c.is_none_or(|c| c.vulns.len() <= 64));
            prop_assert!(start.elapsed() < BUDGET);
        }
    }
}

#[test]
fn pathological_regex_is_linear() {
    let a = attributor_from(
        "version: 1\nsignatures:\n  - id: p\n    when: {field: http.body, regex: '(a|aa)*b'}\n    yields: {stage: check, confidence: 0.5}\n",
    );
    let obs = with_body(http("POST", b"/"), &vec![b'a'; 60_000]);
    let start = Instant::now();
    assert!(a.attribute(&obs).findings.is_empty());
    assert!(start.elapsed() < BUDGET, "{:?}", start.elapsed());
}

#[test]
fn deep_and_explosive_yaml_is_rejected() {
    let limits = Limits::default();
    // Deep flow nesting.
    let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
    assert!(
        Library::new()
            .add_yaml("deep.yaml", &deep, &limits)
            .is_err()
    );
    // Deeply nested conditions.
    let mut cond = String::from("{field: http.path, equals: /}");
    for _ in 0..2_000 {
        cond = format!("{{not: {cond}}}");
    }
    let y = format!(
        "version: 1\nsignatures:\n  - id: d\n    when: {cond}\n    yields: {{stage: check, confidence: 0.5}}\n"
    );
    assert!(Library::new().add_yaml("deep.yaml", &y, &limits).is_err());
    // Alias expansion ("billion laughs").
    let mut bomb = String::from("a: &a [x, x, x, x, x, x, x, x, x, x]\n");
    for i in 0..9u8 {
        let prev = (b'a' + i) as char;
        let next = (b'a' + i + 1) as char;
        let _ = writeln!(
            bomb,
            "{next}: &{next} [*{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}]"
        );
    }
    let start = Instant::now();
    assert!(
        Library::new()
            .add_yaml("bomb.yaml", &bomb, &limits)
            .is_err()
    );
    let mut t = TemplateIndexBuilder::new(TemplateConfig::default(), limits.clone());
    assert!(t.add_yaml("bomb.yaml", &bomb).is_err());
    assert!(start.elapsed() < BUDGET, "{:?}", start.elapsed());
    // Oversized file.
    let small = Limits {
        max_rule_file_bytes: 64,
        ..Limits::default()
    };
    let e = Library::new()
        .add_yaml("big.yaml", &"#".repeat(65), &small)
        .unwrap_err();
    assert!(e.message.contains("64"), "{e}");
}

#[test]
fn many_transform_outputs_are_bounded() {
    // Every percent-encoding layer doubles nothing, but embedded base64 runs could multiply
    // outputs; the per-view cap keeps the work bounded.
    let a = attributor();
    let mut body = Vec::new();
    for i in 0..5_000 {
        let _ = write!(body_writer(&mut body), "QUJDREVGR0hJSktMTU5PUFFS{i:04} ");
    }
    let obs = with_body(http("POST", b"/a"), &body);
    let start = Instant::now();
    let _ = a.attribute(&obs);
    assert!(start.elapsed() < BUDGET, "{:?}", start.elapsed());
}

fn body_writer(v: &mut Vec<u8>) -> impl std::fmt::Write + '_ {
    struct W<'a>(&'a mut Vec<u8>);
    impl std::fmt::Write for W<'_> {
        fn write_str(&mut self, s: &str) -> std::fmt::Result {
            self.0.extend_from_slice(s.as_bytes());
            Ok(())
        }
    }
    W(v)
}
