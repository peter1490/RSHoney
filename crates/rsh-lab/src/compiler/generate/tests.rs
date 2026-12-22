//! One unit test per classification-to-generator mapping.

use super::*;
use crate::recognise::{DateFormat, DateStyle, Entropy, Structure};
use rsh_profile::spec::{AlphabetSpec, RandomSpec, TimeFormatSpec};

fn field(class: FieldClass, examples: &[&str], len: (usize, usize)) -> Field {
    Field {
        id: "p/1/m0/h/x/0/0".into(),
        probe: "p".into(),
        step: 1,
        segment: "m0/h/x/0".into(),
        class,
        samples: 4,
        len_min: len.0,
        len_max: len.1,
        alphabet: Alphabet::Printable,
        varies_with: Vec::new(),
        examples: examples
            .iter()
            .map(|e| crate::util::ByteString::from(*e))
            .collect(),
        same_as: None,
    }
}

fn target() -> TargetDef {
    TargetDef::from_yaml(
        "ref: t\nvariant: A\nhost: www.example.test\nservices:\n  http: \"127.0.0.1:80\"\nfacts:\n  hostname: Web01.corp.example\n  dns: [10.0.0.1, 10.0.0.2]\n",
        "t",
    )
    .unwrap()
}

async fn gen_at(f: &Field, value: &str, place: Place) -> Result<Generated, String> {
    let t = target();
    let input = GenInput {
        field: f,
        place,
        exemplar_value: value.as_bytes(),
        target: &t,
        runs: &[],
    };
    generate(&input, &mut Namer::default()).await
}

async fn run_gen(f: &Field, value: &str) -> Result<Generated, String> {
    gen_at(f, value, Place::Header).await
}

fn one_var(g: &Generated) -> (&str, &VariableSpec, &[FactNeed]) {
    match g {
        Generated::Expr {
            expr,
            route_vars,
            facts,
            ..
        } => {
            let (_, spec) = route_vars.first().expect("a route variable");
            (expr.as_str(), spec, facts.as_slice())
        }
        other => panic!("{other:?}"),
    }
}

fn entropy() -> Entropy {
    Entropy {
        max_bits_per_char: 4.0,
        observed_bits_per_char: 3.9,
        estimated_bits: 120.0,
    }
}

fn random(
    alphabet: Alphabet,
    len: usize,
    structure: Structure,
    fixed: Vec<crate::analysis::model::FixedChar>,
) -> FieldClass {
    FieldClass::Random {
        alphabet,
        len_min: len,
        len_max: len,
        structure,
        entropy: entropy(),
        fixed,
        distinct: 4,
        samples: 4,
    }
}

#[tokio::test]
async fn time_maps_to_a_clock_in_the_verified_format() {
    let style = DateStyle {
        format: DateFormat::Imf,
        zone: Some("GMT".into()),
        weekday: true,
        seconds: true,
        frac_digits: 0,
        sep: None,
    };
    let f = field(
        FieldClass::Time {
            style: style.clone(),
            offset_s: -0.4,
            jitter_s: 0.3,
        },
        &[
            "Sun, 06 Nov 1994 08:49:37 GMT",
            "Mon, 07 Nov 1994 10:00:00 GMT",
        ],
        (29, 29),
    );
    let g = run_gen(&f, "Sun, 06 Nov 1994 08:49:37 GMT").await.unwrap();
    let (expr, spec, _) = one_var(&g);
    assert_eq!(expr, "v1");
    let clock = spec.clock.as_ref().unwrap();
    assert_eq!(clock.format, TimeFormatSpec::HttpDate);
    // Truncated seconds: a truthful clock measures in (-1, 0], so the offset is 0.
    assert_eq!(clock.offset_secs, 0);
    assert_eq!(clock_offset(-0.9, &style), 0);
    assert_eq!(clock_offset(3599.2, &style), 3600);
    assert_eq!(clock_offset(-5.5, &style), -5);
    let minutes = DateStyle {
        seconds: false,
        ..style
    };
    assert_eq!(clock_offset(-42.0, &minutes), 0);
}

#[tokio::test]
async fn epoch_maps_to_a_unix_clock() {
    let f = field(
        FieldClass::Epoch {
            unit: "ms".into(),
            digits: 13,
            offset_s: 2.0,
            jitter_s: 0.01,
        },
        &["1765790000000"],
        (13, 13),
    );
    let g = run_gen(&f, "1765790000000").await.unwrap();
    let clock = one_var(&g).1.clock.clone().unwrap();
    assert!(
        matches!(clock.format, TimeFormatSpec::Unix(u) if u.unit == rsh_profile::spec::TimeUnitSpec::Milliseconds)
    );
    assert_eq!(clock.offset_secs, 2);
    let bad = field(
        FieldClass::Epoch {
            unit: "ns".into(),
            digits: 19,
            offset_s: 0.0,
            jitter_s: 0.0,
        },
        &[],
        (19, 19),
    );
    assert!(run_gen(&bad, "1").await.unwrap_err().contains("ns"));
}

#[tokio::test]
async fn elapsed_maps_to_uptime_since_a_boot_fact() {
    let f = field(
        FieldClass::Elapsed {
            per_second: 100.0,
            origin_unix: 1_765_000_000.4,
        },
        &["1234"],
        (4, 6),
    );
    let g = run_gen(&f, "1234").await.unwrap();
    let (_, spec, facts) = one_var(&g);
    let up = spec.uptime.as_ref().unwrap();
    assert_eq!(up.unit, rsh_profile::spec::TimeUnitSpec::Centiseconds);
    assert_eq!(facts[0].path, "instance.boot_unix");
    assert_eq!(facts[0].value, serde_json::json!(1_765_000_000));
}

#[tokio::test]
async fn counter_maps_to_a_decoy_counter_from_the_exemplar() {
    let f = field(
        FieldClass::Counter {
            base: 16,
            width: Some(4),
            step_min: 2,
            step_max: 3,
        },
        &["00AE"],
        (4, 4),
    );
    let g = run_gen(&f, "00AE").await.unwrap();
    let c = one_var(&g).1.counter.clone().unwrap();
    assert_eq!(
        (c.start, c.step, c.scope),
        (0xAE, 2, rsh_profile::spec::ValueScope::Decoy)
    );
    assert_eq!(
        (c.number.base, c.number.upper, c.number.width),
        (rsh_profile::spec::NumberBaseSpec::Hex, true, 4)
    );
    let octal = field(
        FieldClass::Counter {
            base: 8,
            width: None,
            step_min: 1,
            step_max: 1,
        },
        &[],
        (1, 3),
    );
    assert!(run_gen(&octal, "7").await.is_err());
}

#[tokio::test]
async fn random_hex_maps_to_random_chars() {
    let f = field(
        random(Alphabet::HexLower, 32, Structure::Hex, Vec::new()),
        &["0123456789abcdef0123456789abcdef"],
        (32, 32),
    );
    let g = run_gen(&f, "fedcba9876543210fedcba9876543210")
        .await
        .unwrap();
    match one_var(&g).1.random.clone().unwrap() {
        RandomSpec::Chars(c) => assert_eq!((c.length, c.alphabet), (32, AlphabetSpec::HexLower)),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn random_uuid_maps_to_a_guid() {
    let f = field(
        random(
            Alphabet::HexLower,
            36,
            Structure::Uuid {
                version: Some('4'),
                upper: false,
            },
            Vec::new(),
        ),
        &[],
        (36, 36),
    );
    let g = run_gen(&f, "0b0f6d2a-4c1e-4f7a-9d3b-2a1c5e6f7a8b")
        .await
        .unwrap();
    assert!(
        matches!(one_var(&g).1.random.clone().unwrap(), RandomSpec::Guid(g) if g.version4 && !g.upper)
    );
}

#[tokio::test]
async fn random_padded_base64_maps_to_base64_bytes() {
    let f = field(
        random(
            Alphabet::Base64,
            24,
            Structure::Base64 { padded: true },
            Vec::new(),
        ),
        &["AAAAAAAAAAAAAAAAAAAAAA=="],
        (24, 24),
    );
    let g = run_gen(&f, "q83vEjRWeJCrze8SNFZ4kA==").await.unwrap();
    match one_var(&g).1.random.clone().unwrap() {
        RandomSpec::Base64(b) => assert_eq!((b.bytes, b.pad, b.url_safe), (16, true, false)),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn random_with_fixed_characters_maps_to_a_template_of_runs() {
    let fixed = vec![crate::analysis::model::FixedChar { pos: 4, byte: b'-' }];
    let f = field(
        random(Alphabet::Digits, 9, Structure::Decimal, fixed),
        &["1234-5678"],
        (9, 9),
    );
    match run_gen(&f, "8765-4321").await.unwrap() {
        Generated::Expr {
            expr, route_vars, ..
        } => {
            assert_eq!(route_vars.len(), 3);
            let (name, tpl) = route_vars.last().unwrap();
            assert_eq!(&expr, name);
            assert_eq!(
                tpl.template,
                Some(TemplateSource::Text("${v1}-${v2}".into()))
            );
        }
        other => panic!("{other:?}"),
    }
}

/// A random class whose lengths range over `len`.
fn random_range(
    alphabet: Alphabet,
    len: (usize, usize),
    structure: Structure,
    fixed: Vec<crate::analysis::model::FixedChar>,
) -> FieldClass {
    let mut class = random(alphabet, len.0, structure, fixed);
    if let FieldClass::Random { len_max, .. } = &mut class {
        *len_max = len.1;
    }
    class
}

#[tokio::test]
async fn random_of_varying_length_maps_to_a_length_range() {
    // Characters: the observed alphabet, the length uniform in the observed range.
    let f = field(
        random_range(Alphabet::Alnum, (10, 12), Structure::Token, Vec::new()),
        &["k2Jd9aZq0Xy", "Pq81mZx0aBcD"],
        (10, 12),
    );
    let g = run_gen(&f, "abcdefghij").await.unwrap();
    let (expr, spec, facts) = one_var(&g);
    assert_eq!(expr, "v1");
    assert!(facts.is_empty());
    assert_eq!(
        spec.random,
        Some(RandomSpec::CharsRange(CharsRangeSpec {
            min_length: 10,
            max_length: 12,
            alphabet: AlphabetSpec::Alnum,
        }))
    );
    // Binary: random raw bytes in the observed length range.
    let f = field(
        random_range(Alphabet::Bytes, (3, 5), Structure::Binary, Vec::new()),
        &["\u{1}\u{2}\u{3}\u{4}"],
        (3, 5),
    );
    let g = run_gen(&f, "\u{5}\u{6}\u{7}").await.unwrap();
    assert_eq!(
        one_var(&g).1.random,
        Some(RandomSpec::Bytes(RandomBytesSpec {
            min_length: 3,
            max_length: 5,
            encoding: BytesEncodingSpec::Raw,
        }))
    );
    // Decimal without leading zeros, lengths those of a uniform integer: an integer.
    let f = field(
        random_range(Alphabet::Digits, (2, 3), Structure::Decimal, Vec::new()),
        &["815", "302", "999", "47"],
        (2, 3),
    );
    let g = run_gen(&f, "123").await.unwrap();
    assert_eq!(
        one_var(&g).1.random,
        Some(RandomSpec::Integer(IntegerSpec {
            min: 10,
            max: 999,
            number: NumberFormatSpec {
                base: NumberBaseSpec::Decimal,
                upper: false,
                width: 0,
            },
        }))
    );
    // A leading zero is not an integer: digits of a length range.
    let f = field(
        random_range(Alphabet::Digits, (2, 3), Structure::Decimal, Vec::new()),
        &["815", "302", "999", "47"],
        (2, 3),
    );
    let g = run_gen(&f, "012").await.unwrap();
    assert_eq!(
        one_var(&g).1.random,
        Some(RandomSpec::CharsRange(CharsRangeSpec {
            min_length: 2,
            max_length: 3,
            alphabet: AlphabetSpec::Digits,
        }))
    );
}

#[tokio::test]
async fn random_of_varying_length_without_a_form_is_a_compile_error() {
    // Fixed characters in a value of varying length: no runtime form, reported as a need.
    let fixed = vec![crate::analysis::model::FixedChar { pos: 4, byte: b'-' }];
    let f = field(
        random_range(Alphabet::Alnum, (10, 12), Structure::Text, fixed),
        &["abcd-efghij"],
        (10, 12),
    );
    let e = run_gen(&f, "abcd-efghi").await.unwrap_err();
    assert!(e.contains("varying length 10..12"), "{e}");
    assert_eq!(
        runtime_need(&e),
        Some("random characters with a length range"),
        "{e}"
    );
    // Longer than the runtime draws.
    let f = field(
        random_range(Alphabet::Alnum, (10, 5000), Structure::Token, Vec::new()),
        &[],
        (10, 5000),
    );
    let e = run_gen(&f, "abcdefghij").await.unwrap_err();
    assert!(e.contains("at most 4096"), "{e}");
    // Padded base64: characters of a length range would put `=` anywhere.
    let f = field(
        random_range(
            Alphabet::Base64,
            (8, 12),
            Structure::Base64 { padded: true },
            Vec::new(),
        ),
        &["q83vEjQ=", "q83vEjRWeJA="],
        (8, 12),
    );
    let e = run_gen(&f, "q83vEg==").await.unwrap_err();
    assert!(
        e.contains("padded base64 value of varying length 8..12"),
        "{e}"
    );
    assert_eq!(runtime_need(&e), None, "{e}");
}

#[tokio::test]
async fn enumerated_values_map_to_one_of() {
    // Fixed values: a uniform choice among them, in the observed order.
    let f = field(
        FieldClass::Enumerated {
            values: vec!["a".into(), "b".into()],
        },
        &[],
        (1, 1),
    );
    let g = run_gen(&f, "a").await.unwrap();
    let (expr, spec, facts) = one_var(&g);
    assert_eq!(expr, "v1");
    assert!(facts.is_empty());
    assert_eq!(
        spec.random,
        Some(RandomSpec::OneOf(OneOfSpec {
            values: vec![
                rsh_profile::ByteLit(b"a".to_vec()),
                rsh_profile::ByteLit(b"b".to_vec()),
            ],
            weights: Vec::new(),
        }))
    );
    // Integers that are not contiguous stay a choice among the observed values.
    let f = field(
        FieldClass::Enumerated {
            values: vec!["1".into(), "3".into()],
        },
        &[],
        (1, 1),
    );
    let g = run_gen(&f, "1").await.unwrap();
    assert!(
        matches!(&one_var(&g).1.random, Some(RandomSpec::OneOf(o)) if o.values.len() == 2),
        "{g:?}"
    );
    // Every integer of a range observed: a random integer over the range.
    let f = field(
        FieldClass::Enumerated {
            values: vec!["3".into(), "1".into(), "2".into()],
        },
        &[],
        (1, 1),
    );
    let g = run_gen(&f, "2").await.unwrap();
    assert_eq!(
        one_var(&g).1.random,
        Some(RandomSpec::Integer(IntegerSpec {
            min: 1,
            max: 3,
            number: NumberFormatSpec::default(),
        }))
    );
}

#[tokio::test]
async fn enumerated_values_beyond_the_runtime_bounds_are_a_compile_error() {
    for values in [
        Vec::new(),
        (0..=MAX_ONE_OF)
            .map(|i| crate::util::ByteString::from(format!("x{i}").as_str()))
            .collect(),
        vec![
            "a".into(),
            crate::util::ByteString::from("b".repeat(MAX_RANDOM_LENGTH + 1).as_str()),
        ],
    ] {
        let n = values.len();
        let f = field(FieldClass::Enumerated { values }, &[], (1, 1));
        let e = run_gen(&f, "a").await.unwrap_err();
        assert!(e.contains(&format!("one of {n} enumerated values")), "{e}");
    }
}

#[tokio::test]
async fn persona_maps_to_a_fact_reference_with_its_transform() {
    let f = field(
        FieldClass::Persona {
            fact: "hostname".into(),
            transform: Transform::Lower,
            confirmed: true,
            alternatives: Vec::new(),
            index: None,
        },
        &[],
        (18, 18),
    );
    let g = run_gen(&f, "web01.corp.example").await.unwrap();
    let (expr, spec, facts) = one_var(&g);
    assert_eq!(expr, "v1 | lower");
    assert_eq!(spec.fact.as_deref(), Some("hostname"));
    assert_eq!(facts[0].value, serde_json::json!("Web01.corp.example"));
    // List facts are read by index; first DNS labels become a derived fact.
    let dns = field(
        FieldClass::Persona {
            fact: "dns".into(),
            transform: Transform::Identity,
            confirmed: true,
            alternatives: Vec::new(),
            index: None,
        },
        &[],
        (8, 8),
    );
    assert_eq!(
        one_var(&run_gen(&dns, "10.0.0.2").await.unwrap())
            .1
            .fact
            .as_deref(),
        Some("dns.1")
    );
    let label = field(
        FieldClass::Persona {
            fact: "hostname".into(),
            transform: Transform::FirstLabelUpper,
            confirmed: true,
            alternatives: Vec::new(),
            index: None,
        },
        &[],
        (5, 5),
    );
    let g = run_gen(&label, "WEB01").await.unwrap();
    let (expr, spec, facts) = one_var(&g);
    assert_eq!(
        (expr, spec.fact.as_deref()),
        ("v1 | upper", Some("hostname_first_label"))
    );
    assert_eq!(facts[0].value, serde_json::json!("Web01"));
    // A value that is not the fact is refused.
    assert!(run_gen(&f, "other").await.is_err());
}

#[tokio::test]
async fn client_reflections_map_to_request_sources() {
    let f = field(
        FieldClass::Client {
            source: "client.addr".into(),
            transform: Transform::Identity,
            confirmed: true,
        },
        &[],
        (9, 15),
    );
    match run_gen(&f, "127.0.0.1").await.unwrap() {
        Generated::Expr {
            expr, route_vars, ..
        } => {
            assert_eq!(expr, "req.peer_ip");
            assert!(route_vars.is_empty());
        }
        other => panic!("{other:?}"),
    }
    // The reference's own host name, absent from the request: a persona fact.
    let host = field(
        FieldClass::Client {
            source: "target.host".into(),
            transform: Transform::Identity,
            confirmed: false,
        },
        &[],
        (16, 16),
    );
    let g = run_gen(&host, "www.example.test").await.unwrap();
    let (_, spec, facts) = one_var(&g);
    assert_eq!(spec.fact.as_deref(), Some(CANONICAL_HOST_FACT));
    assert_eq!(facts[0].value, serde_json::json!("www.example.test"));
    // Any other request value must be found in the request.
    let q = field(
        FieldClass::Client {
            source: "placeholder:rand.alnum:8#q@0".into(),
            transform: Transform::Identity,
            confirmed: true,
        },
        &[],
        (8, 8),
    );
    assert!(run_gen(&q, "abcdefgh").await.is_err());
}

#[tokio::test]
async fn lengths_map_to_runtime_computed_lengths() {
    let f = field(
        FieldClass::Length {
            of: "body".into(),
            base: 10,
        },
        &[],
        (2, 3),
    );
    match run_gen(&f, "35").await.unwrap() {
        Generated::Expr { expr, .. } => assert_eq!(expr, "body.length"),
        other => panic!("{other:?}"),
    }
    assert!(gen_at(&f, "35", Place::Body).await.is_err());
    let chunk = field(
        FieldClass::Length {
            of: "chunk".into(),
            base: 16,
        },
        &[],
        (1, 4),
    );
    assert!(matches!(
        gen_at(&chunk, "1a", Place::Body).await.unwrap(),
        Generated::ChunkLength
    ));
}

#[tokio::test]
async fn echoes_map_to_flow_values_and_unproven_state_is_an_error() {
    let f = field(
        FieldClass::State {
            source: StateSource::Echo {
                field: "p/1/m0/h/set-cookie/0/0".into(),
            },
        },
        &[],
        (32, 32),
    );
    assert!(
        matches!(run_gen(&f, "x").await.unwrap(), Generated::Echo { source } if source == "p/1/m0/h/set-cookie/0/0")
    );
    let cond = field(
        FieldClass::State {
            source: StateSource::Condition {
                by_label: Default::default(),
            },
        },
        &[],
        (1, 1),
    );
    assert!(run_gen(&cond, "x").await.unwrap_err().contains("history"));
}

#[tokio::test]
async fn explanations_map_to_instance_facts_and_unclassified_is_an_error() {
    let f = field(
        FieldClass::Explained {
            note: "install id".into(),
            as_class: Some("per-instance".into()),
        },
        &[],
        (8, 8),
    );
    let g = run_gen(&f, "a1b2c3d4").await.unwrap();
    let (_, spec, facts) = one_var(&g);
    assert!(spec.fact.as_deref().unwrap().starts_with("instance."));
    assert_eq!(facts[0].value, serde_json::json!("a1b2c3d4"));
    let other = field(
        FieldClass::Explained {
            note: "load balancer".into(),
            as_class: None,
        },
        &[],
        (1, 1),
    );
    assert!(run_gen(&other, "x").await.is_err());
    let u = field(
        FieldClass::Unclassified {
            reason: "no idea".into(),
            hint: String::new(),
        },
        &[],
        (1, 1),
    );
    assert!(run_gen(&u, "x").await.unwrap_err().contains("no idea"));
}

#[test]
fn form_fields_are_offered_as_the_runtime_reads_them() {
    let form = |content_type: &'static str| {
        HttpRequestView::new("POST", "/login")
            .with_header("Content-Type", content_type)
            .with_body("log=abc123&pwd=a+b&log=second&wp-submit=Log+In")
    };
    // The first value of a name, decoded as `req.form.<n>` gives it.
    assert_eq!(
        form_parts(&form("application/x-www-form-urlencoded; charset=UTF-8")),
        [
            ("req.form.log".to_owned(), b"abc123".to_vec()),
            ("req.form.pwd".to_owned(), b"a b".to_vec()),
            ("req.form.wp-submit".to_owned(), b"Log In".to_vec()),
        ]
    );
    assert!(form_parts(&form("text/xml")).is_empty());
}
