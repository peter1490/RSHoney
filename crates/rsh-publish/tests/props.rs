//! Property tests: arbitrary bytes, strings and JSON through every escaper, template, parser,
//! compiler path and output format. Each property asserts no panic plus the format's own
//! safety invariant (no raw line breaks, no unescaped delimiters, guarded formulas, parseable
//! output, bounded size, guard rails held).

mod common;

use std::net::IpAddr;
use std::sync::{Arc, LazyLock};

use common::*;
use proptest::prelude::*;
use rsh_base::TestEnv;
use rsh_publish::escape;
use rsh_publish::format::csv::{self as csvf, CsvDescriptor};
use rsh_publish::format::jsonl;
use rsh_publish::format::misp::{self, MispDescriptor};
use rsh_publish::format::plain::{self, PlainListDescriptor, PlainListKind};
use rsh_publish::format::stix::{self, StixDescriptor};
use rsh_publish::indicator::{EvidenceRef, ExploitStage, HashAlgorithm, SourceClass};
use rsh_publish::net::{Cidr, builtin_protected_ranges};
use rsh_publish::opsec::OpsecPolicy;
use rsh_publish::package::{read_archive, verify_package};
use rsh_publish::sink::chat::ChatSink;
use rsh_publish::sink::http::parse_retry_after;
use rsh_publish::sink::syslog::{SyslogSink, parse_octet_counted, parse_sd_params};
use rsh_publish::sink::webhook::{WebhookSink, verify_signature};
use rsh_publish::sink::{Batch, DeliveryItem, ItemKind};
use rsh_publish::taxii::{self, MemoryStore, TaxiiConfig, TaxiiRequest};
use rsh_publish::template::{Escaper, JsonTemplate, RenderContext, Template, TemplateLimits};
use rsh_publish::{
    FeedCompiler, FeedPolicy, FeedPurpose, IndicatorCandidate, IndicatorValue, Timestamp,
};
use serde_json::{Value, json};
use uuid::Uuid;

// ---------------------------------------------------------------------------------------------
// strategies

/// Strings biased towards characters that break formats.
fn hostile() -> impl Strategy<Value = String> {
    prop_oneof![
        any::<String>(),
        "[=+@\\-\t\r\n\"'\\\\|\\]\\[<>&`*_:/.?#% a-z0-9\u{2028}\u{2029}\u{202e}\u{feff}\u{0}\u{85}\u{ff1d}]{0,48}",
        Just("@here <!channel> =cmd|' /C calc'!A0".to_owned()),
    ]
}

fn arb_json() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(|n| json!(n)),
        // Dyadic fractions: exactly representable, so they survive a parse round trip.
        any::<i32>().prop_map(|n| json!(f64::from(n) / 8.0)),
        hostile().prop_map(Value::String),
    ];
    leaf.prop_recursive(4, 48, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
            prop::collection::btree_map(hostile(), inner, 0..6)
                .prop_map(|m| Value::Object(m.into_iter().collect())),
        ]
    })
}

fn arb_ip() -> impl Strategy<Value = IpAddr> {
    prop_oneof![
        any::<[u8; 4]>().prop_map(IpAddr::from),
        any::<[u8; 16]>().prop_map(IpAddr::from),
        // Dense around the edges of protected ranges and the test-public ranges.
        (
            prop::sample::select(vec![
                [10u8, 0],
                [100, 64],
                [127, 0],
                [169, 254],
                [172, 16],
                [192, 168],
                [198, 18],
                [198, 19],
                [198, 51],
                [203, 0],
                [224, 0],
                [255, 255],
                [0, 0],
                [192, 0],
            ]),
            any::<[u8; 2]>()
        )
            .prop_map(|(h, t)| IpAddr::from([h[0], h[1], t[0], t[1]])),
    ]
}

fn arb_indicator() -> impl Strategy<Value = IndicatorValue> {
    let alg = prop::sample::select(vec![
        HashAlgorithm::Md5,
        HashAlgorithm::Sha1,
        HashAlgorithm::Sha256,
        HashAlgorithm::Sha512,
    ]);
    prop_oneof![
        arb_ip().prop_map(|value| IndicatorValue::Address { value }),
        (arb_ip(), 0u8..=128).prop_map(|(a, p)| IndicatorValue::Network {
            value: Cidr::parse(&format!("{a}/{p}")).unwrap_or(Cidr::host(a)),
        }),
        hostile().prop_map(|s| IndicatorValue::Url {
            value: format!("http://{s}")
        }),
        hostile().prop_map(|value| IndicatorValue::Url { value }),
        hostile().prop_map(|value| IndicatorValue::Domain { value }),
        "[a-z0-9-]{1,12}(\\.[a-z0-9-]{1,12}){1,3}"
            .prop_map(|value| IndicatorValue::Domain { value }),
        (alg, "[0-9a-fA-F]{32,128}|.{0,64}")
            .prop_map(|(algorithm, value)| IndicatorValue::FileHash { algorithm, value }),
        (hostile(), hostile())
            .prop_map(|(method, value)| IndicatorValue::ClientFingerprint { method, value }),
    ]
}

fn arb_evidence() -> impl Strategy<Value = EvidenceRef> {
    let stage = prop::option::of(prop::sample::select(vec![
        ExploitStage::Check,
        ExploitStage::Trigger,
        ExploitStage::PayloadDelivery,
        ExploitStage::Execution,
        ExploitStage::Interactive,
    ]));
    (
        prop_oneof!["sess-[a-z0-9]{1,8}", hostile()],
        -100_000i64..1_000,
        stage,
        any::<bool>(),
        prop::collection::vec(prop_oneof!["CVE-20[0-9]{2}-[0-9]{4,6}", hostile()], 0..3),
    )
        .prop_map(
            |(session_id, off, stage, honey_credential, vulns)| EvidenceRef {
                session_id,
                observed_at: ts(off),
                stage,
                honey_credential,
                vulns,
            },
        )
}

/// Mostly plausible candidates (so the guard rails are exercised on published entries), plus
/// fully arbitrary ones.
fn arb_candidate() -> impl Strategy<Value = IndicatorCandidate> {
    prop_oneof![3 => plausible_candidate(), 1 => wild_candidate()]
}

fn plausible_candidate() -> impl Strategy<Value = IndicatorCandidate> {
    let alg = prop::sample::select(vec![
        (HashAlgorithm::Md5, 32usize),
        (HashAlgorithm::Sha1, 40),
        (HashAlgorithm::Sha256, 64),
    ]);
    let indicator = prop_oneof![
        3 => arb_ip().prop_map(|value| IndicatorValue::Address { value }),
        1 => (arb_ip(), 16u8..=128).prop_map(|(a, p)| IndicatorValue::Network {
            value: Cidr::parse(&format!("{a}/{p}")).unwrap_or(Cidr::host(a)),
        }),
        1 => ("[a-z]{1,8}\\.(zz|example|local|corp)", hostile()).prop_map(|(h, path)| IndicatorValue::Url {
            value: format!("https://{h}/{path}"),
        }),
        1 => "[a-z]{1,8}(\\.[a-z]{1,8}){0,2}\\.(zz|test|arpa|internal)"
            .prop_map(|value| IndicatorValue::Domain { value }),
        1 => (alg, any::<[u8; 32]>()).prop_map(|((algorithm, len), b)| IndicatorValue::FileHash {
            algorithm,
            value: hex::encode(b).chars().cycle().take(len).collect(),
        }),
        1 => ("ja3|ja4|hassh", "[!-~]{1,40}")
            .prop_map(|(method, value)| IndicatorValue::ClientFingerprint { method, value }),
    ];
    let stage = prop::option::of(prop::sample::select(vec![
        ExploitStage::Check,
        ExploitStage::Trigger,
        ExploitStage::Execution,
    ]));
    let evidence = prop::collection::vec(
        (
            "sess-[a-z0-9]{1,6}",
            -100_000i64..0,
            stage,
            prop::bool::weighted(0.2),
        )
            .prop_map(|(session_id, off, stage, honey_credential)| EvidenceRef {
                session_id,
                observed_at: ts(off),
                stage,
                honey_credential,
                vulns: vec!["CVE-2024-0001".into()],
            }),
        1..4,
    );
    let class = prop::sample::select(vec![
        SourceClass::Unknown,
        SourceClass::ResearchScanner,
        SourceClass::CommodityBot,
        SourceClass::ExploitSprayer,
        SourceClass::Targeted,
    ]);
    (
        indicator,
        0u8..=100,
        -1_000_000i64..-10,
        1i64..100_000_000,
        class,
        evidence,
    )
        .prop_map(
            |(indicator, confidence, first, exp, source_class, evidence)| IndicatorCandidate {
                indicator,
                confidence,
                first_seen: ts(first),
                last_seen: ts(first / 2),
                expires: Some(ts(exp)),
                source_class,
                tags: ["t:1".to_owned()].into_iter().collect(),
                evidence,
            },
        )
}

fn wild_candidate() -> impl Strategy<Value = IndicatorCandidate> {
    let class = prop::sample::select(vec![
        SourceClass::Unknown,
        SourceClass::ResearchScanner,
        SourceClass::OwnTooling,
        SourceClass::CommodityBot,
        SourceClass::ExploitSprayer,
        SourceClass::HandsOnOperator,
        SourceClass::Targeted,
    ]);
    (
        arb_indicator(),
        0u8..=120,
        -1_000_000i64..1_000,
        -1_000_000i64..1_000,
        prop::option::of(-1_000i64..100_000_000),
        class,
        prop::collection::btree_set(prop_oneof!["[a-z0-9:=/_.-]{1,12}", hostile()], 0..4),
        prop::collection::vec(arb_evidence(), 0..4),
    )
        .prop_map(
            |(indicator, confidence, first, last, expires, source_class, tags, evidence)| {
                IndicatorCandidate {
                    indicator,
                    confidence,
                    first_seen: ts(first.min(last)),
                    last_seen: ts(last.max(first)),
                    expires: expires.map(ts),
                    source_class,
                    tags,
                    evidence,
                }
            },
        )
}

fn parse_csv(text: &str) -> Option<Vec<Vec<String>>> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut cell = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if quoted {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    cell.push('"');
                    chars.next();
                } else {
                    quoted = false;
                }
            } else {
                cell.push(c);
            }
            continue;
        }
        match c {
            '"' => quoted = true,
            ',' => row.push(std::mem::take(&mut cell)),
            '\r' => {}
            '\n' => {
                row.push(std::mem::take(&mut cell));
                rows.push(std::mem::take(&mut row));
            }
            c => cell.push(c),
        }
    }
    (!quoted).then_some(rows)
}

fn has_dangerous(s: &str) -> bool {
    s.chars().any(escape::is_dangerous_char)
}

// ---------------------------------------------------------------------------------------------
// escapers

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn truncate_and_visible(s in hostile(), max in 0usize..80) {
        let t = escape::truncate(&s, max);
        prop_assert!(t.len() <= max);
        if s.len() <= max { prop_assert_eq!(t.as_ref(), s.as_str()); }
        let v = escape::visible(&s, max);
        prop_assert!(v.len() <= max);
        prop_assert!(!has_dangerous(&v));
    }

    #[test]
    fn lossless_bytes_is_printable_and_injective(a in prop::collection::vec(any::<u8>(), 0..64),
                                                 b in prop::collection::vec(any::<u8>(), 0..64)) {
        let la = escape::lossless_bytes(&a);
        prop_assert!(!has_dangerous(&la));
        if a != b { prop_assert_ne!(la, escape::lossless_bytes(&b)); }
    }

    #[test]
    fn csv_cells(s in hostile(), max in 1usize..64) {
        let c = escape::csv_cell(&s, true, max);
        prop_assert!(c.starts_with('"') && c.ends_with('"') && c.len() >= 2);
        let rows = parse_csv(&c).unwrap();
        prop_assert_eq!(rows.len(), 0, "a cell never contains a line break");
        let inner = parse_csv(&format!("{c}\n")).unwrap();
        prop_assert_eq!(inner.len(), 1);
        prop_assert_eq!(inner[0].len(), 1, "a cell never splits");
        let content = &inner[0][0];
        prop_assert!(content.len() <= max);
        let first = content.chars().next();
        let trigger = matches!(first, Some('=' | '+' | '-' | '@' | '\t' | '\r' | '\u{ff1d}'));
        prop_assert!(!trigger, "unguarded {:?}", content);
    }

    #[test]
    fn syslog_fields(s in hostile(), max in 1usize..64) {
        let h = escape::syslog_header(&s, max);
        prop_assert!(!h.is_empty() && h.chars().count() <= max);
        prop_assert!(h.bytes().all(|b| (0x21..=0x7e).contains(&b)));
        let p = escape::syslog_param_value(&s, 256);
        let mut chars = p.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' => { prop_assert!(matches!(chars.next(), Some('\\' | '"' | ']'))); }
                '"' | ']' => prop_assert!(false, "unescaped {c} in {p:?}"),
                c => prop_assert!(!escape::is_dangerous_char(c)),
            }
        }
        prop_assert!(!escape::syslog_msg(&s, 256).contains(['\n', '\r']));
    }

    #[test]
    fn cef_fields(s in hostile()) {
        let h = escape::cef_header(&s, 256);
        let mut chars = h.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' => { prop_assert!(matches!(chars.next(), Some('\\' | '|'))); }
                '|' => prop_assert!(false, "unescaped pipe in {h:?}"),
                c => prop_assert!(!escape::is_dangerous_char(c)),
            }
        }
        let v = escape::cef_ext_value(&s, 256);
        let mut chars = v.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' => { prop_assert!(matches!(chars.next(), Some('\\' | '=' | 'n' | 'r'))); }
                '=' => prop_assert!(false, "unescaped = in {v:?}"),
                c => prop_assert!(!escape::is_dangerous_char(c)),
            }
        }
    }

    #[test]
    fn stix_literals_never_break_patterns(s in hostile()) {
        let p = format!("[url:value = {}]", escape::stix_string(&s));
        prop_assert!(stix::pattern_well_formed(&p), "{}", p);
        let fp = stix::pattern_for(&IndicatorValue::ClientFingerprint { method: s.clone(), value: s.clone() });
        prop_assert!(stix::pattern_well_formed(&fp), "{}", fp);
    }

    #[test]
    fn chat_markup(s in hostile()) {
        for out in [escape::slack(&s, 512), escape::html(&s, 512), escape::markdown(&s, 512)] {
            prop_assert!(!has_dangerous(&out));
            prop_assert!(!out.contains("@here") && !out.contains("@channel") && !out.contains("@everyone"));
        }
        let sl = escape::slack(&s, 512);
        prop_assert!(!sl.contains('<') && !sl.contains('>') && !sl.contains('`'));
        let h = escape::html(&s, 512);
        prop_assert!(!h.contains(['<', '>', '"', '\'']));
        // Markdown: every special character is preceded by a backslash.
        let md = escape::markdown(&s, 512);
        let mut prev_backslash = false;
        for c in md.chars() {
            if "`*_[]()<>#|~".contains(c) {
                prop_assert!(prev_backslash, "unescaped {} in {:?}", c, md);
            }
            prev_backslash = c == '\\' && !prev_backslash;
        }
    }

    #[test]
    fn defanging_and_json_lines(s in hostile()) {
        let _ = (escape::defang_url(&s), escape::defang_domain(&s), escape::defang_ip(&s));
        let line = escape::json_line_safe(serde_json::to_string(&s).unwrap());
        prop_assert!(!has_dangerous(&line));
        let back: String = serde_json::from_str(&line).unwrap();
        prop_assert_eq!(back, s);
    }
}

// ---------------------------------------------------------------------------------------------
// templates

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn templates_parse_and_render_anything(src in hostile(), data in arb_json()) {
        if let Ok(t) = Template::parse(&src) {
            let ctx = RenderContext::new(&data);
            for e in [Escaper::None, Escaper::Text, Escaper::Markdown, Escaper::Slack,
                      Escaper::Html, Escaper::SyslogMsg, Escaper::CefValue] {
                let out = t.render(&ctx, e);
                prop_assert!(out.len() <= TemplateLimits::default().max_output);
            }
        }
    }

    #[test]
    fn substitutions_are_escaped(v in hostile(), data in arb_json()) {
        let doc = json!({"v": v, "d": data});
        let ctx = RenderContext::new(&doc);
        let t = Template::parse("{{ v }}|{{ d | json }}|{{ d | first | default('x') | upper }}").unwrap();
        for (e, forbidden) in [
            (Escaper::Text, &['\n', '\r', '\u{2028}', '\u{202e}'][..]),
            (Escaper::SyslogMsg, &['\n', '\r', '\0'][..]),
            (Escaper::Html, &['<', '>', '"'][..]),
            (Escaper::Slack, &['<', '>'][..]),
        ] {
            let out = t.render(&ctx, e);
            prop_assert!(!out.contains(forbidden), "{:?}: {:?}", e, out);
        }
    }

    #[test]
    fn json_templates_render_valid_json(tpl in arb_json(), data in arb_json()) {
        if let Ok(t) = JsonTemplate::compile(&tpl) {
            let doc = json!({"item": data});
            let out = t.render(&RenderContext::new(&doc));
            let text = serde_json::to_string(&out).unwrap();
            prop_assert!(serde_json::from_str::<Value>(&text).is_ok());
        }
    }

    #[test]
    fn secrets_are_only_read_from_the_secret_map(name in "[a-z]{1,8}") {
        // A document field cannot impersonate a secret.
        let doc = json!({"secret": {name.clone(): "from-attacker"}});
        let t = Template::parse(&format!("{{{{ secret.{name} | default('none') }}}}")).unwrap();
        prop_assert_eq!(t.render(&RenderContext::new(&doc), Escaper::Text), "none");
    }
}

// ---------------------------------------------------------------------------------------------
// compiler and formats

fn policies() -> Vec<FeedPolicy> {
    let mut agg = blocking();
    agg.aggregation = Some(rsh_publish::policy::AggregationPolicy {
        ipv4_prefix: 24,
        ipv6_prefix: 64,
        min_addresses: 2,
    });
    let mut capped = indicator_set();
    capped.max_entries = Some(5);
    vec![blocking(), indicator_set(), agg, capped]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    #[test]
    fn guard_rails_hold_for_arbitrary_candidates(cands in prop::collection::vec(arb_candidate(), 0..24)) {
        let protected = builtin_protected_ranges();
        for policy in policies() {
            let compiler = FeedCompiler::new(policy.clone()).unwrap();
            let r = compiler.compile_at(&cands, now());
            let horizon = now().saturating_add(std::time::Duration::from_secs(policy.max_ttl_secs));
            // Every candidate is accounted for at most once among rejections.
            let mut idx: Vec<_> = r.rejected.iter().map(|x| x.index).collect();
            idx.sort_unstable();
            idx.dedup();
            prop_assert_eq!(idx.len(), r.rejected.len());
            prop_assert!(idx.iter().all(|i| *i < cands.len()));
            if let Some(cap) = policy.max_entries { prop_assert!(r.feed.entries.len() <= cap); }
            for e in &r.feed.entries {
                prop_assert!(e.expires > now() && e.expires <= horizon);
                prop_assert!(e.session_count >= 1);
                prop_assert!(policy.kinds.contains(&e.indicator.kind()));
                prop_assert!(e.confidence <= 100);
                let net = match &e.indicator {
                    IndicatorValue::Address { value } => Some(Cidr::host(*value)),
                    IndicatorValue::Network { value } => Some(*value),
                    _ => None,
                };
                if let Some(n) = net {
                    prop_assert!(!protected.iter().any(|p| p.network.overlaps(&n)), "{:?}", n);
                }
                if policy.purpose == FeedPurpose::Blocking {
                    prop_assert!(e.honey_credential || e.max_stage >= Some(ExploitStage::Trigger));
                    prop_assert!(e.source_class != SourceClass::ResearchScanner);
                }
                prop_assert!(e.source_class != SourceClass::OwnTooling);
            }
            // Deterministic whatever the order.
            let mut rev = cands.clone();
            rev.reverse();
            prop_assert_eq!(compiler.compile_at(&rev, now()).feed.to_json(), r.feed.to_json());
            check_formats(&r.feed)?;
        }
    }
}

fn check_formats(feed: &rsh_publish::CompiledFeed) -> Result<(), TestCaseError> {
    for kind in [
        PlainListKind::Addresses,
        PlainListKind::Urls,
        PlainListKind::Domains,
    ] {
        let r = plain::render(feed, &PlainListDescriptor::generic(kind)).unwrap();
        let text = String::from_utf8(r.bytes).unwrap();
        for line in text.lines().filter(|l| !l.starts_with('#')) {
            prop_assert!(
                line.bytes().all(|b| (0x21..=0x7e).contains(&b)),
                "{:?}",
                line
            );
        }
    }
    let csv =
        String::from_utf8(csvf::render(feed, &CsvDescriptor::default()).unwrap().bytes).unwrap();
    let rows = parse_csv(&csv).unwrap();
    prop_assert_eq!(rows.len(), feed.entries.len() + 1);
    for row in rows.iter().skip(1) {
        for cell in row {
            prop_assert!(
                !matches!(
                    cell.chars().next(),
                    Some('=' | '+' | '-' | '@' | '\t' | '\r')
                ),
                "{:?}",
                cell
            );
        }
    }
    let lines = String::from_utf8(jsonl::render(feed).bytes).unwrap();
    prop_assert!(!has_dangerous(&lines.replace('\n', "")));
    for l in lines.lines() {
        prop_assert!(serde_json::from_str::<Value>(l).is_ok());
    }
    let ns = Uuid::from_u128(1);
    let bundle = stix::render(feed, &StixDescriptor::new(ns, "p", ts(0))).unwrap();
    let v = stix::validate_bundle(&bundle);
    prop_assert!(v.is_empty(), "{:?}", v);
    let (m, _) = misp::render(feed, &MispDescriptor::new(ns, "org", ns)).unwrap();
    prop_assert!(serde_json::from_slice::<Value>(&m).is_ok());
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// sinks: message construction (no network)

static ENV: LazyLock<Arc<TestEnv>> = LazyLock::new(|| Arc::new(TestEnv::new(T0 as u64, 5)));

static SYSLOG: LazyLock<SyslogSink> = LazyLock::new(|| {
    let cfg = serde_json::from_value(json!({
        "name": "s", "host": "127.0.0.1", "port": 9, "transport": {"type": "tcp"},
        "hostname": "h", "body": {"type": "json"}, "max_message_bytes": 512,
        "sd_params": {"id": "{{ item_id }}", "t": "{{ item.title }}"}
    }))
    .unwrap();
    SyslogSink::new(cfg, ENV.clone()).unwrap()
});

static CEF: LazyLock<SyslogSink> = LazyLock::new(|| {
    let cfg = serde_json::from_value(json!({
        "name": "s", "host": "127.0.0.1", "port": 9, "transport": {"type": "tcp"},
        "body": {"type": "cef", "vendor": "v", "product": "p", "version": "1",
                 "extensions": {"msg": "{{ item.title }}", "x": "{{ item }}"}}
    }))
    .unwrap();
    SyslogSink::new(cfg, ENV.clone()).unwrap()
});

static CHAT: LazyLock<ChatSink> = LazyLock::new(|| {
    let cfg = serde_json::from_value(json!({
        "name": "c", "url": "https://chat.zz/hook", "markup": "slack",
        "template": "{{ item.title }} {{ item }}", "max_message_bytes": 300
    }))
    .unwrap();
    ChatSink::new(
        cfg,
        Arc::new(rsh_publish::secret::MapSecretResolver::new()),
        ENV.clone(),
    )
    .unwrap()
});

static WEBHOOK: LazyLock<WebhookSink> = LazyLock::new(|| {
    let cfg = serde_json::from_value(json!({"name": "w", "url": "https://hook.zz/"})).unwrap();
    WebhookSink::new(
        cfg,
        Arc::new(rsh_publish::secret::MapSecretResolver::new()),
        ENV.clone(),
    )
    .unwrap()
});

fn one(id: String, body: Value) -> Batch {
    Batch {
        id: "bt-1".into(),
        destination: "d".into(),
        attempt: 1,
        items: vec![DeliveryItem {
            id,
            kind: ItemKind::Alert,
            severity: None,
            body,
        }],
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn sink_messages_stay_in_their_frame(id in hostile(), title in hostile(), body in arb_json()) {
        let mut doc = json!({"title": title, "extra": body});
        if let Some(m) = doc.as_object_mut() { m.insert("n".into(), json!(1)); }
        let b = one(id, doc);
        for sink in [&*SYSLOG, &*CEF] {
            let m = sink.message(&b, &b.items[0], now());
            prop_assert!(m.len() <= 8192);
            prop_assert!(!m.contains(['\n', '\r', '\0']), "{:?}", m);
            let framed = format!("{} {m}", m.len());
            let (frames, rest) = parse_octet_counted(framed.as_bytes()).unwrap();
            prop_assert_eq!(frames.len(), 1);
            prop_assert!(rest.is_empty());
        }
        let m = SYSLOG.message(&b, &b.items[0], now());
        prop_assert!(m.len() <= 512);
        prop_assert!(parse_sd_params(&m).is_some(), "{}", m);
        let chat: Value = serde_json::from_slice(&CHAT.message(&b, 0).unwrap()).unwrap();
        let text = chat["text"].as_str().unwrap();
        prop_assert!(text.len() <= 300 && !text.contains('<') && !text.contains("@here"));
        let hook = WEBHOOK.body(&b, now());
        prop_assert!(!has_dangerous(std::str::from_utf8(&hook).unwrap()));
        let back: Value = serde_json::from_slice(&hook).unwrap();
        prop_assert_eq!(&back["items"][0], &b.items[0].body);
    }
}

// ---------------------------------------------------------------------------------------------
// parsers fed arbitrary input

static TAXII_CFG: LazyLock<TaxiiConfig> = LazyLock::new(|| {
    serde_json::from_value(json!({
        "title": "t",
        "api_roots": [{"name": "r", "title": "r", "collections": [
            {"id": "9a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d", "title": "c"}]}]
    }))
    .unwrap()
});

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn parsers_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..512), s in hostile()) {
        let _ = parse_octet_counted(&bytes);
        let _ = parse_sd_params(&s);
        let _ = Timestamp::parse_rfc3339(&s);
        let _ = Timestamp::parse_http_date(&s);
        let _ = parse_retry_after(&s, now());
        let _ = Cidr::parse(&s);
        let _ = read_archive(&bytes);
        prop_assert!(verify_package(&bytes).is_err() || bytes.len() >= 512);
        let _ = serde_json::from_slice::<IndicatorCandidate>(&bytes);
        let _ = serde_json::from_slice::<FeedPolicy>(&bytes);
        let _ = rsh_publish::CompiledFeed::from_json(&bytes);
        let _ = stix::validate_bundle(&bytes);
        let _ = stix::pattern_well_formed(&s);
        prop_assert!(!verify_signature(b"k", &s, &bytes, &s, T0, 300) || s.starts_with("sha256="));
        let mut store = MemoryStore::new();
        let _ = store.add_bundle("r", Uuid::from_u128(1), &bytes, now());
    }

    #[test]
    fn taxii_handles_any_request(method in prop::sample::select(vec!["GET", "HEAD", "POST", "DELETE", ""]),
                                 path in prop_oneof![hostile(), "/r/collections/9a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d/(objects|manifest)/([a-z-]{0,20}/)?"],
                                 query in hostile(),
                                 accept in prop::option::of(hostile())) {
        let store = MemoryStore::new();
        let r = taxii::handle(&TAXII_CFG, &store, &TaxiiRequest {
            method, path: &path, query: &query, accept: accept.as_deref(),
        });
        prop_assert!([200, 400, 403, 404, 405, 406].contains(&r.status), "{}", r.status);
        if method != "HEAD" { prop_assert!(r.json().is_some()); }
    }

    #[test]
    fn timestamps_round_trip(ms in any::<i64>()) {
        let t = Timestamp::from_unix_millis(ms);
        prop_assert_eq!(Timestamp::parse_rfc3339(&t.to_rfc3339()).unwrap(), t);
    }

    #[test]
    fn opsec_never_leaks_sensitive_strings(doc in arb_json(), pre in hostile(), post in hostile()) {
        let p = OpsecPolicy {
            sensitive_strings: vec!["zq9-decoy".into()],
            ..OpsecPolicy::strict_default()
        };
        let f = p.compile();
        let wrapped = json!({"a": doc, "b": format!("{pre}ZQ9-Decoy{post}"), format!("k-zq9-decoy-{pre}"): 1});
        let out = f.apply(&wrapped).to_string().to_ascii_lowercase();
        prop_assert!(!out.contains("zq9-decoy"), "{}", out);
    }
}

proptest! {
    /// Anything that looks encoded is read without trouble, and a protected name survives
    /// neither base64 nor hexadecimal, whatever stands around it.
    #[test]
    fn a_name_does_not_leave_encoded(
        before in "[ -~]{0,40}",
        after in "[ -~]{0,40}",
        noise in "[0-9a-fA-F:= +/]{0,80}",
        wide in any::<bool>(),
        as_hex in any::<bool>(),
    ) {
        use base64::Engine as _;
        let filter = OpsecPolicy {
            sensitive_strings: vec!["edge-fw-01".into()],
            ..OpsecPolicy::none()
        }
        .compile();
        let _ = filter.scrub(&noise);
        let name: Vec<u8> = if wide {
            "edge-fw-01".encode_utf16().flat_map(u16::to_le_bytes).collect()
        } else {
            b"edge-fw-01".to_vec()
        };
        let encoded = if as_hex {
            name.iter().map(|b| format!("{b:02x}")).collect::<String>()
        } else {
            base64::engine::general_purpose::STANDARD.encode(&name)
        };
        let out = filter.scrub(&format!("{before} {encoded} {after}"));
        prop_assert!(!out.contains(&encoded), "{out}");
        let crowded = filter.scrub(&format!("{} {} {}", noise, encoded, noise));
        prop_assert!(!crowded.contains(&encoded), "{}", crowded);
    }
}
