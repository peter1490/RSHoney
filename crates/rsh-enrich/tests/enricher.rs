//! End-to-end enrichment: caches, coalescing, deny-lists, reverse DNS, databases and lists.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{MmdbBuilder, asn_record, city_record, ip};
use rsh_base::TestEnv;
use rsh_enrich::listfmt::{ListFormat, ParseLimits, list_from_text};
use rsh_enrich::mmdb::{AsnFields, GeoFields, MmdbConfig};
use rsh_enrich::{
    Classification, Depth, EnrichConfig, Enricher, ListClass, ListMeta, MemoryCacheStore,
    MockProvider, MockResolver, NameRule, ProviderAnswer, ProviderFacts, ProviderPolicy,
    ProviderState, ProvidersConfig, RdnsConfig, RdnsStatus, SkipReason, SourceKind,
};

fn providers_on() -> EnrichConfig {
    EnrichConfig {
        providers: ProvidersConfig {
            enabled: true,
            // The documentation addresses stand in for public sources here.
            send_documentation: true,
            ..ProvidersConfig::default()
        },
        ..EnrichConfig::default()
    }
}

fn policy() -> ProviderPolicy {
    ProviderPolicy {
        enabled: true,
        burst: 1_000,
        rate_per_sec: 1_000.0,
        ttl_secs: 3_600,
        negative_ttl_secs: 600,
        ..ProviderPolicy::default()
    }
}

fn found(tags: &[&str]) -> ProviderAnswer {
    ProviderAnswer::Found {
        facts: ProviderFacts {
            classification: Some(Classification::Suspicious),
            tags: tags.iter().map(|t| t.to_string()).collect(),
            confidence: Some(0.5),
            classes: vec![ListClass::Proxy],
            ..ProviderFacts::default()
        },
    }
}

fn meta(name: &str, class: ListClass) -> ListMeta {
    ListMeta {
        name: name.into(),
        source: format!("test:{name}"),
        class,
        updated_at: Some(time::macros::datetime!(2025-12-31 00:00 UTC)),
        label: None,
        reason: None,
    }
}

fn list(name: &str, class: ListClass, text: &str) -> rsh_enrich::NetList {
    list_from_text(
        meta(name, class),
        text,
        ListFormat::Auto,
        &ParseLimits::default(),
    )
    .0
}

#[tokio::test]
async fn provider_cache_ttl_follows_test_env() {
    let env = Arc::new(TestEnv::default());
    let mock = Arc::new(MockProvider::new("rep"));
    mock.set_default(Ok(found(&["scanner"])));
    let e = Enricher::builder(providers_on(), env.clone())
        .provider(mock.clone(), policy())
        .build()
        .expect("build");
    let a = e.enrich_full(ip("203.0.113.5"), None).await;
    assert_eq!(a.depth, Depth::Full);
    assert!(matches!(
        a.provider_status[0].state,
        ProviderState::Found {
            from_cache: false,
            ..
        }
    ));
    assert!(a.classes.proxy);
    assert_eq!(
        a.provider_facts[0].provenance.source.kind,
        SourceKind::Provider
    );
    assert_eq!(a.provider_facts[0].provenance.age_secs, Some(0));

    env.advance(Duration::from_secs(1_800));
    let b = e.enrich_full(ip("203.0.113.5"), None).await;
    assert!(matches!(
        b.provider_status[0].state,
        ProviderState::Found {
            from_cache: true,
            ..
        }
    ));
    assert!(b.provider_facts[0].from_cache);
    assert_eq!(b.provider_facts[0].provenance.age_secs, Some(1_800));
    assert_eq!(mock.calls(), 1);

    // The fast path sees the cached answer without any call.
    let fast = e.enrich_fast(ip("203.0.113.5"), None);
    assert_eq!(fast.provider_facts.len(), 1);
    assert_eq!(mock.calls(), 1);

    env.advance(Duration::from_secs(1_801));
    let c = e.enrich_full(ip("203.0.113.5"), None).await;
    assert!(matches!(
        c.provider_status[0].state,
        ProviderState::Found {
            from_cache: false,
            ..
        }
    ));
    assert_eq!(mock.calls(), 2);
}

#[tokio::test]
async fn negative_answers_are_cached_for_their_own_ttl() {
    let env = Arc::new(TestEnv::default());
    let mock = Arc::new(MockProvider::new("rep"));
    let e = Enricher::builder(providers_on(), env.clone())
        .provider(mock.clone(), policy())
        .build()
        .expect("build");
    for _ in 0..3 {
        let ctx = e.enrich_full(ip("203.0.113.6"), None).await;
        assert!(matches!(
            ctx.provider_status[0].state,
            ProviderState::NotFound { .. }
        ));
    }
    assert_eq!(mock.calls(), 1);
    env.advance(Duration::from_secs(601));
    e.enrich_full(ip("203.0.113.6"), None).await;
    assert_eq!(mock.calls(), 2);

    // Failures are not cached.
    mock.set_answer(
        ip("203.0.113.7"),
        Err(rsh_enrich::ProviderError::Http { status: 500 }),
    );
    e.enrich_full(ip("203.0.113.7"), None).await;
    e.enrich_full(ip("203.0.113.7"), None).await;
    assert_eq!(mock.calls(), 4);
}

#[tokio::test]
async fn burst_from_one_address_triggers_one_lookup() {
    let env = Arc::new(TestEnv::default());
    let (mock, gate) = MockProvider::gated("rep");
    let mock = Arc::new(mock);
    mock.set_default(Ok(found(&["burst"])));
    let resolver = Arc::new(MockResolver::new());
    resolver.set_ptr(ip("203.0.113.9"), Ok(vec!["host.example".into()]));
    let e = Enricher::builder(providers_on(), env)
        .provider(mock.clone(), policy())
        .resolver(resolver.clone())
        .build()
        .expect("build");
    let mut tasks = Vec::new();
    for _ in 0..32 {
        let e = e.clone();
        tasks.push(tokio::spawn(async move {
            e.enrich_full_within(ip("203.0.113.9"), None, Duration::from_secs(30))
                .await
        }));
    }
    while mock.in_flight() == 0 {
        tokio::task::yield_now().await;
    }
    // While the lookup is held, the fast path reports it as pending.
    let fast = e.enrich_fast(ip("203.0.113.9"), None);
    assert_eq!(fast.provider_status[0].state, ProviderState::Pending);
    gate.close();
    for t in tasks {
        let ctx = t.await.expect("task");
        assert_eq!(ctx.provider_facts.len(), 1);
        assert_eq!(ctx.provider_facts[0].facts.tags, vec!["burst"]);
    }
    assert_eq!(mock.calls(), 1);
    assert_eq!(resolver.reverse_calls(), 1);
}

#[tokio::test]
async fn deadline_returns_pending_and_cache_fills_later() {
    let env = Arc::new(TestEnv::default());
    let (mock, gate) = MockProvider::gated("slow");
    let mock = Arc::new(mock);
    mock.set_default(Ok(found(&["late"])));
    let e = Enricher::builder(providers_on(), env)
        .provider(mock.clone(), policy())
        .build()
        .expect("build");
    let ctx = e
        .enrich_full_within(ip("203.0.113.10"), None, Duration::from_millis(30))
        .await;
    assert_eq!(ctx.provider_status[0].state, ProviderState::Pending);
    gate.close();
    let mut cached = false;
    for _ in 0..100 {
        if !e
            .enrich_fast(ip("203.0.113.10"), None)
            .provider_facts
            .is_empty()
        {
            cached = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(cached, "the abandoned lookup filled the cache");
    assert_eq!(mock.calls(), 1);
}

#[tokio::test]
async fn own_ranges_and_non_public_addresses_never_reach_providers() {
    let env = Arc::new(TestEnv::default());
    let mock = Arc::new(MockProvider::new("rep"));
    let mut cfg = providers_on();
    cfg.providers.never_send = vec!["192.0.2.128/25".parse().expect("net")];
    cfg.providers.send_non_public = false;
    let e = Enricher::builder(cfg, env)
        .provider(mock.clone(), policy())
        .list(list(
            "own-public",
            ListClass::OwnNetwork,
            "198.51.100.0/24\n",
        ))
        .list(list("our-scanners", ListClass::OwnTooling, "192.0.2.10\n"))
        .list(list("tor", ListClass::Tor, "198.51.100.66\n203.0.113.66\n"))
        .build()
        .expect("build");

    let cases = [
        (
            "198.51.100.66",
            SkipReason::DenyListed {
                list: "own-public".into(),
            },
        ),
        (
            "::ffff:198.51.100.1",
            SkipReason::DenyListed {
                list: "own-public".into(),
            },
        ),
        (
            "192.0.2.10",
            SkipReason::DenyListed {
                list: "our-scanners".into(),
            },
        ),
        (
            "192.0.2.200",
            SkipReason::DenyListed {
                list: "never_send:192.0.2.128/25".into(),
            },
        ),
        ("10.20.30.40", SkipReason::NonPublic),
        ("fe80::1", SkipReason::NonPublic),
    ];
    for (addr, reason) in &cases {
        let ctx = e.enrich_full(ip(addr), None).await;
        assert_eq!(
            ctx.provider_status[0].state,
            ProviderState::Skipped {
                reason: reason.clone()
            },
            "{addr}"
        );
        assert_eq!(e.provider_permission(ip(addr)), Err(reason.clone()));
        let fast = e.enrich_fast(ip(addr), None);
        assert_eq!(
            fast.provider_status[0].state,
            ProviderState::Skipped {
                reason: reason.clone()
            }
        );
    }
    let internal = e.enrich_fast(ip("10.20.30.40"), None);
    assert!(internal.classes.internal);
    assert_eq!(
        internal.provenance["classes.internal"].source.kind,
        SourceKind::Builtin
    );
    let own = e.enrich_fast(ip("198.51.100.66"), None);
    assert!(own.classes.own_network && own.classes.tor && own.is_block_exempt());

    assert_eq!(mock.calls(), 0, "no deny-listed address was sent");
    e.enrich_full(ip("203.0.113.66"), None).await;
    assert_eq!(mock.seen(), vec![ip("203.0.113.66")]);
}

#[tokio::test]
async fn providers_are_off_by_default() {
    let env = Arc::new(TestEnv::default());
    let mock = Arc::new(MockProvider::new("rep"));
    // Master switch off, even with an enabled provider policy.
    let e = Enricher::builder(EnrichConfig::default(), env.clone())
        .provider(mock.clone(), policy())
        .build()
        .expect("build");
    let ctx = e.enrich_full(ip("203.0.113.1"), None).await;
    assert_eq!(
        ctx.provider_status[0].state,
        ProviderState::Skipped {
            reason: SkipReason::Disabled
        }
    );
    // Master switch on, provider policy default (disabled).
    let e = Enricher::builder(providers_on(), env)
        .provider(mock.clone(), ProviderPolicy::default())
        .build()
        .expect("build");
    let ctx = e.enrich_full(ip("203.0.113.1"), None).await;
    assert_eq!(
        ctx.provider_status[0].state,
        ProviderState::Skipped {
            reason: SkipReason::Disabled
        }
    );
    assert_eq!(mock.calls(), 0);
}

fn rdns_config() -> EnrichConfig {
    EnrichConfig {
        rdns: RdnsConfig {
            positive_ttl_secs: 100,
            negative_ttl_secs: 10,
            ..RdnsConfig::default()
        },
        name_rules: vec![NameRule {
            name: "example-research".into(),
            pattern: r"^scan-\d+\.research\.example$".into(),
            class: ListClass::ResearchScanner,
            label: Some("Example Research".into()),
            require_forward_confirmed: true,
        }],
        ..EnrichConfig::default()
    }
}

#[tokio::test]
async fn reverse_dns_with_confirmation_rules_and_cache() {
    let env = Arc::new(TestEnv::default());
    let r = Arc::new(MockResolver::new());
    r.set_ptr(
        ip("192.0.2.10"),
        Ok(vec!["scan-1.research.example.".into()]),
    );
    r.set_forward("scan-1.research.example", Ok(vec![ip("192.0.2.10")]));
    // An attacker naming their address like a research scanner: no forward confirmation.
    r.set_ptr(
        ip("203.0.113.66"),
        Ok(vec!["scan-2.research.example".into()]),
    );
    r.set_forward("scan-2.research.example", Ok(vec![ip("192.0.2.11")]));
    let e = Enricher::builder(rdns_config(), env.clone())
        .resolver(r.clone())
        .build()
        .expect("build");

    let real = e.enrich_full(ip("192.0.2.10"), None).await;
    let rd = real.reverse_dns.as_ref().expect("rdns");
    assert_eq!(rd.name.as_deref(), Some("scan-1.research.example"));
    assert!(rd.forward_confirmed);
    assert!(real.classes.research_scanner);
    assert!(real.is_block_exempt());
    assert_eq!(
        real.provenance["classes.research_scanner"].source.kind,
        SourceKind::NameRule
    );
    assert_eq!(
        real.provenance["reverse_dns.name"].source.kind,
        SourceKind::ReverseDns
    );

    let spoof = e.enrich_full(ip("203.0.113.66"), None).await;
    let rd = spoof.reverse_dns.as_ref().expect("rdns");
    assert_eq!(rd.name.as_deref(), Some("scan-2.research.example"));
    assert!(
        !rd.forward_confirmed,
        "forward lookup does not return the address"
    );
    assert!(!spoof.classes.research_scanner);
    assert!(!spoof.is_block_exempt());

    // Cached for the positive TTL.
    let calls = r.reverse_calls();
    e.enrich_full(ip("192.0.2.10"), None).await;
    assert_eq!(r.reverse_calls(), calls);
    let fast = e.enrich_fast(ip("192.0.2.10"), None);
    assert!(fast.classes.research_scanner);
    env.advance(Duration::from_secs(101));
    e.enrich_full(ip("192.0.2.10"), None).await;
    assert_eq!(r.reverse_calls(), calls + 1);

    // "No name" is cached for the negative TTL.
    let before = r.reverse_calls();
    let none = e.enrich_full(ip("192.0.2.99"), None).await;
    assert_eq!(
        none.reverse_dns.as_ref().map(|r| r.status),
        Some(RdnsStatus::NoName)
    );
    e.enrich_full(ip("192.0.2.99"), None).await;
    assert_eq!(r.reverse_calls(), before + 1);
    env.advance(Duration::from_secs(11));
    e.enrich_full(ip("192.0.2.99"), None).await;
    assert_eq!(r.reverse_calls(), before + 2);
}

#[tokio::test]
async fn hint_is_reported_unconfirmed_on_the_fast_path() {
    let env = Arc::new(TestEnv::default());
    let r = Arc::new(MockResolver::new());
    r.set_forward("scan-3.research.example", Ok(vec![ip("192.0.2.12")]));
    let e = Enricher::builder(rdns_config(), env)
        .resolver(r.clone())
        .build()
        .expect("build");
    let fast = e.enrich_fast(ip("192.0.2.12"), Some("SCAN-3.research.example."));
    let rd = fast.reverse_dns.as_ref().expect("rdns");
    assert!(rd.from_hint && !rd.forward_confirmed);
    assert_eq!(rd.status, RdnsStatus::NotLookedUp);
    assert!(!fast.classes.research_scanner);
    assert_eq!(r.forward_calls(), 0);

    let full = e
        .enrich_full(ip("192.0.2.12"), Some("scan-3.research.example"))
        .await;
    let rd = full.reverse_dns.as_ref().expect("rdns");
    assert!(rd.from_hint && rd.forward_confirmed);
    assert!(full.classes.research_scanner);
    assert_eq!(
        full.provenance["reverse_dns.name"].source.kind,
        SourceKind::Hint
    );
    assert_eq!(r.reverse_calls(), 0, "a hint replaces the PTR query");
}

#[tokio::test]
async fn external_store_is_shared_between_enrichers() {
    let env = Arc::new(TestEnv::default());
    let store = Arc::new(MemoryCacheStore::new(100, env.clone()));
    let m1 = Arc::new(MockProvider::new("rep"));
    m1.set_default(Ok(found(&["shared"])));
    let m2 = Arc::new(MockProvider::new("rep"));
    let build = |m: Arc<MockProvider>| {
        Enricher::builder(providers_on(), env.clone())
            .provider(m, policy())
            .cache_store(store.clone())
            .build()
            .expect("build")
    };
    let (e1, e2) = (build(m1.clone()), build(m2.clone()));
    e1.enrich_full(ip("203.0.113.20"), None).await;
    env.advance(Duration::from_secs(100));
    let ctx = e2.enrich_full(ip("203.0.113.20"), None).await;
    assert_eq!(ctx.provider_facts[0].facts.tags, vec!["shared"]);
    assert!(ctx.provider_facts[0].from_cache);
    assert_eq!(ctx.provider_facts[0].provenance.age_secs, Some(100));
    assert_eq!((m1.calls(), m2.calls()), (1, 0));
    assert_eq!(store.len(), 1);
}

#[tokio::test]
async fn databases_lists_and_allow_list_with_provenance() {
    let dir = tempfile::tempdir().expect("tempdir");
    let city = dir.path().join("city.mmdb");
    let asn = dir.path().join("asn.mmdb");
    let mut b = MmdbBuilder::new("Test-City", 1_764_547_200);
    b.insert(
        "203.0.113.0/24",
        city_record("NL", "NH", "Amsterdam", 52.37, 4.89, 20),
    );
    std::fs::write(&city, b.build()).expect("write");
    let mut b = MmdbBuilder::new("Test-ASN", 1_765_152_000);
    b.insert("203.0.113.0/25", asn_record(64500, "Example Hosting"));
    std::fs::write(&asn, b.build()).expect("write");

    let cfg = EnrichConfig {
        databases: vec![
            MmdbConfig {
                name: "city".into(),
                path: city,
                max_bytes: 1 << 20,
                verify_on_load: true,
                geo: Some(GeoFields::default()),
                asn: None,
                classes: vec![],
            },
            MmdbConfig {
                name: "asn".into(),
                path: asn,
                max_bytes: 1 << 20,
                verify_on_load: true,
                geo: None,
                asn: Some(AsnFields::default()),
                classes: vec![],
            },
        ],
        ..EnrichConfig::default()
    };
    let mut allow = meta("allow-partners", ListClass::Allow);
    allow.reason = Some("partner monitoring service".into());
    let env = Arc::new(TestEnv::new(1_765_756_800, 1));
    let e = Enricher::builder(cfg, env)
        .load_configured()
        .expect("load")
        .list(
            list_from_text(
                allow,
                "203.0.113.64/26\n",
                ListFormat::Auto,
                &ParseLimits::default(),
            )
            .0,
        )
        .list(list("hosting-asns", ListClass::Hosting, "AS64500\n"))
        .list(list("cdn", ListClass::Cdn, "198.51.100.0/24\n"))
        .build()
        .expect("build");

    let ctx = e.enrich_fast(ip("203.0.113.70"), None);
    let geo = ctx.geo.as_ref().expect("geo");
    assert_eq!(geo.country_iso.as_deref(), Some("NL"));
    assert_eq!(geo.city.as_deref(), Some("Amsterdam"));
    let net = ctx.network.as_ref().expect("network");
    assert_eq!(net.asn, Some(64500));
    assert_eq!(net.organisation.as_deref(), Some("Example Hosting"));
    assert_eq!(net.prefix, Some("203.0.113.0/25".parse().expect("net")));

    let p = &ctx.provenance["geo.country_iso"];
    assert_eq!(p.source.name, "city");
    assert_eq!(p.as_of.map(|t| t.unix_timestamp()), Some(1_764_547_200));
    assert_eq!(p.age_secs, Some(1_765_756_800 - 1_764_547_200));
    assert_eq!(ctx.provenance["network.asn"].source.name, "asn");

    // Hosting via the ASN list, allow-list with its reason.
    assert!(ctx.classes.hosting);
    assert_eq!(
        ctx.provenance["classes.hosting"].source.name,
        "hosting-asns"
    );
    assert_eq!(ctx.allow_list.len(), 1);
    assert_eq!(
        ctx.allow_list[0].reason.as_deref(),
        Some("partner monitoring service")
    );
    assert!(ctx.is_allow_listed() && ctx.is_block_exempt());
    assert_eq!(ctx.provenance["allow_list"].source.kind, SourceKind::List);

    let cdn = e.enrich_fast(ip("198.51.100.1"), None);
    assert!(cdn.classes.cdn && cdn.is_block_exempt() && !cdn.is_allow_listed());
    assert!(cdn.geo.is_none() && cdn.network.is_none());

    // Lists can be replaced at runtime.
    e.replace_lists(rsh_enrich::ListEngine::empty());
    assert!(!e.enrich_fast(ip("198.51.100.1"), None).classes.cdn);

    let json = serde_json::to_value(&ctx).expect("json");
    assert_eq!(json["allow_list"][0]["list"], "allow-partners");
    assert_eq!(json["network"]["asn"], 64500);
}

#[tokio::test]
async fn fast_path_makes_no_network_calls() {
    let env = Arc::new(TestEnv::default());
    let mock = Arc::new(MockProvider::new("rep"));
    let r = Arc::new(MockResolver::new());
    let e = Enricher::builder(providers_on(), env)
        .provider(mock.clone(), policy())
        .resolver(r.clone())
        .build()
        .expect("build");
    let ctx = e.enrich_fast(ip("203.0.113.30"), None);
    assert_eq!(ctx.depth, Depth::Fast);
    assert_eq!(ctx.provider_status[0].state, ProviderState::NotFetched);
    assert!(ctx.reverse_dns.is_none());
    assert_eq!((mock.calls(), r.reverse_calls()), (0, 0));

    assert!(e.prefetch(ip("203.0.113.30"), None));
    for _ in 0..100 {
        if mock.calls() == 1 && r.reverse_calls() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!((mock.calls(), r.reverse_calls()), (1, 1));
}

#[test]
fn duplicate_provider_names_are_rejected() {
    let env = Arc::new(TestEnv::default());
    let err = Enricher::builder(EnrichConfig::default(), env)
        .provider(Arc::new(MockProvider::new("a")), ProviderPolicy::default())
        .provider(Arc::new(MockProvider::new("a")), ProviderPolicy::default())
        .build()
        .expect_err("duplicate");
    assert!(err.to_string().contains("duplicate provider"));
}

#[tokio::test]
async fn huge_deadline_does_not_overflow() {
    let env = Arc::new(TestEnv::default());
    let mock = Arc::new(MockProvider::new("rep"));
    let e = Enricher::builder(providers_on(), env)
        .provider(mock.clone(), policy())
        .build()
        .expect("build");
    let ctx = e
        .enrich_full_within(ip("203.0.113.40"), None, Duration::MAX)
        .await;
    assert!(matches!(
        ctx.provider_status[0].state,
        ProviderState::NotFound { .. }
    ));
}

#[tokio::test]
async fn addresses_that_embed_or_denote_internal_ones_never_reach_providers() {
    let env = Arc::new(TestEnv::default());
    let m = Arc::new(MockProvider::new("rep"));
    m.set_default(Ok(ProviderAnswer::NotFound));
    let mut cfg = providers_on();
    cfg.providers.send_documentation = false;
    let e = Enricher::builder(cfg, env.clone())
        .provider(
            m.clone(),
            ProviderPolicy {
                enabled: true,
                burst: 1_000,
                rate_per_sec: 1_000.0,
                ..ProviderPolicy::default()
            },
        )
        .build()
        .expect("build");
    for a in [
        "10.1.2.3",
        "::ffff:10.0.0.1",
        "::10.0.0.1",
        "::ffff:0:10.0.0.1",
        "64:ff9b::a00:1",
        "64:ff9b::808:808",
        "64:ff9b:1::a00:1",
        "2002:a00:1::1",
        "2002:808:808::1",
        "2001:0:a00:1::1",
        "fec0::1",
        "fd00::1",
        "198.18.0.1",
        "2001:2::1",
        "192.0.2.1",
        "198.51.100.1",
        "203.0.113.1",
        "2001:db8::1",
        "3fff::1",
    ] {
        let context = e.enrich_full(ip(a), None).await;
        assert!(context.provider_facts.is_empty(), "{a}");
    }
    assert_eq!(m.seen(), Vec::<std::net::IpAddr>::new());
    for a in ["8.8.8.8", "::ffff:9.9.9.9", "2a00:1450::1"] {
        e.enrich_full(ip(a), None).await;
    }
    assert_eq!(m.seen(), ["8.8.8.8", "9.9.9.9", "2a00:1450::1"].map(ip));
}
