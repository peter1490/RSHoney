//! Each detector with a positive stream, a negative stream and a stream just under
//! threshold, under `rsh_base::TestEnv`.

mod common;

use std::net::IpAddr;

use common::*;
use rsh_base::TestEnv;
use rsh_credintel::*;

fn of_kind(f: &[Finding], kind: FindingKind, variant: Option<FindingVariant>) -> Vec<Finding> {
    f.iter()
        .filter(|x| x.kind == kind && (variant.is_none() || x.variant == variant))
        .cloned()
        .collect()
}

fn run(
    engine: &CredIntel,
    env: &TestEnv,
    attempts: &[(IpAddr, String, String)],
    gap_secs: u64,
) -> Vec<Finding> {
    let mut all = Vec::new();
    for (src, u, p) in attempts {
        let out = engine.observe(obs(env, *src, u, p), env).expect("observe");
        all.extend(out.findings);
        tick(env, gap_secs);
    }
    all
}

/// Only per-source burst detection (no low-and-slow, no distributed).
fn burst_only() -> CredIntelConfig {
    let mut c = CredIntelConfig::default();
    c.detection.low_and_slow = false;
    c.detection.distributed.enabled = false;
    c
}

// ----------------------------------------------------------------------------- brute force

fn brute(n: usize, src: IpAddr) -> Vec<(IpAddr, String, String)> {
    (0..n)
        .map(|i| (src, "root".to_owned(), format!("guess{i}")))
        .collect()
}

#[test]
fn brute_force_positive_negative_and_just_under() {
    let env = test_env();
    let (e, _) = engine_with(&env, burst_only());
    let f = run(&e, &env, &brute(25, ip(1)), 5);
    let bf = of_kind(&f, FindingKind::BruteForce, Some(FindingVariant::Burst));
    assert_eq!(
        bf.len(),
        1,
        "fires once, then waits for the re-alert interval"
    );
    let b = bf.first().expect("finding");
    assert_eq!(b.counts.get("distinct_secrets_for_user"), Some(&20));
    assert_eq!(b.entities.usernames, vec!["root".to_owned()]);
    assert_eq!(b.entities.source_ips, vec![ip(1)]);
    assert_eq!(b.severity, Severity::Low);
    assert!(b.window.is_some_and(|w| w.start <= w.end));
    assert!(!b.evidence.is_empty());
    assert!(of_kind(&f, FindingKind::PasswordSpraying, None).is_empty());
    assert!(of_kind(&f, FindingKind::CredentialStuffing, None).is_empty());

    let env = test_env();
    let (e, _) = engine_with(&env, burst_only());
    let f = run(&e, &env, &brute(19, ip(1)), 5);
    assert!(
        of_kind(&f, FindingKind::BruteForce, None).is_empty(),
        "19 < 20"
    );

    // Negative: the same password repeated is a retry, not brute force.
    let env = test_env();
    let (e, _) = engine_with(&env, burst_only());
    let same: Vec<_> = (0..40)
        .map(|_| (ip(1), "root".to_owned(), "same".to_owned()))
        .collect();
    assert!(run(&e, &env, &same, 5).is_empty());

    // Negative: attempts spread beyond the window do not accumulate.
    let env = test_env();
    let (e, _) = engine_with(&env, burst_only());
    let f = run(&e, &env, &brute(25, ip(1)), 400);
    assert!(of_kind(&f, FindingKind::BruteForce, None).is_empty());
}

// ----------------------------------------------------------------------------- spraying

fn spray(users: usize, src: IpAddr, password: &str) -> Vec<(IpAddr, String, String)> {
    (0..users)
        .map(|i| (src, format!("user{i}"), password.to_owned()))
        .collect()
}

#[test]
fn spraying_positive_negative_and_just_under() {
    let env = test_env();
    let (e, _) = engine_with(&env, burst_only());
    let f = run(&e, &env, &spray(12, ip(2), "Winter2026!"), 10);
    let sp = of_kind(
        &f,
        FindingKind::PasswordSpraying,
        Some(FindingVariant::Burst),
    );
    assert_eq!(sp.len(), 1);
    let s = sp.first().expect("finding");
    assert_eq!(s.counts.get("users_for_secret"), Some(&10));
    assert_eq!(s.entities.secret_hashes.len(), 1);
    assert!(of_kind(&f, FindingKind::BruteForce, None).is_empty());

    let env = test_env();
    let (e, _) = engine_with(&env, burst_only());
    let f = run(&e, &env, &spray(9, ip(2), "Winter2026!"), 10);
    assert!(
        of_kind(&f, FindingKind::PasswordSpraying, None).is_empty(),
        "9 < 10"
    );

    // Negative: many users, each with its own password (ratio users/secrets = 1).
    let env = test_env();
    let (e, _) = engine_with(&env, burst_only());
    let distinct: Vec<_> = (0..15)
        .map(|i| (ip(2), format!("user{i}"), format!("pw{i}")))
        .collect();
    assert!(
        of_kind(
            &run(&e, &env, &distinct, 10),
            FindingKind::PasswordSpraying,
            None
        )
        .is_empty()
    );

    // Negative: the user/secret ratio is below 3 (a dictionary run across users).
    let env = test_env();
    let (e, _) = engine_with(&env, burst_only());
    let mut dict = Vec::new();
    for u in 0..12 {
        for p in 0..5 {
            dict.push((ip(2), format!("user{u}"), format!("word{p}")));
        }
    }
    assert!(
        of_kind(
            &run(&e, &env, &dict, 1),
            FindingKind::PasswordSpraying,
            None
        )
        .is_empty()
    );
}

#[test]
fn spraying_real_accounts_raises_severity() {
    let env = test_env();
    let (e, _) = engine_with(&env, burst_only());
    e.directory().install(&snapshot(1)).expect("install");
    let mut attempts = spray(11, ip(3), "Spring2026!");
    attempts.insert(0, (ip(3), "adm.root".to_owned(), "Spring2026!".to_owned()));
    let f = run(&e, &env, &attempts, 10);
    let sp = of_kind(&f, FindingKind::PasswordSpraying, None);
    let s = sp.first().expect("spraying");
    assert_eq!(s.severity, Severity::High);
    match &s.detail {
        FindingDetail::Pattern {
            privileged_targeted,
            ..
        } => assert!(*privileged_targeted),
        other => panic!("unexpected {other:?}"),
    }
    let dir = of_kind(&f, FindingKind::DirectoryMatch, None);
    assert_eq!(dir.len(), 1);
    assert!(dir.first().is_some_and(
        |d| d.severity == Severity::High && d.entities.accounts == vec!["u2".to_owned()]
    ));
}

// ----------------------------------------------------------------------------- stuffing

fn stuffing(pairs: usize, tries: usize, src: IpAddr) -> Vec<(IpAddr, String, String)> {
    let mut v = Vec::new();
    for i in 0..pairs {
        for _ in 0..tries {
            v.push((
                src,
                format!("person{i}@mail{}.example", i % 3),
                format!("leak-{i}-pw"),
            ));
        }
    }
    v
}

#[test]
fn stuffing_positive_negative_and_just_under() {
    let env = test_env();
    let (e, _) = engine_with(&env, burst_only());
    let f = run(&e, &env, &stuffing(25, 1, ip(4)), 3);
    let st = of_kind(
        &f,
        FindingKind::CredentialStuffing,
        Some(FindingVariant::Burst),
    );
    assert_eq!(st.len(), 1);
    let s = st.first().expect("finding");
    assert_eq!(s.counts.get("distinct_pairs"), Some(&20));
    assert_eq!(s.counts.get("email_shaped_users"), Some(&20));
    assert!(of_kind(&f, FindingKind::BruteForce, None).is_empty());
    assert!(of_kind(&f, FindingKind::PasswordSpraying, None).is_empty());

    let env = test_env();
    let (e, _) = engine_with(&env, burst_only());
    let f = run(&e, &env, &stuffing(19, 1, ip(4)), 3);
    assert!(
        of_kind(&f, FindingKind::CredentialStuffing, None).is_empty(),
        "19 < 20"
    );

    // Negative: each pair tried three times is not "once or twice".
    let env = test_env();
    let (e, _) = engine_with(&env, burst_only());
    let f = run(&e, &env, &stuffing(25, 3, ip(4)), 1);
    assert!(of_kind(&f, FindingKind::CredentialStuffing, None).is_empty());

    // Twice is still stuffing.
    let env = test_env();
    let (e, _) = engine_with(&env, burst_only());
    let f = run(&e, &env, &stuffing(25, 2, ip(4)), 1);
    assert_eq!(of_kind(&f, FindingKind::CredentialStuffing, None).len(), 1);
}

// ----------------------------------------------------------------------------- low and slow

#[test]
fn low_and_slow_brute_force() {
    // One attempt every 10 minutes: never more than 6 per hour.
    let env = test_env();
    let mut cfg = CredIntelConfig::default();
    cfg.detection.distributed.enabled = false;
    let (e, _) = engine_with(&env, cfg.clone());
    let f = run(&e, &env, &brute(32, ip(5)), 600);
    assert!(of_kind(&f, FindingKind::BruteForce, Some(FindingVariant::Burst)).is_empty());
    let ls = of_kind(
        &f,
        FindingKind::BruteForce,
        Some(FindingVariant::LowAndSlow),
    );
    assert_eq!(ls.len(), 1);
    assert_eq!(
        ls.first()
            .and_then(|x| x.counts.get("distinct_secrets_for_user")),
        Some(&30)
    );

    let env = test_env();
    let (e, _) = engine_with(&env, cfg.clone());
    let f = run(&e, &env, &brute(29, ip(5)), 600);
    assert!(
        of_kind(&f, FindingKind::BruteForce, None).is_empty(),
        "29 < 30"
    );

    // Negative: a burst that already fired is not reported again as low-and-slow.
    let env = test_env();
    let (e, _) = engine_with(&env, cfg);
    let f = run(&e, &env, &brute(40, ip(5)), 5);
    assert_eq!(
        of_kind(&f, FindingKind::BruteForce, Some(FindingVariant::Burst)).len(),
        1
    );
    assert!(
        of_kind(
            &f,
            FindingKind::BruteForce,
            Some(FindingVariant::LowAndSlow)
        )
        .is_empty()
    );
}

// ----------------------------------------------------------------------------- distributed

#[test]
fn distributed_brute_force() {
    let mut cfg = CredIntelConfig::default();
    cfg.detection.low_and_slow = false;
    let interleave = |sources: u8, per_source: usize| {
        let mut v = Vec::new();
        for i in 0..per_source {
            for s in 0..sources {
                v.push((ip(100 + s), "admin".to_owned(), format!("pw-{s}-{i}")));
            }
        }
        v
    };
    let env = test_env();
    let (e, _) = engine_with(&env, cfg.clone());
    let f = run(&e, &env, &interleave(5, 5), 2);
    assert!(of_kind(&f, FindingKind::BruteForce, Some(FindingVariant::Burst)).is_empty());
    let d = of_kind(
        &f,
        FindingKind::BruteForce,
        Some(FindingVariant::Distributed),
    );
    assert_eq!(d.len(), 1);
    let d = d.first().expect("finding");
    assert!(d.entities.source_ips.len() >= 3);
    assert!(d.counts.get("sources_for_user").is_some_and(|n| *n >= 3));

    // Just under: 19 distinct secrets across the sources.
    let env = test_env();
    let (e, _) = engine_with(&env, cfg.clone());
    let mut v = interleave(5, 4);
    v.pop();
    assert!(of_kind(&run(&e, &env, &v, 2), FindingKind::BruteForce, None).is_empty());

    // Negative: enough attempts, but only two sources (minimum three).
    let env = test_env();
    let (e, _) = engine_with(&env, cfg);
    let f = run(&e, &env, &interleave(2, 12), 2);
    assert!(of_kind(&f, FindingKind::BruteForce, None).is_empty());
}

// ----------------------------------------------------------------------------- defaults

fn load_defaults() -> DefaultCredentialList {
    let text = include_str!("fixtures/illustrative-default-credentials.yaml");
    serde_yaml_ng::from_str(text).expect("fixture parses")
}

#[test]
fn default_credentials_from_descriptor_list() {
    let env = test_env();
    let (e, _) = engine(&env);
    assert_eq!(e.set_default_credentials(load_defaults()), 3);
    let hit = e
        .observe(
            obs_on(
                &env,
                ip(6),
                "dcy_fw",
                "examplevendor-gateway@1.0",
                "ADMIN ",
                "example-default-1",
            ),
            &env,
        )
        .expect("observe");
    let d = of_kind(&hit.findings, FindingKind::DefaultCredentials, None);
    assert_eq!(d.len(), 1);
    match &d.first().expect("finding").detail {
        FindingDetail::DefaultCredential {
            descriptor_id,
            product_matched,
            ..
        } => {
            assert_eq!(descriptor_id, "illustrative-gateway-admin");
            assert!(*product_matched);
        }
        other => panic!("unexpected {other:?}"),
    }
    // Same pair on another product: still reported, product not matched.
    let other = e
        .observe(
            obs_on(
                &env,
                ip(7),
                "dcy_x",
                "other@2",
                "admin",
                "example-default-1",
            ),
            &env,
        )
        .expect("observe");
    assert!(
        of_kind(&other.findings, FindingKind::DefaultCredentials, None)
            .first()
            .is_some_and(|f| matches!(
                f.detail,
                FindingDetail::DefaultCredential {
                    product_matched: false,
                    ..
                }
            ))
    );
    // De-duplicated per source and descriptor.
    let again = e
        .observe(
            obs_on(
                &env,
                ip(6),
                "dcy_fw",
                "examplevendor-gateway@1.0",
                "admin",
                "example-default-1",
            ),
            &env,
        )
        .expect("observe");
    assert!(of_kind(&again.findings, FindingKind::DefaultCredentials, None).is_empty());
    // Negative: right user, wrong password; or password with the wrong user.
    for (u, p) in [
        ("admin", "example-default-2"),
        ("operator", "example-default-1"),
    ] {
        let out = e.observe(obs(&env, ip(8), u, p), &env).expect("observe");
        assert!(of_kind(&out.findings, FindingKind::DefaultCredentials, None).is_empty());
    }
}

// ----------------------------------------------------------------------------- reuse

#[test]
fn reuse_across_decoys_and_products() {
    let env = test_env();
    let (e, _) = engine(&env);
    let a = e
        .observe(
            obs_on(&env, ip(9), "dcy_a", "openssh@9.6", "svc", "Reused-1"),
            &env,
        )
        .expect("a");
    assert!(of_kind(&a.findings, FindingKind::CredentialReuse, None).is_empty());
    // Negative: same decoy and product again.
    let a2 = e
        .observe(
            obs_on(&env, ip(9), "dcy_a", "openssh@9.6", "svc", "Reused-1"),
            &env,
        )
        .expect("a2");
    assert!(of_kind(&a2.findings, FindingKind::CredentialReuse, None).is_empty());
    let b = e
        .observe(
            obs_on(&env, ip(10), "dcy_b", "exchange@2019", "SVC", "Reused-1"),
            &env,
        )
        .expect("b");
    let r = of_kind(&b.findings, FindingKind::CredentialReuse, None);
    assert_eq!(r.len(), 1);
    let r = r.first().expect("finding");
    assert_eq!(
        r.entities.decoys,
        vec!["dcy_a".to_owned(), "dcy_b".to_owned()]
    );
    assert_eq!(r.entities.source_ips, vec![ip(9), ip(10)]);
    assert_eq!(r.counts.get("attempts"), Some(&3));

    // Just under a threshold of three decoys.
    let env = test_env();
    let mut cfg = CredIntelConfig::default();
    cfg.detection.reuse.min_distinct_decoys = 3;
    cfg.detection.reuse.min_distinct_products = 3;
    let (e, _) = engine_with(&env, cfg);
    let mut found = Vec::new();
    for (d, p) in [("dcy_a", "p1"), ("dcy_b", "p2")] {
        found.extend(
            e.observe(obs_on(&env, ip(9), d, p, "svc", "Reused-1"), &env)
                .expect("o")
                .findings,
        );
    }
    assert!(of_kind(&found, FindingKind::CredentialReuse, None).is_empty());
    let third = e
        .observe(obs_on(&env, ip(9), "dcy_c", "p3", "svc", "Reused-1"), &env)
        .expect("o");
    assert_eq!(
        of_kind(&third.findings, FindingKind::CredentialReuse, None).len(),
        1
    );
}

// ----------------------------------------------------------------------------- word lists

#[test]
fn shared_wordlists_link_sources() {
    let words: Vec<String> = (0..30).map(|i| format!("common-word-{i}")).collect();
    let env = test_env();
    let (e, _) = engine(&env);
    for (i, w) in words.iter().enumerate() {
        for src in [ip(20), ip(21)] {
            e.observe(obs(&env, src, &format!("u{i}"), w), &env)
                .expect("observe");
        }
        e.observe(
            obs(&env, ip(22), &format!("u{i}"), &format!("unrelated-{i}")),
            &env,
        )
        .expect("observe");
        tick(&env, 120);
    }
    let f = e.sweep(&env);
    let links = of_kind(&f, FindingKind::SharedWordlist, None);
    assert_eq!(links.len(), 1);
    let l = links.first().expect("link");
    assert_eq!(l.entities.source_ips, vec![ip(20), ip(21)]);
    assert!(matches!(l.detail, FindingDetail::Wordlist { similarity, .. } if similarity > 0.99));
    // Reported once.
    assert!(e.sweep(&env).is_empty());
    assert_eq!(e.similarity_links().len(), 1);

    // Just under: 19 distinct secrets per source are not compared.
    let env = test_env();
    let (e, _) = engine(&env);
    for (i, w) in words.iter().take(19).enumerate() {
        for src in [ip(20), ip(21)] {
            e.observe(obs(&env, src, &format!("u{i}"), w), &env)
                .expect("observe");
        }
    }
    assert!(e.sweep(&env).is_empty());
}

// ----------------------------------------------------------------------------- memory

#[test]
fn detector_state_is_bounded_under_a_flood_of_sources() {
    let env = test_env();
    let mut cfg = CredIntelConfig::default();
    cfg.detection.max_scopes = 64;
    cfg.detection.max_total_events = 500;
    cfg.detection.wordlist.max_sources = 32;
    cfg.detection.reuse.max_pairs = 200;
    cfg.detection.distributed.max_events = 300;
    let (e, _) = engine_with(&env, cfg);
    for i in 0..3000u32 {
        let b = i.to_be_bytes();
        let src = IpAddr::V4(std::net::Ipv4Addr::new(10, b[1], b[2], b[3]));
        e.observe(obs(&env, src, &format!("user{i}"), &format!("pw{i}")), &env)
            .expect("observe");
    }
    let s = e.detector_stats();
    assert!(s.scopes <= 64, "{s:?}");
    assert!(s.total_events <= 500, "{s:?}");
    assert!(s.global_events <= 300, "{s:?}");
    assert!(s.wordlist_sources <= 32, "{s:?}");
    assert!(s.reuse_pairs <= 200, "{s:?}");
}
