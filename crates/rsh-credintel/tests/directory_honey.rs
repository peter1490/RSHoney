//! Directory match classes through the engine, honey credentials (full and partial
//! matches, watch list).

mod common;

use common::*;
use rsh_base::{CapturedCredential, CapturedSecret};
use rsh_credintel::*;

fn kinds(f: &[Finding]) -> Vec<FindingKind> {
    f.iter().map(|x| x.kind).collect()
}

#[test]
fn directory_classes_through_the_engine() {
    let env = test_env();
    let (e, _) = engine(&env);
    e.directory().install(&snapshot(5)).expect("install");
    let cases: &[(&str, MatchClass, Option<Severity>)] = &[
        (
            "CORP\\JDoe",
            MatchClass::RealAccount,
            Some(Severity::Medium),
        ),
        (
            "adm.root@corp.example",
            MatchClass::RealPrivileged,
            Some(Severity::High),
        ),
        (
            "CEO@example.com",
            MatchClass::RealExecutive,
            Some(Severity::High),
        ),
        ("mary.jones", MatchClass::Plausible, Some(Severity::Low)),
        (
            "\u{0430}dm.r\u{043E}\u{043E}t",
            MatchClass::RealPrivileged,
            Some(Severity::Low),
        ),
        ("administrator", MatchClass::NoMatch, None),
    ];
    for (i, (user, class, sev)) in cases.iter().enumerate() {
        let src = ip(u8::try_from(i).unwrap_or(0).saturating_add(30));
        let out = e.observe(obs(&env, src, user, "x"), &env).expect("observe");
        let m = out.directory.expect("classified");
        assert_eq!(m.class, *class, "{user:?}");
        assert_eq!(m.snapshot_version, 5);
        let dir: Vec<&Finding> = out
            .findings
            .iter()
            .filter(|f| f.kind == FindingKind::DirectoryMatch)
            .collect();
        match sev {
            Some(s) => {
                let f = dir.first().expect("directory finding");
                assert_eq!(f.severity, *s, "{user:?}");
                assert!(
                    matches!(f.detail, FindingDetail::Directory { class: c, .. } if c == *class)
                );
            }
            None => assert!(dir.is_empty()),
        }
    }
    // De-duplicated per (source, account).
    let again = e
        .observe(obs(&env, ip(30), "jdoe", "y"), &env)
        .expect("observe");
    assert!(!kinds(&again.findings).contains(&FindingKind::DirectoryMatch));
    // Internal decoys raise everything to critical.
    let mut o = obs(&env, ip(60), "jdoe", "z");
    o = Observation::new(cred("jdoe", "z"), {
        let mut c = o.context().clone();
        c.internal_decoy = true;
        c
    });
    let internal = e.observe(o, &env).expect("observe");
    assert!(
        internal
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::DirectoryMatch && f.severity == Severity::Critical)
    );
}

fn register(e: &CredIntel, keys: &InMemoryKeyProvider) {
    e.honey()
        .register(
            HoneyCredentialSpec {
                id: "hc-001".into(),
                username: "svc_deploy".into(),
                domain: Some("CORP".into()),
                secret: SecretBytes::copy_from(b"Pl4nted!Deploy#2026"),
                planted_at: "dcy_fs01:\\\\fs01\\IT\\scripts\\deploy.ps1".into(),
                planted_on: Timestamp::from_unix_secs(1_796_000_000),
                campaign: Some("wave-1".into()),
            },
            keys,
        )
        .expect("register");
}

#[test]
fn honey_full_and_partial_matches() {
    let env = test_env();
    let (e, keys) = engine(&env);
    register(&e, &keys);
    assert_eq!(
        e.honey().register_hashed(HoneyCredential {
            id: "hc-001".into(),
            username: "x".into(),
            domain: None,
            secret_hashes: Vec::new(),
            planted_at: "p".into(),
            planted_on: Timestamp::default(),
            campaign: None,
        }),
        Err(HoneyError::Duplicate("hc-001".into()))
    );

    // Full match, in another form of the name.
    let full = e
        .observe(
            obs(
                &env,
                ip(40),
                "svc_deploy@corp.example",
                "Pl4nted!Deploy#2026",
            ),
            &env,
        )
        .expect("observe");
    let f = full
        .findings
        .iter()
        .find(|f| f.kind == FindingKind::HoneyCredentialUsed)
        .expect("used");
    assert_eq!(f.severity, Severity::High);
    assert_eq!(f.entities.honey_credentials, vec!["hc-001".to_owned()]);
    match &f.detail {
        FindingDetail::Honey {
            matched,
            planted_at,
            campaign,
            ..
        } => {
            assert_eq!(*matched, HoneyMatchKind::Full);
            assert!(planted_at.contains("deploy.ps1"));
            assert_eq!(campaign.as_deref(), Some("wave-1"));
        }
        other => panic!("unexpected {other:?}"),
    }
    // Full matches are reported every time.
    let again = e
        .observe(
            obs(&env, ip(40), "CORP\\svc_deploy", "Pl4nted!Deploy#2026"),
            &env,
        )
        .expect("observe");
    assert!(kinds(&again.findings).contains(&FindingKind::HoneyCredentialUsed));

    // Right name, wrong secret.
    let name_only = e
        .observe(obs(&env, ip(41), "SVC_DEPLOY", "guess"), &env)
        .expect("observe");
    assert_eq!(
        name_only.honey.first().map(|h| h.kind),
        Some(HoneyMatchKind::NameOnly)
    );
    assert!(kinds(&name_only.findings).contains(&FindingKind::HoneyCredentialPartial));
    assert!(!kinds(&name_only.findings).contains(&FindingKind::HoneyCredentialUsed));

    // Right secret, other name.
    let secret_only = e
        .observe(
            obs(&env, ip(42), "administrator", "Pl4nted!Deploy#2026"),
            &env,
        )
        .expect("observe");
    assert_eq!(
        secret_only.honey.first().map(|h| h.kind),
        Some(HoneyMatchKind::SecretOnly)
    );

    // Name with no secret at all (user-name probe).
    let probe = Observation::new(
        CapturedCredential {
            mechanism: "none".into(),
            username: Some("svc_deploy".into()),
            domain: None,
            workstation: None,
            secret: CapturedSecret::None,
        },
        ctx(&env, ip(43), "dcy_a", None),
    );
    let p = e.observe(probe, &env).expect("observe");
    assert!(
        p.honey
            .first()
            .is_some_and(|h| h.kind == HoneyMatchKind::NameOnly && !h.secret_presented)
    );

    // Unrelated attempt.
    let none = e
        .observe(obs(&env, ip(44), "root", "toor"), &env)
        .expect("observe");
    assert!(none.honey.is_empty());

    assert!(e.honey().remove("hc-001"));
    let gone = e
        .observe(obs(&env, ip(45), "svc_deploy", "Pl4nted!Deploy#2026"), &env)
        .expect("observe");
    assert!(gone.honey.is_empty());
}

#[test]
fn honey_hashes_follow_pepper_rotation_by_registration() {
    let env = test_env();
    let (e, keys) = engine(&env);
    register(&e, &keys);
    keys.rotate_pepper(&env);
    // The registry holds a hash for the old pepper only: new records use the new pepper.
    let out = e
        .observe(obs(&env, ip(46), "svc_deploy", "Pl4nted!Deploy#2026"), &env)
        .expect("observe");
    assert_eq!(
        out.honey.first().map(|h| h.kind),
        Some(HoneyMatchKind::NameOnly)
    );
    // Re-registering after rotation covers both peppers.
    assert!(e.honey().remove("hc-001"));
    register(&e, &keys);
    let out = e
        .observe(obs(&env, ip(46), "svc_deploy", "Pl4nted!Deploy#2026"), &env)
        .expect("observe");
    assert_eq!(
        out.honey.first().map(|h| h.kind),
        Some(HoneyMatchKind::Full)
    );
}

#[test]
fn watchlist_for_log_search() {
    let env = test_env();
    let (e, keys) = engine(&env);
    register(&e, &keys);
    let csv = e
        .honey()
        .watchlist_csv(&["CORP".into()], &["corp.example".into()]);
    let lines: Vec<&str> = csv.lines().collect();
    assert_eq!(
        lines.first(),
        Some(&"username,form,honey_id,campaign,planted_at")
    );
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("svc_deploy,bare,hc-001,wave-1,"))
    );
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("CORP\\svc_deploy,down_level,hc-001"))
    );
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("svc_deploy@corp.example,principal_name,hc-001"))
    );
    // The CORP domain given twice (planted domain and list) appears once.
    assert_eq!(lines.iter().filter(|l| l.contains("down_level")).count(), 1);
    // No secret material in the watch list.
    assert!(!csv.contains("Pl4nted"));
    let json = serde_json::to_string(&e.honey().watchlist(&[], &[])).expect("json");
    assert!(json.contains("\"form\":\"bare\""));
}
