//! Challenge–response attempts that name many accounts, store lists across a pepper
//! rotation, partial overrides of the configuration, and matching of other spellings of a
//! person's name under operator rules. Names, passwords and responses are invented.

mod common;

use std::net::IpAddr;
use std::sync::Arc;

use common::*;
use proptest::prelude::*;
use rsh_base::{CapturedCredential, CapturedSecret, TestEnv};
use rsh_credintel::*;

/// A challenge–response exchange: the response differs at every attempt, as on the wire.
fn exchange(user: &str, serial: u32) -> CapturedCredential {
    CapturedCredential {
        mechanism: "ntlm".into(),
        username: Some(user.into()),
        domain: Some("CORP".into()),
        workstation: None,
        secret: CapturedSecret::ChallengeResponse {
            scheme: "ntlmv2".into(),
            challenge: serial.to_be_bytes().to_vec(),
            response: format!("illustrative-response-{serial}").into_bytes(),
            crackable: None,
        },
    }
}

fn hash_credential(user: &str, value: &str) -> CapturedCredential {
    CapturedCredential {
        mechanism: "hash".into(),
        username: Some(user.into()),
        domain: None,
        workstation: None,
        secret: CapturedSecret::Hash {
            scheme: "illustrative".into(),
            value: value.into(),
        },
    }
}

fn send(e: &CredIntel, env: &TestEnv, src: IpAddr, cred: CapturedCredential) -> Vec<Finding> {
    let out = e
        .observe(Observation::new(cred, ctx(env, src, "dcy_a", None)), env)
        .expect("observe");
    tick(env, 2);
    out.findings
}

/// `users` accounts tried `tries` times each from `src`.
fn sweep_accounts(
    e: &CredIntel,
    env: &TestEnv,
    src: IpAddr,
    users: u32,
    tries: u32,
) -> Vec<Finding> {
    let mut all = Vec::new();
    for round in 0..tries {
        for user in 0..users {
            let cred = exchange(&format!("user{user}"), round * 1000 + user);
            all.extend(send(e, env, src, cred));
        }
    }
    all
}

fn spraying(f: &[Finding]) -> Vec<&Finding> {
    f.iter()
        .filter(|x| x.kind == FindingKind::PasswordSpraying)
        .collect()
}

fn local_only() -> CredIntelConfig {
    let mut c = CredIntelConfig::default();
    c.detection.distributed.enabled = false;
    c
}

#[test]
fn one_source_trying_many_accounts_by_challenge_response_is_spraying() {
    let env = test_env();
    let (e, _) = engine_with(&env, local_only());
    let all = sweep_accounts(&e, &env, ip(1), 14, 1);
    assert!(spraying(&all).is_empty(), "14 < 15");

    let env = test_env();
    let (e, _) = engine_with(&env, local_only());
    let all = sweep_accounts(&e, &env, ip(1), 30, 1);
    let found = spraying(&all);
    assert_eq!(found.len(), 1, "once per re-alert interval");
    let f = found[0];
    assert_eq!(f.variant, Some(FindingVariant::Burst));
    assert_eq!(f.counts.get("distinct_users"), Some(&15));
    assert_eq!(f.counts.get("attempts"), Some(&15));
    // The responses name no password: no secret hash is reported, and the finding says
    // what kind of secret it could not compare.
    assert!(f.entities.secret_hashes.is_empty());
    assert_eq!(f.entities.source_ips, vec![ip(1)]);
    assert!(!f.entities.usernames.is_empty());
    let FindingDetail::Pattern {
        thresholds,
        secret_kind,
        ..
    } = &f.detail
    else {
        panic!("{:?}", f.detail);
    };
    assert_eq!(*secret_kind, Some(SecretKind::ChallengeResponse));
    assert_eq!(thresholds.get("accounts_min_users"), Some(&15.0));
    let json = serde_json::to_string(f).expect("json");
    assert!(
        json.contains("\"secret_kind\":\"challenge_response\""),
        "{json}"
    );
}

#[test]
fn many_attempts_for_each_account_are_not_spraying() {
    // 20 accounts, 4 attempts each: more than 3 per account on average by the time the
    // 15th account appears.
    let env = test_env();
    let (e, _) = engine_with(&env, local_only());
    let mut all = Vec::new();
    for user in 0..20u32 {
        for attempt in 0..4u32 {
            let cred = exchange(&format!("user{user}"), user * 100 + attempt);
            all.extend(send(&e, &env, ip(2), cred));
        }
    }
    assert!(spraying(&all).is_empty());

    // Turned off.
    let env = test_env();
    let mut off = local_only();
    off.detection.attempts.min_users = 0;
    let (e, _) = engine_with(&env, off);
    assert!(spraying(&sweep_accounts(&e, &env, ip(2), 40, 1)).is_empty());
}

#[test]
fn hashes_sent_as_such_count_the_same_way() {
    let env = test_env();
    let (e, _) = engine_with(&env, local_only());
    let mut all = Vec::new();
    for user in 0..15 {
        let cred = hash_credential(&format!("user{user}"), "illustrative-hash");
        all.extend(send(&e, &env, ip(3), cred));
    }
    let found = spraying(&all);
    assert_eq!(found.len(), 1);
    assert!(matches!(
        &found[0].detail,
        FindingDetail::Pattern {
            secret_kind: Some(SecretKind::Hash),
            ..
        }
    ));
}

#[test]
fn accounts_spread_over_several_sources_are_distributed_spraying() {
    let env = test_env();
    let (e, _) = engine_with(&env, CredIntelConfig::default());
    let mut all = Vec::new();
    // 9 accounts from each of 3 sources: none reaches 15 alone, together they pass 25.
    for user in 0..27u32 {
        let source = ip(10 + u8::try_from(user % 3).expect("small"));
        all.extend(send(
            &e,
            &env,
            source,
            exchange(&format!("user{user}"), user),
        ));
    }
    let found = spraying(&all);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].variant, Some(FindingVariant::Distributed));
    assert_eq!(found[0].counts.get("distinct_sources"), Some(&3));
    assert_eq!(found[0].counts.get("distinct_users"), Some(&25));
}

#[test]
fn a_checkpoint_keeps_the_accounts_seen() {
    let env = test_env();
    let keys = Arc::new(InMemoryKeyProvider::generate(&env));
    let new_engine = || {
        CredIntel::new(
            local_only(),
            keys.clone(),
            Arc::new(InMemoryCredStore::default()),
        )
    };
    let e = new_engine();
    assert!(spraying(&sweep_accounts(&e, &env, ip(4), 10, 1)).is_empty());
    let snap = serde_json::to_string(&e.snapshot()).expect("json");
    let next = new_engine();
    next.restore(&serde_json::from_str(&snap).expect("parse"))
        .expect("restore");
    let mut all = Vec::new();
    for user in 10..15u32 {
        all.extend(send(
            &next,
            &env,
            ip(4),
            exchange(&format!("user{user}"), user),
        ));
    }
    assert_eq!(spraying(&all).len(), 1);
}

// ------------------------------------------------------------------------- pepper rotation

fn top_secrets(e: &CredIntel, env: &TestEnv) -> Vec<TopEntry<KeyedHash>> {
    let from = Timestamp::from_unix_millis(0);
    let to = Timestamp::from_unix_secs(rsh_base::unix_seconds(env) + 7200);
    e.store()
        .query(&Dimension::All, from, to, 10)
        .expect("aggregate")
        .top_secrets
}

fn password(e: &CredIntel, env: &TestEnv, pw: &str) {
    e.observe(obs(env, ip(1), "root", pw), env)
        .expect("observe");
}

#[test]
fn the_store_lists_each_secret_once_across_a_pepper_rotation() {
    let env = test_env();
    let keys = Arc::new(InMemoryKeyProvider::generate(&env));
    let old = keys.current_pepper_id().expect("pepper");
    let next = KeyId::new("pep-next");
    keys.add_pepper(next.clone(), [9; 32], false);
    let mut cfg = CredIntelConfig::default();
    cfg.rotation.next = Some(next.clone());
    let store = Arc::new(InMemoryCredStore::default());
    let e = CredIntel::new(cfg.clone(), keys.clone(), store.clone());
    // Before the switch, in one bucket.
    for pw in ["alpha", "alpha", "beta"] {
        password(&e, &env, pw);
    }
    let before = top_secrets(&e, &env);
    assert!(before.iter().all(|t| t.value.key_id == old), "{before:?}");

    // The switch, then more attempts in a later bucket.
    keys.add_pepper(next.clone(), [9; 32], true);
    tick(&env, 7200);
    for pw in ["alpha", "gamma"] {
        password(&e, &env, pw);
    }
    let after = top_secrets(&e, &env);
    assert_eq!(after.len(), 3, "{after:?}");
    assert!(after.iter().all(|t| t.value.key_id == next), "{after:?}");
    let expected = |pw: &str| secret_hash_with(keys.as_ref(), &next, pw.as_bytes()).expect("hash");
    let count = |pw: &str| {
        let hash = expected(pw);
        after.iter().find(|t| t.value == hash).map(|t| t.count)
    };
    // `alpha` once, with what it had under either pepper.
    assert_eq!(count("alpha"), Some(3));
    assert_eq!(count("beta"), Some(1));
    assert_eq!(count("gamma"), Some(1));

    // A checkpoint keeps what names what.
    let snap = serde_json::to_string(&e.snapshot()).expect("json");
    let restored = Arc::new(InMemoryCredStore::default());
    let other = CredIntel::new(cfg, keys.clone(), restored);
    other
        .restore(&serde_json::from_str(&snap).expect("parse"))
        .expect("restore");
    assert_eq!(top_secrets(&other, &env), after);
}

#[test]
fn a_record_of_the_period_folds_the_counter_it_already_had() {
    // The switch happens inside one bucket: the counter of the old hash is renamed, not
    // listed beside the new one.
    let env = test_env();
    let keys = Arc::new(InMemoryKeyProvider::generate(&env));
    let old = keys.current_pepper_id().expect("pepper");
    let next = KeyId::new("pep-next");
    keys.add_pepper(next.clone(), [9; 32], false);
    let mut before_switch = CredIntelConfig::default();
    before_switch.rotation.next = Some(next.clone());
    let mut after_switch = CredIntelConfig::default();
    after_switch.rotation.previous = Some(old.clone());
    let store = Arc::new(InMemoryCredStore::default());
    let e = CredIntel::new(before_switch, keys.clone(), store.clone());
    password(&e, &env, "alpha");
    // The deployment restarts with the new pepper current and the old one named.
    keys.add_pepper(next.clone(), [9; 32], true);
    let e = CredIntel::new(after_switch, keys.clone(), store);
    password(&e, &env, "alpha");
    let listed = top_secrets(&e, &env);
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert_eq!((listed[0].count, listed[0].error), (2, 0));
    assert_eq!(listed[0].value.key_id, next);
}

#[test]
fn without_a_rotation_the_checkpoint_has_no_links() {
    let env = test_env();
    let (e, _) = engine(&env);
    password(&e, &env, "alpha");
    let json = serde_json::to_string(&e.snapshot()).expect("json");
    assert!(!json.contains("hash_links") && !json.contains("current_pepper"));
}

#[test]
fn hash_links_are_bounded() {
    let env = test_env();
    let keys = Arc::new(InMemoryKeyProvider::generate(&env));
    let next = KeyId::new("pep-next");
    keys.add_pepper(next.clone(), [9; 32], false);
    let mut cfg = CredIntelConfig::default();
    cfg.rotation.next = Some(next);
    let store = Arc::new(InMemoryCredStore::new(StoreLimits {
        max_hash_links: 8,
        ..StoreLimits::default()
    }));
    let e = CredIntel::new(cfg, keys, store.clone());
    for i in 0..100 {
        password(&e, &env, &format!("guess-{i}"));
    }
    assert_eq!(store.to_snapshot().hash_links.len(), 8);
}

// ----------------------------------------------------------------------- partial overrides

#[test]
fn a_partial_override_keeps_the_defaults_of_what_it_leaves_out() {
    let parsed: CredIntelConfig = serde_json::from_str(
        r#"{
            "detection": {
                "long": {"stuffing_min_pairs": 50},
                "public_keys": {"long": {"spraying_min_users_per_secret": 4}}
            },
            "severity": {
                "base": {"honey_credential_used": "critical"},
                "directory": {"plausible": "medium"}
            }
        }"#,
    )
    .expect("config");
    let long = Thresholds::long_default();
    assert_eq!(
        parsed.detection.long,
        Thresholds {
            stuffing_min_pairs: 50,
            ..long.clone()
        }
    );
    assert_eq!(
        parsed.detection.public_keys.long,
        Thresholds {
            spraying_min_users_per_secret: 4,
            ..long.clone()
        }
    );
    // The short windows were not touched.
    assert_eq!(parsed.detection.short, Thresholds::short_default());

    let default = SeverityPolicy::default();
    let severity = &parsed.severity;
    assert_eq!(
        severity.base(FindingKind::HoneyCredentialUsed),
        Severity::Critical
    );
    for kind in [FindingKind::ValidCredential, FindingKind::DirectoryMatch] {
        assert_eq!(severity.base(kind), default.base(kind), "{kind:?}");
    }
    assert_eq!(severity.directory[&MatchClass::Plausible], Severity::Medium);
    assert_eq!(
        severity.directory[&MatchClass::NoMatch],
        default.directory[&MatchClass::NoMatch]
    );
}

// ------------------------------------------------------- other spellings of a person's name

fn rules() -> NameVariantRules {
    NameVariantRules {
        parse: vec![
            r"^(?P<given>[a-z]+)\.(?P<middle>[a-z]+)\.(?P<surname>[a-z]+)$".into(),
            r"^(?P<given>[a-z]+)\.(?P<surname>[a-z]+)$".into(),
        ],
        formats: [
            "{g}{surname}",
            "{surname}{g}",
            "{given}{surname}",
            "{given}_{surname}",
            "{surname}.{given}",
            "{g}{m}{surname}",
        ]
        .map(String::from)
        .to_vec(),
        ..NameVariantRules::default()
    }
}

fn people(version: u64, name_variants: NameVariantRules) -> DirectorySnapshot {
    let person = |id: &str, sam: &str, privileged| DirectoryAccount {
        id: id.into(),
        sam_account_name: Some(sam.into()),
        user_principal_name: None,
        email: Some(format!("{sam}@example.com")),
        aliases: Vec::new(),
        flags: AccountFlags {
            privileged,
            ..AccountFlags::default()
        },
    };
    let mut snapshot = snapshot(version);
    snapshot.organisation.name_variants = name_variants;
    snapshot.accounts = vec![
        person("p1", "john.smith", false),
        person("p2", "mary.ann.jones", true),
        person("p3", "al.li", false),
        person("p4", "jsmythe", false),
        person("p5", "jane.smythe", false),
    ];
    snapshot
}

#[test]
fn other_spellings_are_matched_only_under_the_operators_rules() {
    let env = test_env();
    let (e, _) = engine(&env);
    let classify = |name: &str| e.directory().classify_raw(name.as_bytes(), None);
    e.directory()
        .install(&people(1, NameVariantRules::default()))
        .expect("install");
    assert_ne!(
        classify("jsmith").strength,
        Some(MatchStrength::FormatVariant)
    );
    assert_eq!(e.directory().variants_indexed(), 0);

    e.directory().install(&people(2, rules())).expect("install");
    for name in [
        "jsmith",
        "smithj",
        "johnsmith",
        "john_smith",
        "smith.john",
        "CORP\\JSmith",
        "jsmith@example.com",
    ] {
        let found = classify(name);
        assert_eq!(found.class, MatchClass::RealAccount, "{name}");
        assert_eq!(found.strength, Some(MatchStrength::FormatVariant), "{name}");
        assert_eq!(found.account_ids, ["p1"], "{name}");
    }
    // The middle name, and the privilege of the person.
    let found = classify("majones");
    assert_eq!(found.class, MatchClass::RealPrivileged);
    assert_eq!(found.strength, Some(MatchStrength::FormatVariant));
    // Someone else's domain is not the organisation's person.
    assert_ne!(
        classify("jsmith@other.example").strength,
        Some(MatchStrength::FormatVariant)
    );
    // Shorter than `min_len`.
    assert_ne!(classify("ali").strength, Some(MatchStrength::FormatVariant));
    // A real account beats a spelling of another person's name.
    let found = classify("jsmythe");
    assert_eq!(found.strength, Some(MatchStrength::Exact));
    assert_eq!(found.account_ids, ["p4"]);

    // The finding is capped below that of the account itself.
    let out = e
        .observe(obs(&env, ip(5), "majones", "x"), &env)
        .expect("observe");
    let finding = out
        .findings
        .iter()
        .find(|f| f.kind == FindingKind::DirectoryMatch)
        .expect("finding");
    assert_eq!(finding.severity, Severity::Medium);
}

#[test]
fn bad_rules_are_refused_and_the_index_is_bounded() {
    let env = test_env();
    let (e, _) = engine(&env);
    e.directory().install(&people(1, rules())).expect("install");
    let indexed = e.directory().variants_indexed();
    assert!(indexed > 0);
    for (version, broken) in [
        (
            2,
            NameVariantRules {
                parse: vec!["^(?P<given>[a-z]+)$".into()],
                ..rules()
            },
        ),
        (
            3,
            NameVariantRules {
                formats: vec!["{nickname}".into()],
                ..rules()
            },
        ),
        (
            4,
            NameVariantRules {
                formats: vec!["literal".into()],
                ..rules()
            },
        ),
    ] {
        let refused = e.directory().install(&people(version, broken));
        assert!(
            matches!(refused, Err(DirectoryError::BadVariantRule { .. })),
            "{refused:?}"
        );
    }
    // The last good snapshot stays.
    assert_eq!(e.directory().version(), Some(1));
    assert_eq!(e.directory().variants_indexed(), indexed);

    let few = NameVariantRules {
        max_per_account: 2,
        max_total: 3,
        ..rules()
    };
    e.directory().install(&people(5, few)).expect("install");
    assert_eq!(e.directory().variants_indexed(), 3);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn any_variant_rules_and_names_are_handled(
        parse in proptest::collection::vec(any::<String>(), 0..3),
        formats in proptest::collection::vec("\\PC{0,40}|\\{[a-z]{0,9}\\}{0,3}", 0..4),
        names in proptest::collection::vec(any::<Vec<u8>>(), 1..4),
        attempt in any::<Vec<u8>>(),
    ) {
        let env = test_env();
        let (e, _) = engine(&env);
        let mut snapshot = people(1, NameVariantRules { parse, formats, ..rules() });
        for (i, name) in names.iter().enumerate() {
            snapshot.accounts[0].aliases.push(String::from_utf8_lossy(name).into_owned());
            snapshot.accounts[0].aliases.push(format!("g{i}.s{i}"));
        }
        // Refused or installed; either way the matcher answers.
        let _ = e.directory().install(&snapshot);
        let _ = e.directory().classify_raw(&attempt, None);
    }

    #[test]
    fn any_rules_over_the_usual_names_are_handled(
        formats in proptest::collection::vec(
            "(\\{(given|surname|middle|g|s|m|x)?\\}?|[a-z._]){0,12}", 0..6),
    ) {
        let env = test_env();
        let (e, _) = engine(&env);
        let _ = e.directory().install(&people(1, NameVariantRules { formats, ..rules() }));
        let _ = e.directory().classify_raw(b"jsmith", None);
    }
}
