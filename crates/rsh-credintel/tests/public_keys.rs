//! Public keys offered for authentication, through the volume detectors, reuse, shared word
//! lists, checkpoints and a pepper rotation. The "keys" are invented byte strings: the
//! detectors only ever compare them.

mod common;

use std::net::IpAddr;
use std::sync::Arc;

use common::*;
use proptest::prelude::*;
use rsh_base::{CapturedCredential, CapturedSecret, TestEnv};
use rsh_credintel::*;

fn key_cred(user: &str, key: &str) -> CapturedCredential {
    CapturedCredential {
        mechanism: "publickey".into(),
        username: Some(user.into()),
        domain: None,
        workstation: None,
        secret: CapturedSecret::PublicKey {
            algorithm: "ssh-ed25519".into(),
            fingerprint_sha256: format!("SHA256:illustrative-{key}"),
            blob: format!("illustrative-blob-{key}").into_bytes(),
        },
    }
}

fn key_obs(env: &TestEnv, src: IpAddr, user: &str, key: &str) -> Observation {
    Observation::new(
        key_cred(user, key),
        ctx(env, src, "dcy_a", Some("openssh@9.6")),
    )
}

fn offer(e: &CredIntel, env: &TestEnv, src: IpAddr, user: &str, key: &str) -> Vec<Finding> {
    let out = e
        .observe(key_obs(env, src, user, key), env)
        .expect("observe");
    tick(env, 5);
    out.findings
}

fn password(e: &CredIntel, env: &TestEnv, src: IpAddr, user: &str, pw: &str) -> Vec<Finding> {
    let out = e.observe(obs(env, src, user, pw), env).expect("observe");
    tick(env, 5);
    out.findings
}

fn of_kind(f: &[Finding], kind: FindingKind) -> Vec<&Finding> {
    f.iter().filter(|x| x.kind == kind).collect()
}

fn burst_only() -> CredIntelConfig {
    let mut c = CredIntelConfig::default();
    c.detection.low_and_slow = false;
    c.detection.distributed.enabled = false;
    c
}

fn secret_kind(f: &Finding) -> Option<SecretKind> {
    match &f.detail {
        FindingDetail::Pattern { secret_kind, .. } => *secret_kind,
        _ => None,
    }
}

fn fingerprint(key: &str) -> String {
    format!("SHA256:illustrative-{key}")
}

#[test]
fn many_keys_against_one_name_are_brute_force() {
    let env = test_env();
    let (e, _) = engine_with(&env, burst_only());
    let mut all = Vec::new();
    for i in 0..19 {
        all.extend(offer(&e, &env, ip(1), "root", &format!("k{i}")));
    }
    assert!(of_kind(&all, FindingKind::BruteForce).is_empty(), "19 < 20");
    let f = offer(&e, &env, ip(1), "root", "k19");
    let bf = of_kind(&f, FindingKind::BruteForce);
    let b = bf.first().expect("brute force");
    assert_eq!(b.variant, Some(FindingVariant::Burst));
    assert_eq!(b.counts.get("distinct_secrets_for_user"), Some(&20));
    assert_eq!(b.entities.usernames, vec!["root".to_owned()]);
    assert_eq!(secret_kind(b), Some(SecretKind::PublicKey));
    // The keys of the latest attempts (the evidence is capped).
    let expected: Vec<String> = (12..20).map(|i| fingerprint(&format!("k{i}"))).collect();
    assert_eq!(b.entities.public_key_fingerprints, expected);
    assert!(of_kind(&f, FindingKind::PasswordSpraying).is_empty());

    // The same key offered again and again (a client retrying) is one secret.
    let env = test_env();
    let (e, _) = engine_with(&env, burst_only());
    for _ in 0..60 {
        assert!(offer(&e, &env, ip(1), "root", "only").is_empty());
    }
}

#[test]
fn one_key_over_many_names_is_spraying() {
    let env = test_env();
    let (e, _) = engine_with(&env, burst_only());
    let mut all = Vec::new();
    for i in 0..9 {
        all.extend(offer(&e, &env, ip(2), &format!("user{i}"), "leaked"));
    }
    assert!(
        of_kind(&all, FindingKind::PasswordSpraying).is_empty(),
        "9 < 10"
    );
    let f = offer(&e, &env, ip(2), "user9", "leaked");
    let sp = of_kind(&f, FindingKind::PasswordSpraying);
    let s = sp.first().expect("spraying");
    assert_eq!(s.counts.get("users_for_secret"), Some(&10));
    assert_eq!(s.entities.secret_hashes.len(), 1);
    assert_eq!(
        s.entities.public_key_fingerprints,
        vec![fingerprint("leaked")]
    );
    assert_eq!(secret_kind(s), Some(SecretKind::PublicKey));
    let json = serde_json::to_value(s).expect("json");
    assert_eq!(json["detail"]["secret_kind"], "public_key");
}

#[test]
fn many_name_and_key_pairs_are_stuffing() {
    let env = test_env();
    let (e, _) = engine_with(&env, burst_only());
    let mut all = Vec::new();
    for i in 0..20 {
        all.extend(offer(
            &e,
            &env,
            ip(3),
            &format!("person{i}"),
            &format!("dump{i}"),
        ));
    }
    let st = of_kind(&all, FindingKind::CredentialStuffing);
    let s = st.first().expect("stuffing");
    assert_eq!(s.counts.get("distinct_pairs"), Some(&20));
    assert_eq!(secret_kind(s), Some(SecretKind::PublicKey));
    assert_eq!(s.entities.public_key_fingerprints.len(), 8);
}

#[test]
fn keys_offered_before_passwords_do_not_dilute_password_patterns() {
    let env = test_env();
    let (e, _) = engine_with(&env, burst_only());
    let mut all = Vec::new();
    // A client that offers its one key before each leaked password.
    for i in 0..20 {
        let user = format!("person{i}");
        all.extend(offer(&e, &env, ip(4), &user, "agent"));
        all.extend(password(&e, &env, ip(4), &user, &format!("leak-{i}")));
    }
    let st = of_kind(&all, FindingKind::CredentialStuffing);
    assert_eq!(st.len(), 1, "password stuffing is still seen");
    let s = st.first().expect("stuffing");
    assert_eq!(secret_kind(s), None);
    assert_eq!(s.counts.get("distinct_pairs"), Some(&20));
    assert!(s.entities.public_key_fingerprints.is_empty());
    let json = serde_json::to_value(s).expect("json");
    assert!(json["detail"].get("secret_kind").is_none());
    // And the key itself was sprayed.
    let sp = of_kind(&all, FindingKind::PasswordSpraying);
    assert_eq!(sp.len(), 1);
    assert_eq!(
        sp.first().and_then(|f| secret_kind(f)),
        Some(SecretKind::PublicKey)
    );
}

#[test]
fn keys_and_passwords_alert_separately_for_the_same_name() {
    let env = test_env();
    let (e, _) = engine_with(&env, burst_only());
    let mut all = Vec::new();
    for i in 0..20 {
        all.extend(password(&e, &env, ip(5), "root", &format!("guess{i}")));
    }
    for i in 0..20 {
        all.extend(offer(&e, &env, ip(5), "root", &format!("k{i}")));
    }
    let kinds: Vec<Option<SecretKind>> = of_kind(&all, FindingKind::BruteForce)
        .iter()
        .map(|f| secret_kind(f))
        .collect();
    assert_eq!(kinds, vec![None, Some(SecretKind::PublicKey)]);
}

#[test]
fn distributed_and_low_and_slow_variants_cover_keys() {
    let env = test_env();
    let (e, _) = engine(&env);
    let mut all = Vec::new();
    for i in 0..12u8 {
        all.extend(offer(
            &e,
            &env,
            ip(30 + i % 3),
            &format!("user{i}"),
            "shared",
        ));
    }
    let sp = of_kind(&all, FindingKind::PasswordSpraying);
    let s = sp.first().expect("distributed spraying");
    assert_eq!(s.variant, Some(FindingVariant::Distributed));
    assert_eq!(s.counts.get("sources_for_secret"), Some(&3));
    assert_eq!(secret_kind(s), Some(SecretKind::PublicKey));

    let env = test_env();
    let mut cfg = CredIntelConfig::default();
    cfg.detection.distributed.enabled = false;
    let (e, _) = engine_with(&env, cfg);
    let mut all = Vec::new();
    for i in 0..30 {
        all.extend(offer(&e, &env, ip(6), "root", &format!("k{i}")));
        tick(&env, 600);
    }
    let bf = of_kind(&all, FindingKind::BruteForce);
    assert_eq!(bf.len(), 1);
    assert_eq!(
        bf.first().and_then(|f| f.variant),
        Some(FindingVariant::LowAndSlow)
    );
}

#[test]
fn one_key_on_two_decoys_is_reuse() {
    let env = test_env();
    let (e, _) = engine(&env);
    let on = |decoy: &str, product: &str, user: &str| {
        Observation::new(
            key_cred(user, "planted"),
            ctx(&env, ip(9), decoy, Some(product)),
        )
    };
    let a = e
        .observe(on("dcy_a", "openssh@9.6", "git"), &env)
        .expect("a");
    assert!(a.findings.is_empty());
    let other_name = e
        .observe(on("dcy_b", "openssh@8.9", "deploy"), &env)
        .expect("b");
    assert!(
        of_kind(&other_name.findings, FindingKind::CredentialReuse).is_empty(),
        "reuse is of the (name, key) pair"
    );
    let b = e
        .observe(on("dcy_b", "openssh@8.9", "git"), &env)
        .expect("b");
    let r = of_kind(&b.findings, FindingKind::CredentialReuse);
    let r = r.first().expect("reuse");
    assert_eq!(
        r.entities.decoys,
        vec!["dcy_a".to_owned(), "dcy_b".to_owned()]
    );
    assert_eq!(
        r.entities.public_key_fingerprints,
        vec![fingerprint("planted")]
    );
}

#[test]
fn pair_hashes_of_keys_and_passwords_differ() {
    let env = test_env();
    let (e, _) = engine(&env);
    let key = e
        .observe(key_obs(&env, ip(1), "root", "x"), &env)
        .expect("key")
        .record;
    let typed = e
        .observe(
            obs(&env, ip(1), "root", "publickeyillustrative-blob-x"),
            &env,
        )
        .expect("password")
        .record;
    assert!(key.secret.pair_hash.is_some());
    assert_ne!(key.secret.pair_hash, typed.secret.pair_hash);
    assert_ne!(key.secret.secret_hash, typed.secret.secret_hash);
}

#[test]
fn sources_sharing_a_key_list_are_linked() {
    let env = test_env();
    let (e, _) = engine(&env);
    for i in 0..25 {
        for src in [ip(20), ip(21)] {
            offer(&e, &env, src, &format!("u{i}"), &format!("kit-{i}"));
        }
        offer(&e, &env, ip(22), &format!("u{i}"), &format!("own-{i}"));
        tick(&env, 120);
    }
    let links = e.similarity_links();
    assert_eq!(links.len(), 1);
    assert_eq!(
        links.first().map(|l| (l.a, l.b)),
        Some((ip(20), ip(21))),
        "{links:?}"
    );
}

#[test]
fn keys_can_be_left_out_and_thresholds_set_apart_from_passwords() {
    let env = test_env();
    let mut cfg = burst_only();
    cfg.detection.public_keys.enabled = false;
    let (e, _) = engine_with(&env, cfg);
    for i in 0..40 {
        assert!(offer(&e, &env, ip(1), "root", &format!("k{i}")).is_empty());
    }
    assert_eq!(e.detector_stats().total_events, 0);

    let env = test_env();
    let mut cfg = burst_only();
    cfg.detection
        .public_keys
        .short
        .brute_force_min_secrets_per_user = 5;
    let (e, _) = engine_with(&env, cfg);
    let mut all = Vec::new();
    for i in 0..5 {
        all.extend(password(&e, &env, ip(1), "root", &format!("guess{i}")));
    }
    assert!(all.is_empty());
    for i in 0..5 {
        all.extend(offer(&e, &env, ip(1), "root", &format!("k{i}")));
    }
    assert_eq!(of_kind(&all, FindingKind::BruteForce).len(), 1);

    // From a document, as the console would edit it.
    let parsed: CredIntelConfig = serde_json::from_str(
        r#"{"detection":{"public_keys":{"short":{"spraying_min_users_per_secret":3}}}}"#,
    )
    .expect("config");
    assert!(parsed.detection.public_keys.enabled);
    assert_eq!(
        parsed
            .detection
            .public_keys
            .short
            .spraying_min_users_per_secret,
        3
    );
}

fn engine_on(cfg: CredIntelConfig, keys: &Arc<InMemoryKeyProvider>) -> CredIntel {
    CredIntel::new(cfg, keys.clone(), Arc::new(InMemoryCredStore::default()))
}

#[test]
fn a_checkpoint_keeps_the_key_windows() {
    let env = test_env();
    let (e, keys) = engine(&env);
    for i in 0..15 {
        offer(&e, &env, ip(7), "root", &format!("k{i}"));
    }
    let snap = e.snapshot_detectors();
    let json = serde_json::to_string(&snap).expect("json");
    let back: DetectorSnapshot = serde_json::from_str(&json).expect("parse");
    assert_eq!(back, snap);

    let next = engine_on(CredIntelConfig::default(), &keys);
    let report = next.restore_detectors(&back).expect("restore");
    assert_eq!(report.dropped_events, 0);
    assert_eq!(next.snapshot_detectors(), snap);
    let mut all = Vec::new();
    for i in 15..20 {
        all.extend(offer(&next, &env, ip(7), "root", &format!("k{i}")));
    }
    assert_eq!(of_kind(&all, FindingKind::BruteForce).len(), 1);

    // With keys disabled the events are dropped, and reported as such.
    let mut off = CredIntelConfig::default();
    off.detection.public_keys.enabled = false;
    let without = engine_on(off, &keys);
    let report = without.restore_detectors(&back).expect("restore");
    assert!(report.dropped_events >= 30, "{report:?}");
}

#[test]
fn a_password_only_checkpoint_has_no_key_fields() {
    let env = test_env();
    let (e, _) = engine(&env);
    for i in 0..25 {
        password(&e, &env, ip(7), "root", &format!("guess{i}"));
    }
    let json = serde_json::to_string(&e.snapshot_detectors()).expect("json");
    for field in ["\"keys\":", "key_burst_fired", "fingerprint"] {
        assert!(!json.contains(field), "{field}");
    }
}

#[test]
fn key_windows_survive_a_pepper_rotation() {
    let env = test_env();
    let keys = Arc::new(InMemoryKeyProvider::generate(&env));
    let next = KeyId::new("pep-next");
    keys.add_pepper(next.clone(), [9; 32], false);
    let mut cfg = burst_only();
    cfg.rotation.next = Some(next.clone());
    let e = engine_on(cfg, &keys);
    let mut all = Vec::new();
    for i in 0..15 {
        all.extend(offer(&e, &env, ip(8), "root", &format!("k{i}")));
    }
    assert!(all.is_empty());
    keys.add_pepper(next.clone(), [9; 32], true);
    for i in 15..20 {
        all.extend(offer(&e, &env, ip(8), "root", &format!("k{i}")));
    }
    assert_eq!(of_kind(&all, FindingKind::BruteForce).len(), 1);
    assert_eq!(e.detector_stats().rekey_dropped, 0);
}

/// One attempt of a random stream: source, user, secret, whether it is a key, and the
/// seconds that pass after it.
type Step = (u8, u8, u8, bool, u16);

fn small_config() -> CredIntelConfig {
    let mut c = CredIntelConfig::default();
    let d = &mut c.detection;
    for th in [&mut d.short, &mut d.public_keys.short] {
        th.brute_force_min_secrets_per_user = 3;
        th.spraying_min_users_per_secret = 3;
        th.spraying_min_user_secret_ratio = 1.0;
        th.stuffing_min_pairs = 4;
    }
    for th in [&mut d.long, &mut d.public_keys.long] {
        th.brute_force_min_secrets_per_user = 4;
        th.spraying_min_users_per_secret = 4;
        th.spraying_min_user_secret_ratio = 1.0;
        th.stuffing_min_pairs = 6;
    }
    d.realert_after_secs = 60;
    d.short_window_secs = 120;
    d.long_window_secs = 900;
    d.max_events_short = 12;
    d.max_events_long = 24;
    d.max_total_events = 100;
    d.max_scopes = 4;
    d.distributed.max_events = 32;
    d.distributed.min_sources = 2;
    c
}

fn play(e: &CredIntel, env: &TestEnv, steps: &[Step]) -> Vec<String> {
    let mut seen = Vec::new();
    for (src, user, secret, key, gap) in steps {
        let (user, secret_name) = (format!("u{user}"), format!("s{secret}"));
        let obs = if *key {
            key_obs(env, ip(*src), &user, &secret_name)
        } else {
            obs(env, ip(*src), &user, &secret_name)
        };
        let out = e.observe(obs, env).expect("observe");
        for f in out.findings {
            seen.push(format!(
                "{:?} {:?} {:?} {:?} {:?}",
                f.kind,
                f.variant,
                secret_kind(&f),
                f.counts,
                f.entities.public_key_fingerprints
            ));
        }
        tick(env, u64::from(*gap));
    }
    seen
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// A checkpoint taken anywhere in a mixed stream changes nothing that follows, and the
    /// event budget holds with both streams.
    #[test]
    fn a_restored_engine_behaves_like_the_one_that_went_on(
        // Few sources, names and secrets, and short gaps: patterns cross their thresholds
        // and cross them again on both sides of the checkpoint.
        steps in proptest::collection::vec(
            (0u8..6, 0u8..4, 0u8..6, any::<bool>(), 0u16..40),
            20..90,
        ),
        cut in any::<proptest::sample::Index>(),
    ) {
        let (before, after) = steps.split_at(cut.index(steps.len()));

        let env_a = test_env();
        let keys_a = Arc::new(InMemoryKeyProvider::generate(&env_a));
        let a = engine_on(small_config(), &keys_a);
        play(&a, &env_a, before);
        let snap = a.snapshot_detectors();
        let b = engine_on(small_config(), &keys_a);
        b.restore_detectors(&snap).expect("restore");
        let env_b = TestEnv::new(rsh_base::unix_seconds(&env_a), 99);

        let went_on = play(&a, &env_a, after);
        let restored = play(&b, &env_b, after);
        prop_assert_eq!(went_on, restored);

        let s = a.detector_stats();
        prop_assert!(s.total_events <= 100, "{:?}", s);
        prop_assert!(s.global_events <= 64, "{:?}", s);
        prop_assert!(s.scopes <= 4, "{:?}", s);
    }
}
