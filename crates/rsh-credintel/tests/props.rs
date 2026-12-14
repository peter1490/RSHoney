//! Property tests: arbitrary bytes as user name and secret, including invalid UTF-8 and very
//! long values. No panic, bounded memory, raw bytes preserved.

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;

use common::*;
use proptest::prelude::*;
use rsh_base::{CapturedCredential, CapturedSecret};
use rsh_credintel::*;

fn bytes(max: usize) -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..64),
        proptest::collection::vec(any::<u8>(), 0..max),
        // Long runs of one byte, including invalid UTF-8 lead bytes.
        (any::<u8>(), 0..max).prop_map(|(b, n)| vec![b; n]),
    ]
}

fn obs_bytes(
    env: &rsh_base::TestEnv,
    user: &[u8],
    secret: Vec<u8>,
    domain: Option<String>,
) -> Observation {
    Observation::new(
        CapturedCredential {
            mechanism: String::from_utf8_lossy(user).into_owned(),
            username: Some(String::from_utf8_lossy(user).into_owned()),
            domain,
            workstation: Some(String::from_utf8_lossy(user).into_owned()),
            secret: CapturedSecret::PlaintextBytes { password: secret },
        },
        ctx(env, ip(1), "dcy", Some("p@1")),
    )
    .with_raw_username(user.to_vec())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 96, ..ProptestConfig::default() })]

    #[test]
    fn intake_preserves_raw_bytes_and_bounds_size(
        user in bytes(70_000),
        secret in bytes(70_000),
        domain in proptest::option::of(".{0,40}"),
    ) {
        let env = test_env();
        let limits = IntakeLimits::default();
        let keys = Arc::new(InMemoryKeyProvider::generate(&env));
        let p = Protector::new(keys.clone(), ShapeConfig::default(), limits.clone());
        let rec = p.protect(obs_bytes(&env, &user, secret.clone(), domain), &env).expect("protect");

        // User name: a lossless prefix, bounded, original length recorded.
        let u = rec.username.as_ref().expect("username");
        prop_assert!(u.as_bytes().len() <= limits.max_name_bytes);
        prop_assert!(user.starts_with(u.as_bytes()));
        prop_assert_eq!(u.original_len(), user.len() as u64);
        prop_assert_eq!(u.is_truncated(), u.as_bytes().len() < user.len());

        // Secret: bounded sealed copy, hash over the whole value.
        prop_assert_eq!(rec.secret.original_len, secret.len() as u64);
        prop_assert_eq!(rec.secret.truncated, secret.len() > limits.max_secret_bytes);
        let h = rec.secret.secret_hash.clone().expect("hash");
        prop_assert_eq!(secret_hash_with(keys.as_ref(), &h.key_id, &secret).ok(), Some(h));

        // Serialised size is bounded whatever the input size.
        let json = serde_json::to_string(&rec).expect("json");
        prop_assert!(json.len() < 64 * 1024, "record JSON is {} bytes", json.len());
        let back: CredentialRecord = serde_json::from_str(&json).expect("parse");
        prop_assert_eq!(back.username.as_ref().map(|x| x.as_bytes().to_vec()), Some(u.as_bytes().to_vec()));

        // The reveal returns the exact (possibly truncated) bytes.
        let revealer = Revealer::new(
            keys,
            Arc::new(RoleGrantPolicy { roles: BTreeSet::from(["admin".to_owned()]), require_grant: false }),
            Arc::new(MemoryAuditSink::new()),
        );
        let rt = tokio::runtime::Builder::new_current_thread().build().expect("rt");
        let who = Requester { principal: "p".into(), roles: vec!["admin".into()], grant: None };
        let why = RevealReason { text: "property test".into(), case_id: None };
        let r = rt.block_on(revealer.reveal(&rec, &who, &why, &env)).expect("reveal");
        match r.secret {
            RevealedSecret::Password(s) => {
                let n = secret.len().min(limits.max_secret_bytes);
                prop_assert_eq!(s.expose(), &secret[..n]);
            }
            other => prop_assert!(false, "unexpected {:?}", other),
        }
    }

    #[test]
    fn engine_never_panics_on_arbitrary_attempts(
        attempts in proptest::collection::vec((bytes(2_000), bytes(2_000), 0u8..4, 0u64..4_000), 1..40),
    ) {
        let env = test_env();
        let mut cfg = CredIntelConfig::default();
        // Low thresholds so detectors fire on random input too.
        cfg.detection.short.brute_force_min_secrets_per_user = 2;
        cfg.detection.short.spraying_min_users_per_secret = 2;
        cfg.detection.short.stuffing_min_pairs = 2;
        cfg.detection.long.brute_force_min_secrets_per_user = 3;
        cfg.detection.distributed.min_sources = 2;
        cfg.detection.wordlist.min_distinct_secrets = 1;
        let (e, keys) = engine_with(&env, cfg);
        e.directory().install(&snapshot(1)).expect("install");
        e.set_default_credentials(serde_yaml_ng::from_str(
            include_str!("fixtures/illustrative-default-credentials.yaml"),
        ).expect("fixture"));
        e.honey().register(HoneyCredentialSpec {
            id: "h".into(),
            username: "svc".into(),
            domain: None,
            secret: SecretBytes::copy_from(b"x"),
            planted_at: "p".into(),
            planted_on: Timestamp::default(),
            campaign: None,
        }, keys.as_ref()).expect("register");
        for (user, secret, src, adv) in attempts {
            tick(&env, adv);
            let mut o2 = obs_bytes(&env, &user, secret, None);
            if src % 2 == 0 {
                // Same bytes as user name and secret, from another source.
                o2 = obs_bytes(&env, &user, user.clone(), None);
            }
            let o2 = {
                let mut c = o2.context().clone();
                c.source_ip = ip(src);
                drop(o2);
                Observation::new(
                    CapturedCredential {
                        mechanism: "password".into(),
                        username: Some(String::from_utf8_lossy(&user).into_owned()),
                        domain: None,
                        workstation: None,
                        secret: CapturedSecret::PlaintextBytes { password: user.iter().rev().copied().collect() },
                    },
                    c,
                )
                .with_raw_username(user.clone())
            };
            let out = e.observe(o2, &env).expect("observe");
            for f in &out.findings {
                serde_json::to_string(f).expect("finding serialises");
            }
        }
        let _ = e.sweep(&env);
    }

    #[test]
    fn name_handling_never_panics(user in bytes(5_000), domain in proptest::option::of(bytes(100))) {
        let n = normalize(&user, domain.as_deref());
        prop_assert!(n.local.chars().count() <= 1024);
        let m = DirectoryMatcher::new(DirectoryLimits::default());
        m.install(&snapshot(1)).expect("install");
        let _ = m.classify(&n);
        let _ = n.is_email_shaped();
    }

    #[test]
    fn shape_analysis_never_panics(secret in bytes(10_000), user in proptest::option::of(".{0,20}")) {
        let a = shape_analyzer();
        let f = a.analyse(&secret, user.as_deref());
        prop_assert_eq!(f.length_bytes as usize, secret.len());
        prop_assert!(f.structure.chars().count() <= 17);
    }

    #[test]
    fn other_secret_forms_never_panic(
        scheme in ".{0,200}",
        challenge in bytes(10_000),
        response in bytes(10_000),
        line in proptest::option::of(".{0,300}"),
        blob in bytes(5_000),
    ) {
        let env = test_env();
        let (e, _) = engine(&env);
        let forms = vec![
            CapturedSecret::ChallengeResponse { scheme: scheme.clone(), challenge: challenge.clone(), response: response.clone(), crackable: line },
            CapturedSecret::Hash { scheme: scheme.clone(), value: String::from_utf8_lossy(&response).into_owned() },
            CapturedSecret::PublicKey { algorithm: scheme.clone(), fingerprint_sha256: String::new(), blob },
            CapturedSecret::None,
        ];
        for secret in forms {
            let o = Observation::new(
                CapturedCredential { mechanism: scheme.clone(), username: Some(scheme.clone()), domain: Some(scheme.clone()), workstation: None, secret },
                ctx(&env, ip(3), "dcy", None),
            );
            let out = e.observe(o, &env).expect("observe");
            let json = serde_json::to_string(&out.record).expect("json");
            prop_assert!(json.len() < 64 * 1024);
        }
    }
}

fn shape_analyzer() -> rsh_credintel::shape::ShapeAnalyzer {
    rsh_credintel::shape::ShapeAnalyzer::new(ShapeConfig {
        org_terms: vec!["Galaxie".into(), "x".into()],
        ..ShapeConfig::default()
    })
}
