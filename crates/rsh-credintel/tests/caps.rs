//! What counts as one source, what the caps forget (and that it is counted), and that the
//! two kinds of secret keep their alerts apart.

mod common;

use std::net::IpAddr;

use common::*;
use rsh_base::{CapturedCredential, CapturedSecret, TestEnv};
use rsh_credintel::*;

fn offer(e: &CredIntel, env: &TestEnv, src: IpAddr, user: &str, key: &str) -> Vec<Finding> {
    let cred = CapturedCredential {
        mechanism: "publickey".into(),
        username: Some(user.into()),
        domain: None,
        workstation: None,
        secret: CapturedSecret::PublicKey {
            algorithm: "ssh-ed25519".into(),
            fingerprint_sha256: format!("SHA256:illustrative-{key}"),
            blob: format!("illustrative-blob-{key}").into_bytes(),
        },
    };
    let out = e
        .observe(
            Observation::new(cred, ctx(env, src, "dcy_a", Some("openssh@9.6"))),
            env,
        )
        .expect("observe");
    tick(env, 5);
    out.findings
}

fn password(e: &CredIntel, env: &TestEnv, src: IpAddr, user: &str, pw: &str) -> Vec<Finding> {
    let out = e.observe(obs(env, src, user, pw), env).expect("observe");
    tick(env, 5);
    out.findings
}

fn brute(f: &[Finding], variant: FindingVariant) -> Vec<&Finding> {
    f.iter()
        .filter(|x| x.kind == FindingKind::BruteForce && x.variant == Some(variant))
        .collect()
}

fn v6(network: u16, host: u64) -> IpAddr {
    let host = |shift: u32| (host >> shift) as u16;
    IpAddr::V6(std::net::Ipv6Addr::new(
        0x2001,
        0xdb8,
        0,
        network,
        host(48),
        host(32),
        host(16),
        host(0),
    ))
}

#[test]
fn a_key_burst_does_not_hide_a_distributed_password_attack_on_the_same_name() {
    let env = test_env();
    let mut cfg = CredIntelConfig::default();
    cfg.detection.low_and_slow = false;
    let (e, _) = engine_with(&env, cfg);

    let mut keys = Vec::new();
    for i in 0..20 {
        keys.extend(offer(&e, &env, ip(1), "root", &format!("k{i}")));
    }
    assert_eq!(brute(&keys, FindingVariant::Burst).len(), 1);

    // The burst was reported: the same keys seen from all sources are not news.
    for n in 2..5 {
        keys.extend(offer(&e, &env, ip(n), "root", "shared"));
    }
    assert!(
        brute(&keys, FindingVariant::Distributed).is_empty(),
        "{keys:?}"
    );

    // Passwords are another matter: several quiet sources are still a distributed attack.
    let mut words = Vec::new();
    for i in 0..30u8 {
        words.extend(password(
            &e,
            &env,
            ip(10 + i % 5),
            "root",
            &format!("illustrative-{i}"),
        ));
    }
    assert!(brute(&words, FindingVariant::Burst).is_empty());
    assert_eq!(
        brute(&words, FindingVariant::Distributed).len(),
        1,
        "{words:?}"
    );
}

#[test]
fn addresses_of_one_ipv6_network_are_one_source() {
    let env = test_env();
    let (e, _) = engine_with(&env, CredIntelConfig::default());
    let mut all = Vec::new();
    for i in 0..25u64 {
        let from = v6(1, 0x1111_0000_0000 + i);
        all.extend(password(
            &e,
            &env,
            from,
            "root",
            &format!("illustrative-{i}"),
        ));
    }
    // One host using a new address each time is one noisy source, not many quiet ones.
    let burst = brute(&all, FindingVariant::Burst);
    assert_eq!(burst.len(), 1, "{all:?}");
    assert!(brute(&all, FindingVariant::Distributed).is_empty());
    assert_eq!(e.detector_stats().scopes, 1);
    // The finding names the address that was actually used.
    assert_eq!(
        burst[0].entities.source_ips,
        vec![v6(1, 0x1111_0000_0000 + 19)]
    );
    // Another network is another source.
    password(&e, &env, v6(2, 1), "root", "illustrative-x");
    assert_eq!(e.detector_stats().scopes, 2);
}

#[test]
fn sources_forgotten_to_keep_the_caps_are_counted() {
    let env = test_env();
    let mut cfg = CredIntelConfig::default();
    cfg.detection.max_scopes = 2;
    cfg.detection.wordlist.max_sources = 3;
    let (e, _) = engine_with(&env, cfg);
    for n in 1..=3 {
        password(&e, &env, ip(n), "root", "illustrative-a");
    }
    let s = e.detector_stats();
    assert_eq!((s.scopes, s.evicted_sources), (2, 1));
    assert_eq!((s.wordlist_sources, s.evicted_wordlist_sources), (3, 0));
    for n in 4..=5 {
        password(&e, &env, ip(n), "root", "illustrative-a");
    }
    let s = e.detector_stats();
    assert_eq!((s.scopes, s.evicted_sources), (2, 3));
    assert_eq!((s.wordlist_sources, s.evicted_wordlist_sources), (3, 2));
}
