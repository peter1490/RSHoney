//! Shared helpers for the integration tests.
#![allow(dead_code)]

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{CapturedCredential, CapturedSecret, TestEnv};
use rsh_credintel::{
    AccountFlags, CredIntel, CredIntelConfig, DirectoryAccount, DirectorySnapshot,
    InMemoryCredStore, InMemoryKeyProvider, Observation, ObservationContext, OrgNaming,
    SourceClass, Timestamp,
};

pub fn test_env() -> TestEnv {
    // 2026-12-14T00:00:00Z.
    TestEnv::new(1_797_206_400, 7)
}

pub fn ip(n: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(203, 0, 113, n))
}

pub fn ctx(
    env: &TestEnv,
    source: IpAddr,
    decoy: &str,
    product: Option<&str>,
) -> ObservationContext {
    ObservationContext {
        observed_at: Timestamp::now(env),
        decoy_id: decoy.to_owned(),
        product: product.map(str::to_owned),
        service: "ssh".to_owned(),
        source_ip: source,
        source_port: Some(40_000),
        session_id: format!("ses_{}", rsh_base::unix_seconds(env)),
        source_class: SourceClass::Unknown,
        internal_decoy: false,
    }
}

pub fn cred(user: &str, password: &str) -> CapturedCredential {
    CapturedCredential {
        mechanism: "password".into(),
        username: Some(user.into()),
        domain: None,
        workstation: None,
        secret: CapturedSecret::Plaintext {
            password: password.into(),
        },
    }
}

pub fn obs(env: &TestEnv, source: IpAddr, user: &str, password: &str) -> Observation {
    Observation::new(
        cred(user, password),
        ctx(env, source, "dcy_a", Some("openssh@9.6")),
    )
}

pub fn obs_on(
    env: &TestEnv,
    source: IpAddr,
    decoy: &str,
    product: &str,
    user: &str,
    password: &str,
) -> Observation {
    Observation::new(cred(user, password), ctx(env, source, decoy, Some(product)))
}

pub fn engine_with(
    env: &TestEnv,
    config: CredIntelConfig,
) -> (CredIntel, Arc<InMemoryKeyProvider>) {
    let keys = Arc::new(InMemoryKeyProvider::generate(env));
    let store = Arc::new(InMemoryCredStore::default());
    (CredIntel::new(config, keys.clone(), store), keys)
}

pub fn engine(env: &TestEnv) -> (CredIntel, Arc<InMemoryKeyProvider>) {
    engine_with(env, CredIntelConfig::default())
}

pub fn tick(env: &TestEnv, secs: u64) {
    env.advance(Duration::from_secs(secs));
}

pub fn snapshot(version: u64) -> DirectorySnapshot {
    let acct = |id: &str, sam: &str, flags: AccountFlags| DirectoryAccount {
        id: id.into(),
        sam_account_name: Some(sam.into()),
        user_principal_name: Some(format!("{sam}@corp.example")),
        email: Some(format!("{sam}@example.com")),
        aliases: Vec::new(),
        flags,
    };
    DirectorySnapshot {
        version,
        taken_at: Timestamp::from_unix_secs(1_797_000_000),
        source: "test".into(),
        organisation: OrgNaming {
            netbios_domains: vec!["CORP".into()],
            upn_suffixes: vec!["corp.example".into()],
            email_domains: vec!["example.com".into()],
            naming_patterns: vec![r"^[a-z]+\.[a-z]+$".into()],
            ..OrgNaming::default()
        },
        accounts: vec![
            acct("u1", "jdoe", AccountFlags::default()),
            acct(
                "u2",
                "adm.root",
                AccountFlags {
                    privileged: true,
                    ..Default::default()
                },
            ),
            acct(
                "u3",
                "ceo",
                AccountFlags {
                    executive: true,
                    ..Default::default()
                },
            ),
        ],
    }
}
