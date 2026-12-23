//! The MariaDB protocol extensions against what MariaDB 11.8 sent.
//!
//! The scenarios of `tests/fixtures/captured-mariadb-11.8/scenarios.yaml` were run against a
//! real server (`PROVENANCE.md`); `expected.yaml` holds its answers. Here they are replayed
//! against the engine and compared packet for packet. The persona is the illustrative one with
//! the values the capture shows laid over it (`overlay.yaml`): what is compared is the
//! mechanisms (bulk replies, cached and extended metadata, pipelining, cursors), not a MariaDB
//! product profile.

mod common;
mod maria;
#[path = "scenario/mod.rs"]
mod scenario;

use std::sync::Arc;
use std::time::Duration;

use maria::{DIR, Tables, persona, read};
use rsh_base::{ConnInfo, Env, TestEnv};
use rsh_proto_mysql::{MyPersona, MyServices, serve_connection};
use scenario::{BoxStream, Connector, Observed, Recording, ScenarioFile};
use serde::Deserialize;

#[derive(Deserialize)]
struct Expected {
    format: String,
    recordings: Vec<Recording>,
}

struct Engine {
    persona: Arc<MyPersona>,
    services: Arc<MyServices>,
    env: Arc<dyn Env>,
}

impl Connector for Engine {
    fn connect<'a>(
        &'a self,
    ) -> std::pin::Pin<Box<dyn Future<Output = std::io::Result<BoxStream>> + Send + 'a>> {
        let (client, server) = tokio::io::duplex(1 << 20);
        let task = serve_connection(
            server,
            ConnInfo::for_test(),
            self.persona.clone(),
            self.services.clone(),
            self.env.clone(),
        );
        tokio::spawn(task);
        Box::pin(async move { Ok(Box::new(client) as BoxStream) })
    }

    fn tls<'a>(
        &'a self,
        _: BoxStream,
    ) -> std::pin::Pin<Box<dyn Future<Output = std::io::Result<BoxStream>> + Send + 'a>> {
        Box::pin(async { Err(std::io::Error::other("no TLS in these scenarios")) })
    }
}

fn engine(persona: MyPersona) -> Engine {
    Engine {
        persona: Arc::new(persona),
        services: Arc::new(
            MyServices::new(Arc::new(Tables { updated: true }))
                .with_auth_policy(Arc::new(common::Honey::with(&[("root", "LabRoot-2026")])))
                // The greeting offers TLS only with an upgrader; the client does not use it.
                .with_tls(common::rustls_upgrader())
                .with_sequential_ids(4),
        ),
        env: Arc::new(TestEnv::new(1_767_225_600, 7)),
    }
}

#[tokio::test]
async fn mariadb_extensions_replay_matches_reference() {
    let scenarios: ScenarioFile =
        serde_yaml_ng::from_str(&read(&format!("{DIR}/scenarios.yaml"))).expect("scenarios");
    let expected: Expected =
        serde_yaml_ng::from_str(&read(&format!("{DIR}/expected.yaml"))).expect("expected");
    assert_eq!(expected.format, "rsh-mysql-scenario-expected/1");
    let engine = engine(persona());
    let mut different = Vec::new();
    for sc in &scenarios.scenarios {
        let want = expected
            .recordings
            .iter()
            .find(|r| r.id == sc.id)
            .unwrap_or_else(|| panic!("no recording for {}", sc.id));
        let got = scenario::run(&engine, sc, Duration::from_secs(10)).await;
        let (masks, replace) = scenario::compile_masks(&scenarios, sc);
        let got = scenario::normalize(&got, &masks, &replace, &mut Observed::default());
        // The login OK is left out: MariaDB 11.4 and later put a certificate hash and the
        // session variables there, which the crate does not do (README).
        let without_login = |r: &Recording| {
            let mut r = r.clone();
            r.steps.retain(|s| s.kind != "login");
            r
        };
        let diffs = scenario::compare(&without_login(want), &without_login(&got));
        if !diffs.is_empty() {
            different.push(format!("DIFF {}:\n{}", sc.id, diffs.join("\n")));
        }
    }
    assert!(
        different.is_empty(),
        "{} scenarios, {} different\n{}",
        scenarios.scenarios.len(),
        different.len(),
        different.join("\n")
    );
}

/// A bulk command with more rows than the persona reads is refused as a whole.
#[tokio::test]
async fn bulk_rows_past_the_limit_are_refused() {
    let scenarios: ScenarioFile =
        serde_yaml_ng::from_str(&read(&format!("{DIR}/scenarios.yaml"))).expect("scenarios");
    let bulk = scenarios.scenarios.iter().find(|s| s.id == "maria-bulk");
    let mut p = persona();
    p.mariadb.bulk.as_mut().expect("bulk").max_rows = 2;
    let got = scenario::run(
        &engine(p),
        bulk.expect("maria-bulk"),
        Duration::from_secs(10),
    )
    .await;
    // Three rows, then one.
    let answers: Vec<_> = got.steps.iter().filter(|s| s.kind == "bulk").collect();
    let refused = "Incorrect arguments to mysqld_stmt_bulk_execute";
    assert!(
        answers[0].packets[0].contains(refused),
        "{:?}",
        answers[0].packets
    );
    assert!(
        !answers[1].packets[0].contains(refused),
        "{:?}",
        answers[1].packets
    );
}

/// The key derivation against what MariaDB stored for a password, and a signature its
/// connector made (2026-12-21, PROVENANCE.md).
#[test]
fn parsec_matches_what_mariadb_stored_and_the_client_signed() {
    use base64::Engine as _;
    let b64 = |s: &str| {
        base64::engine::general_purpose::STANDARD_NO_PAD
            .decode(s)
            .expect("base64")
    };
    // mysql.user.authentication_string: `P0:<salt>:<public key>`.
    let salt = b64("BSpf3pcP83M2yM+J5XcP73Y0");
    let public = b64("dbVn3kNVzyyhMmGa8GmAht43jJlmgp+pDGU6DRFXJ0Q");
    assert_eq!(
        rsh_proto_mysql::auth::parsec_public_key(b"parsec-pw-2026", &salt, 0).map(Vec::from),
        Some(public)
    );
    let nonce = hex::decode("d228f3b0756fb41c72f06ccc059077354516566e86b23b03cf2d2484188bc25f")
        .expect("hex");
    let answer = hex::decode(concat!(
        "b29f61a7bd35a04709933aad265797546ec1958d7124f703e010d00b96b216b8",
        "99bd4b9fe3ebf23a6ef58c99a73690a84bd0e2503ac1d4807c193f9252897055",
        "fbab72b5f4cd59a5a093dd94f70f7499eb90deab64c7405981e0ee266a978f06"
    ))
    .expect("hex");
    let verify = |password: &[u8], factor, nonce: &[u8]| {
        rsh_proto_mysql::auth::parsec_verify(password, &salt, factor, nonce, &answer)
    };
    assert!(verify(b"parsec-pw-2026", 0, &nonce));
    assert!(!verify(b"parsec-pw-2027", 0, &nonce));
    assert!(!verify(b"parsec-pw-2026", 1, &nonce));
    let mut other = nonce.clone();
    other[0] ^= 1;
    assert!(!verify(b"parsec-pw-2026", 0, &other));
}
