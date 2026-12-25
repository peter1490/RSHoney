//! What a connection counts as against its source (`SshSummary::admission`), for the kinds
//! of request the Golden Lab reference `openssh-10.0p1` was measured with: the experiments
//! of `penalty-captures.jsonl` show which of them it punishes as a failed login (5 s) and
//! which as a connection that attempted nothing (1 s).

mod common;

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use common::{EchoBackend, host_keys};
use rsh_base::{ConnInfo, Env, TestEnv};
use rsh_proto_ssh::admission::Outcome;
use rsh_proto_ssh::probe::{AccountPolicy, Probe, ProbeConfig, build, msg, probe_user_key};
use rsh_proto_ssh::{SshPersona, SshServices};

const PERSONA: &str = include_str!("fixtures/captured-openssh-10.0p1/persona.yaml");
const PUBLICKEY: &str = include_str!("fixtures/captured-openssh-10.0p1/publickey-penalties.json");

fn persona() -> SshPersona {
    serde_yaml_ng::from_str(PERSONA).expect("captured persona")
}

/// What one connection that sends these requests after the service request counts as.
async fn outcome(requests: &[Request]) -> Outcome {
    let policy = AccountPolicy::new(vec![("jsmith".into(), "Northwind2026!".into())]);
    let services = SshServices::new(host_keys(), Arc::new(policy), Arc::new(EchoBackend));
    let (client, server) = tokio::io::duplex(1 << 20);
    let env: Arc<dyn Env> = Arc::new(TestEnv::new(1_797_379_200, 9));
    let serve = tokio::spawn(rsh_proto_ssh::serve_connection(
        server,
        ConnInfo::for_test(),
        Arc::new(persona()),
        Arc::new(services),
        Arc::clone(&env),
    ));
    let mut probe = Probe::new(Box::new(client), "outcome", ProbeConfig::default(), env);
    probe.handshake().await.expect("handshake");
    if !requests.is_empty() {
        assert!(probe.userauth_service().await);
    }
    for request in requests {
        let payload = match request {
            Request::Bytes(b) => b.clone(),
            Request::Signed(user) => {
                probe.signed_publickey_request(user, &probe_user_key(), "ssh-ed25519")
            }
        };
        probe.send(&payload).await.expect("request");
        let answer = probe
            .recv_until(
                &[msg::USERAUTH_SUCCESS, msg::USERAUTH_FAILURE],
                Duration::from_secs(30),
            )
            .await;
        assert!(answer.is_some(), "no answer");
    }
    probe.shutdown().await;
    drop(probe);
    serve.await.expect("served").expect("summary").admission
}

enum Request {
    Bytes(Vec<u8>),
    /// A signed `publickey` request with a key no account knows.
    Signed(&'static str),
}

#[tokio::test(start_paused = true)]
async fn what_counts_against_a_source_is_what_counted_on_the_reference() {
    use Request::{Bytes, Signed};
    let none = |user: &str| Bytes(build::auth_none(user, "ssh-connection"));
    let password = |user: &str, p: &str| Bytes(build::auth_password(user, "ssh-connection", p));
    let change = Bytes(build::auth_password_change(
        "jsmith",
        "Northwind2026!",
        "New-Pass-2",
    ));
    let query = |user: &str| {
        let key = probe_user_key();
        let blob = key.public_blob();
        Bytes(build::auth_publickey_query(user, "ssh-ed25519", blob))
    };
    for (what, requests, counts) in [
        ("kex only", vec![], Outcome::NoAuth),
        ("none", vec![none("jsmith")], Outcome::NoAuth),
        (
            "wrong password",
            vec![password("jsmith", "wrong-Pass-1")],
            Outcome::AuthFailed,
        ),
        (
            "password for no account",
            vec![password("rsh-nobody", "wrong-Pass-1")],
            Outcome::AuthFailed,
        ),
        ("password change", vec![change], Outcome::NoAuth),
        ("unknown key", vec![Signed("jsmith")], Outcome::AuthFailed),
        ("key query", vec![query("jsmith")], Outcome::AuthFailed),
        (
            "key for no account",
            vec![Signed("rsh-nobody")],
            Outcome::NoAuth,
        ),
        (
            "query for no account",
            vec![query("rsh-nobody")],
            Outcome::NoAuth,
        ),
        // The style and the role are no part of the account.
        (
            "key with a style",
            vec![Signed("jsmith:x")],
            Outcome::AuthFailed,
        ),
        (
            "empty password",
            vec![password("jsmith", "")],
            Outcome::AuthFailed,
        ),
        (
            "right password",
            vec![password("jsmith", "Northwind2026!")],
            Outcome::Authenticated,
        ),
    ] {
        assert_eq!(outcome(&requests).await, counts, "{what}");
    }
}

#[derive(serde::Deserialize)]
struct PublickeyCaptures {
    experiments: Vec<PublickeyExperiment>,
}

#[derive(serde::Deserialize)]
struct PublickeyExperiment {
    name: String,
    algorithm: String,
    blob: String,
    refused_at_connection: u32,
}

/// A `publickey` request is a login attempt only for a key the server reads in full, under an
/// algorithm it takes that fits the key: not for `ssh-rsa` (SHA-1), a key type or blob it
/// cannot use, or an RSA modulus that is too short.
#[tokio::test(start_paused = true)]
async fn a_key_the_reference_does_not_use_is_no_login_attempt() {
    let captures: PublickeyCaptures = serde_json::from_str(PUBLICKEY).expect("captures");
    assert!(captures.experiments.len() >= 20);
    let mut differences = Vec::new();
    for e in captures.experiments {
        let blob = base64::engine::general_purpose::STANDARD
            .decode(&e.blob)
            .expect("blob");
        let query = build::auth_publickey_query("jsmith", &e.algorithm, &blob);
        // Five connections at 5 s each cross the reference's 15 s; at 1 s each it takes
        // about twenty.
        let counts = if e.refused_at_connection <= 6 {
            Outcome::AuthFailed
        } else {
            Outcome::NoAuth
        };
        let got = outcome(&[Request::Bytes(query)]).await;
        if got != counts {
            differences.push(format!("{}: {got:?}, reference {counts:?}", e.name));
        }
    }
    assert!(differences.is_empty(), "{differences:#?}");
}

/// The reference answered an empty password within 20 ms, a wrong one after seconds.
#[tokio::test(start_paused = true)]
async fn an_empty_password_is_refused_without_the_failure_delay() {
    let took = |password: &'static str| async move {
        let started = tokio::time::Instant::now();
        let request = build::auth_password("jsmith", "ssh-connection", password);
        outcome(&[Request::Bytes(request)]).await;
        started.elapsed()
    };
    let empty = took("").await;
    assert!(empty < Duration::from_millis(100), "{empty:?}");
    let wrong = took("wrong-Pass-1").await;
    assert!(wrong >= Duration::from_secs(1), "{wrong:?}");
}
