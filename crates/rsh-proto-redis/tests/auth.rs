//! Credentials: both forms captured, decisions from the policy, failures paced.

mod common;

use std::time::Duration;

use common::*;
use rsh_base::{AuthDecision, CapturedSecret};
use rsh_proto_redis::{AuthForm, RedisEventKind};
use tokio::time::Instant;

fn credentials(h: &Harness) -> Vec<(rsh_base::CapturedCredential, AuthForm, String, AuthDecision)> {
    kinds(h)
        .into_iter()
        .filter_map(|k| match k {
            RedisEventKind::Credential {
                credential,
                form,
                via,
                decision,
            } => Some((credential, form, via, decision)),
            _ => None,
        })
        .collect()
}

#[tokio::test(start_paused = true)]
async fn password_only_and_user_password_forms() {
    let h = harness();
    let (mut c, task) = connect(&h, alpha(), remote());
    let t0 = Instant::now();
    assert_eq!(
        c.call(&["AUTH", "wrong"]).await,
        b"-WRONGPASS alpha rejects that user or password\r\n"
    );
    assert!(
        t0.elapsed() >= Duration::from_millis(250),
        "failure delay from the persona"
    );
    assert_eq!(
        c.call(&["AUTH", "ops", "nope"]).await,
        b"-WRONGPASS alpha rejects that user or password\r\n"
    );
    assert_eq!(
        c.call(&["GET", "user:1001"]).await,
        b"-NOAUTH alpha wants a password first\r\n"
    );
    let t1 = Instant::now();
    assert_eq!(c.call(&["AUTH", "alpha-pass"]).await, b"+OK\r\n");
    assert!(
        t1.elapsed() < Duration::from_millis(250),
        "no delay on success"
    );
    assert_eq!(c.call(&["GET", "user:1001"]).await, b"$5\r\nalice\r\n");
    assert_eq!(c.call(&["AUTH", "ops", "ops-pass"]).await, b"+OK\r\n");
    c.put(&["QUIT"]).await;
    let _ = c.drain().await;
    let sum = task.await.unwrap().unwrap();
    assert_eq!(sum.credentials, 4);
    assert_eq!(sum.user.as_deref(), Some("ops"));
    assert_eq!(sum.principal.as_deref(), Some("honey-ops"));

    let creds = credentials(&h);
    assert_eq!(creds.len(), 4);
    let (c0, f0, v0, d0) = &creds[0];
    assert_eq!(c0.mechanism, "password");
    assert_eq!(
        c0.username.as_deref(),
        Some("default"),
        "password-only AUTH records the default user"
    );
    assert_eq!(
        c0.secret,
        CapturedSecret::Plaintext {
            password: "wrong".into()
        }
    );
    assert_eq!(
        (*f0, v0.as_str(), d0),
        (AuthForm::PasswordOnly, "auth", &AuthDecision::Reject)
    );
    let (c1, f1, _, _) = &creds[1];
    assert_eq!(c1.username.as_deref(), Some("ops"));
    assert_eq!(*f1, AuthForm::UserPassword);
    assert_eq!(
        creds[2].3,
        AuthDecision::Accept {
            principal: "honey-default".into()
        }
    );
    // Every event serialises.
    for e in events(&h) {
        serde_json::to_string(&e).expect("serialisable");
    }
}

#[tokio::test(start_paused = true)]
async fn hello_auth_and_binary_password() {
    let h = harness();
    let (mut c, _task) = connect(&h, alpha(), remote());
    c.send(&encode(&[b"AUTH", b"default", b"\xff\x00pw"])).await;
    assert_eq!(
        c.raw().await,
        b"-WRONGPASS alpha rejects that user or password\r\n"
    );
    assert_eq!(
        c.call(&["HELLO", "3", "AUTH", "ops", "bad"]).await,
        b"-WRONGPASS alpha rejects that user or password\r\n"
    );
    let creds = credentials(&h);
    assert_eq!(
        creds[0].0.secret,
        CapturedSecret::PlaintextBytes {
            password: b"\xff\x00pw".to_vec()
        }
    );
    assert_eq!(creds[1].2, "hello");
    assert_eq!(creds[1].1, AuthForm::UserPassword);
    // A failed HELLO does not switch protocol.
    assert_eq!(
        c.call(&["GET", "x"]).await,
        b"-NOAUTH alpha wants a password first\r\n"
    );
    let r = c.call(&["HELLO", "3", "AUTH", "ops", "ops-pass"]).await;
    assert!(r.starts_with(b"%7\r\n"));
    assert_eq!(c.call(&["GET", "x"]).await, b"_\r\n");
}

#[tokio::test(start_paused = true)]
async fn reset_deauthenticates() {
    let h = harness();
    let (mut c, _task) = connect(&h, alpha(), remote());
    login(&mut c, "default", "alpha-pass").await;
    assert_eq!(c.call(&["SELECT", "2"]).await, b"+OK\r\n");
    assert_eq!(c.call(&["RESET"]).await, b"+RESET\r\n");
    assert_eq!(
        c.call(&["GET", "user:1001"]).await,
        b"-NOAUTH alpha wants a password first\r\n"
    );
}

#[tokio::test(start_paused = true)]
async fn auth_without_password_is_still_captured() {
    let h = harness();
    let (mut c, _task) = connect(&h, beta(), local());
    assert_eq!(
        c.call(&["AUTH", "hunter2"]).await,
        b"-ERR beta: client sent AUTH but no password is set\r\n"
    );
    let creds = credentials(&h);
    assert_eq!(creds.len(), 1);
    assert_eq!(
        creds[0].0.secret,
        CapturedSecret::Plaintext {
            password: "hunter2".into()
        }
    );
}
