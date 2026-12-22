//! A password is cut out of the events only when a credential event reports it, and only
//! where it stands in the argument.

mod common;

use std::sync::Arc;

use common::*;
use rsh_base::{AuthPolicy, BoxFuture, CapturedSecret, ConnInfo, Env};
use rsh_proto_redis::keyspace::Store;
use rsh_proto_redis::{
    PersistenceSink, RedisEvent, RedisEventKind, RedisHandler, RedisServices, serve_connection,
};

/// Every text of the events that are not credentials.
fn outside(h: &Harness) -> String {
    kinds(h)
        .into_iter()
        .filter(|k| !matches!(k, RedisEventKind::Credential { .. }))
        .map(|k| serde_json::to_string(&k).unwrap())
        .collect()
}

fn reported(h: &Harness) -> Vec<String> {
    kinds(h)
        .into_iter()
        .filter_map(|k| match k {
            RedisEventKind::Credential { credential, .. } => match credential.secret {
                CapturedSecret::Plaintext { password } => Some(password),
                _ => None,
            },
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn scripts_sentinel_options_and_transactions() {
    let h = harness();
    let (mut c, task) = connect(&h, alpha(), remote());
    c.call(&["AUTH", "alpha-pass"]).await;
    let script = "return redis.call('config','set','requirepass','Pw-lua-1')";
    c.call(&["EVAL", script, "0"]).await;
    c.call(&[
        "EVAL",
        "return redis.call('auth', ARGV[1])",
        "0",
        "Pw-argv-2",
    ])
    .await;
    c.call(&["SENTINEL", "SET", "mymaster", "auth-pass", "Pw-sent-3"])
        .await;
    c.call(&["MULTI"]).await;
    c.call(&["CONFIG", "SET", "requirepass", "Pw-multi-4"])
        .await;
    c.call(&["EXEC"]).await;
    c.put(&["QUIT"]).await;
    let _ = c.drain().await;
    let _ = task.await;
    let got = reported(&h);
    for password in ["Pw-lua-1", "Pw-argv-2", "Pw-sent-3", "Pw-multi-4"] {
        assert!(got.iter().any(|p| p == password), "{password}: {got:?}");
        assert!(!outside(&h).contains(password), "{password}");
    }
    // Only the password is replaced in the script.
    assert!(outside(&h).contains("'requirepass','[redacted]')"));
}

#[tokio::test]
async fn what_is_not_reported_stays() {
    let h = harness();
    let (mut c, task) = connect(&h, alpha(), remote());
    c.call(&["AUTH", "alpha-pass"]).await;
    // Passwords of rules past the recorded arguments of one command are not reported.
    let rules: Vec<String> = (0..200).map(|i| format!(">Pw-rule-{i:03}")).collect();
    let mut line = vec!["ACL", "SETUSER", "eve"];
    line.extend(rules.iter().map(String::as_str));
    c.call(&line).await;
    // A script that does not log in with its argument.
    c.call(&["EVAL", "return ARGV[1]", "0", "Pw-plain-5"]).await;
    c.put(&["QUIT"]).await;
    let _ = c.drain().await;
    let _ = task.await;
    let got = reported(&h);
    let shown = outside(&h);
    for i in 0..200 {
        let password = format!("Pw-rule-{i:03}");
        // Past the arguments an event keeps, a rule is neither reported nor shown.
        if shown.contains(&password) {
            assert!(!got.contains(&password), "{password}");
        }
    }
    assert!(shown.contains(">[redacted]"));
    assert!(shown.contains("Pw-plain-5"));
}

/// The shipped handler, as one that cannot keep a credential.
struct Refusing(Arc<RedisServices>);

impl RedisHandler for Refusing {
    fn on_event(&self, conn: &ConnInfo, event: &RedisEvent) {
        self.0.on_event(conn, event);
    }
    fn on_credential(&self, _conn: &ConnInfo, _event: &RedisEvent) -> bool {
        false
    }
    fn auth_policy(&self) -> &dyn AuthPolicy {
        self.0.auth_policy()
    }
    fn store(&self) -> &Store {
        self.0.store()
    }
    fn persistence_sink(&self) -> &dyn PersistenceSink {
        self.0.persistence_sink()
    }
    fn shutdown_signal(&self) -> BoxFuture<'_, ()> {
        self.0.shutdown_signal()
    }
}

#[tokio::test]
async fn a_password_no_credential_event_kept_is_cut_nowhere() {
    let h = harness();
    let (a, b) = tokio::io::duplex(1 << 20);
    let handler = Arc::new(Refusing(h.services.clone()));
    let task = tokio::spawn(serve_connection(
        b,
        remote(),
        alpha(),
        handler,
        h.env.clone() as Arc<dyn Env>,
    ));
    let mut c = Client::new(a);
    c.call(&["AUTH", "Pw-bad-1"]).await;
    c.call(&["AUTH", "alpha-pass"]).await;
    c.call(&["ACL", "SETUSER", "eve", ">Pw-rule-2"]).await;
    c.call(&["CONFIG", "SET", "requirepass", "Pw-cfg-3"]).await;
    let script = "return redis.call('config','set','masterauth','Pw-lua-4')";
    c.call(&["EVAL", script, "0"]).await;
    c.put(&["QUIT"]).await;
    let _ = c.drain().await;
    let _ = task.await;
    assert!(reported(&h).is_empty());
    let shown = outside(&h);
    for password in [
        "Pw-bad-1",
        "alpha-pass",
        "Pw-rule-2",
        "Pw-cfg-3",
        "Pw-lua-4",
    ] {
        assert!(shown.contains(password), "{password}: {shown}");
    }
    assert!(!shown.contains("[redacted]"), "{shown}");
}

#[tokio::test]
async fn a_long_transaction_keeps_every_password_cut() {
    let h = harness();
    let mut persona = (*alpha()).clone();
    persona.limits.max_multi_queue = 2000;
    let (mut c, task) = connect(&h, Arc::new(persona), remote());
    c.call(&["AUTH", "alpha-pass"]).await;
    c.call(&["MULTI"]).await;
    for i in 0..1100 {
        let password = format!("Pw-queued-{i:04}");
        c.call(&["CONFIG", "SET", "requirepass", &password]).await;
    }
    c.call(&["EXEC"]).await;
    c.put(&["QUIT"]).await;
    let _ = c.drain().await;
    let _ = task.await;
    let got = reported(&h);
    assert!(got.iter().any(|p| p == "Pw-queued-1099"), "{}", got.len());
    let shown = outside(&h);
    let left = shown.matches("Pw-queued-").count();
    assert_eq!(left, 0, "{left} shown");
}
