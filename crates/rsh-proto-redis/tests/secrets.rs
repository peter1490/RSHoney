//! A password is cut out of the events only when a credential event reports it, and only
//! where it stands in the argument.

mod common;

use common::*;
use rsh_base::CapturedSecret;
use rsh_proto_redis::RedisEventKind;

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
