//! Abuse paths: answered per persona, recorded in full, never carried out.

mod common;

use std::path::Path;
use std::time::Duration;

use common::*;
use rsh_proto_redis::{AnomalyKind, EndReason, RedisEventKind, rdb};
use sha2::{Digest, Sha256};

fn unique(tag: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("rsh-proto-redis-{tag}-{}-{nanos}", std::process::id())
}

#[tokio::test(start_paused = true)]
async fn config_set_then_save_goes_to_the_sink_only() {
    let h = harness();
    let (mut c, _t) = connect(&h, alpha(), remote());
    login(&mut c, "default", "alpha-pass").await;
    let fname = unique("authorized_keys");
    let payload = "\n\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIInvented attacker@example\n\n";
    assert_eq!(
        c.call(&["CONFIG", "SET", "dir", "/opt/nowhere"]).await,
        b"-ERR alpha: cannot use directory '/opt/nowhere'\r\n"
    );
    assert_eq!(
        c.call(&["CONFIG", "SET", "dir", "/tmp", "dbfilename", &fname])
            .await,
        b"+OK\r\n"
    );
    assert_eq!(
        c.call(&["CONFIG", "SET", "bind", "1.2.3.4"]).await,
        b"-ERR alpha: parameter 'bind' is read-only\r\n"
    );
    assert_eq!(
        c.call(&["CONFIG", "SET", "nosuch", "1"]).await,
        b"-ERR alpha: unknown parameter 'nosuch'\r\n"
    );
    assert_eq!(
        c.call(&["CONFIG", "GET", "dbfilename"]).await,
        format!("*2\r\n$10\r\ndbfilename\r\n${}\r\n{fname}\r\n", fname.len()).into_bytes()
    );
    assert_eq!(c.call(&["FLUSHALL"]).await, b"+OK\r\n");
    assert_eq!(c.call(&["SET", "x", payload]).await, b"+OK\r\n");
    assert_eq!(c.call(&["SAVE"]).await, b"+OK\r\n");
    assert_eq!(
        c.call(&["BGSAVE"]).await,
        b"+alpha: background save started\r\n"
    );
    assert_eq!(
        c.call(&["LASTSAVE"]).await,
        format!(":{START}\r\n").into_bytes()
    );

    let path = format!("/tmp/{fname}");
    assert!(!Path::new(&path).exists(), "nothing written to the host");

    let files = h.sink.files();
    assert_eq!(files.len(), 2);
    let f = &files[0];
    assert_eq!(f.meta.trigger, "SAVE");
    assert_eq!(f.meta.dir, "/tmp");
    assert_eq!(f.meta.path, path);
    let out = f.outcome.clone().expect("finished");
    assert!(!out.truncated);
    assert_eq!(out.size, f.content.len() as u64);
    assert_eq!(out.sha256, hex::encode(Sha256::digest(&f.content)));
    assert!(f.content.starts_with(b"REDIS0010"));
    assert!(
        f.content
            .windows(payload.len())
            .any(|w| w == payload.as_bytes()),
        "payload in the would-be file"
    );
    let (body, crc) = f.content.split_at(f.content.len() - 8);
    assert_eq!(body.last(), Some(&0xFF));
    assert_eq!(crc, rdb::crc64(0, body).to_le_bytes());
    // Only the attacker's view (FLUSHALL emptied it, then one key) is in the file.
    let ev = kinds(&h)
        .into_iter()
        .find_map(|k| match k {
            RedisEventKind::Persistence {
                path, keys, sha256, ..
            } => Some((path, keys, sha256)),
            _ => None,
        })
        .expect("persistence event");
    assert_eq!(ev, (path, 1, out.sha256));
    let sets: Vec<(Option<String>, bool)> = kinds(&h)
        .into_iter()
        .filter_map(|k| match k {
            RedisEventKind::ConfigSet {
                param, accepted, ..
            } => Some((param.text, accepted)),
            _ => None,
        })
        .collect();
    assert_eq!(sets.len(), 5);
    assert_eq!(sets[0], (Some("dir".into()), false));
    assert_eq!(sets[1], (Some("dir".into()), true));
}

#[tokio::test(start_paused = true)]
async fn persistence_is_capped_and_any_directory_is_virtual() {
    let h = harness();
    let (mut c, _t) = connect(&h, beta(), local());
    let dir = std::env::temp_dir().join(unique("dir"));
    let dir_s = dir.to_string_lossy().into_owned();
    assert_eq!(
        c.call(&["cfg-7f3a", "SET", "dir", &dir_s]).await,
        b"+OK\r\n"
    );
    assert_eq!(
        c.call(&["cfg-7f3a", "SET", "dbfilename", "x.so"]).await,
        b"+OK\r\n"
    );
    assert_eq!(
        c.call(&["BGSAVE"]).await,
        b"+Background saving started (beta)\r\n"
    );
    assert!(!dir.exists(), "directory never created");
    let f = &h.sink.files()[0];
    assert_eq!(f.content.len(), 64, "capped at max_persist_bytes");
    let out = f.outcome.clone().unwrap();
    assert!(out.truncated && out.size > 64);
    assert!(f.content.starts_with(b"REDIS0009"));
    assert!(kinds(&h).iter().any(|k| matches!(
        k,
        RedisEventKind::Anomaly {
            kind: AnomalyKind::PersistTruncated,
            ..
        }
    )));
}

#[tokio::test(start_paused = true)]
async fn replicaof_is_an_indicator_and_never_connects() {
    let h = harness();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let (mut c, _t) = connect(&h, alpha(), remote());
    login(&mut c, "default", "alpha-pass").await;
    assert_eq!(c.call(&["SLAVEOF", "127.0.0.1", &port]).await, b"+OK\r\n");
    assert_eq!(
        c.call(&["REPLICAOF", "evil.example", "notaport"]).await,
        b"-ERR alpha: not an integer\r\n"
    );
    assert_eq!(c.call(&["REPLICAOF", "no", "one"]).await, b"+OK\r\n");
    assert!(
        tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .is_err(),
        "the engine never connects"
    );
    let reps: Vec<(String, Option<String>, Option<String>, bool)> = kinds(&h)
        .into_iter()
        .filter_map(|k| match k {
            RedisEventKind::ReplicationRequest {
                command,
                host,
                port,
                reset,
            } => Some((command, host.text, port.text, reset)),
            _ => None,
        })
        .collect();
    assert_eq!(
        reps,
        vec![
            (
                "SLAVEOF".into(),
                Some("127.0.0.1".into()),
                Some(port.clone()),
                false
            ),
            (
                "REPLICAOF".into(),
                Some("no".into()),
                Some("one".into()),
                true
            ),
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn module_load_debug_and_admin() {
    let h = harness();
    let (mut c, _t) = connect(&h, alpha(), remote());
    login(&mut c, "default", "alpha-pass").await;
    assert_eq!(
        c.call(&["MODULE", "LOAD", "/tmp/exp.so", "a1"]).await,
        b"-ERR alpha: module could not be loaded\r\n"
    );
    assert_eq!(c.call(&["MODULE", "LIST"]).await, b"*0\r\n");
    assert_eq!(
        c.call(&["MODULE", "UNLOAD", "x"]).await,
        b"-ERR alpha: 'module' is not available here\r\n"
    );
    assert_eq!(c.call(&["DEBUG", "SLEEP", "0"]).await, b"+OK\r\n");
    assert_eq!(
        c.call(&["DEBUG", "SEGFAULT"]).await,
        b"-ERR alpha: DEBUG 'SEGFAULT' unavailable\r\n"
    );
    assert_eq!(
        c.call(&["MIGRATE", "10.9.9.9", "6379", "k", "0", "1000"])
            .await,
        b"-ERR alpha: 'migrate' is not available here\r\n"
    );
    let ks = kinds(&h);
    assert!(ks.iter().any(
        |k| matches!(k, RedisEventKind::ModuleLoad { path, args, .. }
        if path.text.as_deref() == Some("/tmp/exp.so") && args.len() == 1)
    ));
    let admins: Vec<String> = ks
        .iter()
        .filter_map(|k| match k {
            RedisEventKind::Admin { command, .. } => Some(command.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(admins, vec!["DEBUG", "DEBUG", "MIGRATE"]);
    assert!(
        ks.iter()
            .any(|k| matches!(k, RedisEventKind::Miss { command, .. } if command == "MIGRATE"))
    );
}

#[tokio::test(start_paused = true)]
async fn scripts_are_captured_never_run() {
    let h = harness();
    let (mut c, _t) = connect(&h, alpha(), remote());
    login(&mut c, "default", "alpha-pass").await;
    assert_eq!(
        c.call(&["EVAL", "return 1", "0"]).await,
        b":1\r\n",
        "recorded by SHA-1"
    );
    let get_script = "return redis.call('GET', KEYS[1])";
    assert_eq!(
        c.call(&["EVAL", get_script, "1", "user:1001", "extra"])
            .await,
        b"-ERR alpha: 'eval' is not available here\r\n"
    );
    assert_eq!(
        c.call(&["EVAL", get_script, "-1"]).await,
        b"-ERR alpha: negative key count\r\n"
    );
    assert_eq!(
        c.call(&["EVAL", get_script, "3", "a"]).await,
        b"-ERR alpha: key count above argument count\r\n"
    );
    assert_eq!(
        c.call(&["EVALSHA", "ffffffffffffffffffffffffffffffffffffffff", "0"])
            .await,
        b"-NOSCRIPT alpha: unknown script\r\n"
    );
    assert_eq!(
        c.call(&["EVALSHA", "D3C21D0C2B9CA22F82737626A27BCAF5D288F99F", "0"])
            .await,
        b"-ERR alpha: 'evalsha' is not available here\r\n",
        "cached by the earlier EVAL, answered as a miss"
    );
    assert_eq!(
        c.call(&["SCRIPT", "LOAD", "return 1"]).await,
        b"$40\r\ne0e1f9fabfc9d4800c877a703b823ac0578ff8db\r\n"
    );
    assert_eq!(
        c.call(&[
            "SCRIPT",
            "EXISTS",
            "e0e1f9fabfc9d4800c877a703b823ac0578ff8db",
            "00"
        ])
        .await,
        b"*2\r\n:1\r\n:0\r\n"
    );
    let scripts: Vec<(String, Option<String>, Vec<String>, bool)> = kinds(&h)
        .into_iter()
        .filter_map(|k| match k {
            RedisEventKind::Script {
                command,
                sha1,
                keys,
                answered,
                ..
            } => Some((
                command,
                sha1,
                keys.into_iter().filter_map(|k| k.text).collect(),
                answered,
            )),
            _ => None,
        })
        .collect();
    assert_eq!(
        scripts[0],
        (
            "EVAL".into(),
            Some("e0e1f9fabfc9d4800c877a703b823ac0578ff8db".into()),
            vec![],
            true
        )
    );
    assert_eq!(
        scripts[1],
        (
            "EVAL".into(),
            Some("d3c21d0c2b9ca22f82737626a27bcaf5d288f99f".into()),
            vec!["user:1001".into()],
            false
        )
    );
    // The key the script would have read is untouched and the script was not interpreted.
    assert_eq!(c.call(&["GET", "user:1001"]).await, b"$5\r\nalice\r\n");
}

#[tokio::test(start_paused = true)]
async fn monitor_mode_is_silent_until_quit() {
    let h = harness();
    let (mut c, task) = connect(&h, beta(), local());
    assert_eq!(c.call(&["MONITOR"]).await, b"+OK\r\n");
    c.put(&["GET", "user:1001"]).await;
    c.put(&["QUIT"]).await;
    assert_eq!(c.drain().await, b"+OK\r\n", "only QUIT is answered");
    assert_eq!(task.await.unwrap().unwrap().end_reason, EndReason::Quit);
    assert!(
        kinds(&h)
            .iter()
            .any(|k| matches!(k, RedisEventKind::Monitor))
    );
}

#[tokio::test(start_paused = true)]
async fn pubsub_resp2_restrictions() {
    let h = harness();
    let (mut c, _t) = connect(&h, beta(), local());
    assert_eq!(
        c.call(&["SUBSCRIBE", "a", "b"]).await,
        b"*3\r\n$9\r\nsubscribe\r\n$1\r\na\r\n:1\r\n"
    );
    assert_eq!(c.raw().await, b"*3\r\n$9\r\nsubscribe\r\n$1\r\nb\r\n:2\r\n");
    assert_eq!(
        c.call(&["GET", "x"]).await,
        b"-ERR beta only (P)SUBSCRIBE / (P)UNSUBSCRIBE / PING / QUIT allowed in this context\r\n"
    );
    assert_eq!(
        c.call(&["PING", "hi"]).await,
        b"*2\r\n$4\r\npong\r\n$2\r\nhi\r\n"
    );
    assert_eq!(c.call(&["PING"]).await, b"*2\r\n$4\r\npong\r\n$0\r\n\r\n");
    assert_eq!(
        c.call(&["UNSUBSCRIBE"]).await,
        b"*3\r\n$11\r\nunsubscribe\r\n$1\r\na\r\n:1\r\n"
    );
    assert_eq!(
        c.raw().await,
        b"*3\r\n$11\r\nunsubscribe\r\n$1\r\nb\r\n:0\r\n"
    );
    assert_eq!(c.call(&["GET", "user:1001"]).await, b"$5\r\nalice\r\n");
    assert_eq!(
        c.call(&["UNSUBSCRIBE"]).await,
        b"*3\r\n$11\r\nunsubscribe\r\n$-1\r\n:0\r\n"
    );
    for i in 0..4 {
        c.put(&["PSUBSCRIBE", &format!("p{i}*")]).await;
        c.raw().await;
    }
    c.put(&["SUBSCRIBE", "over"]).await;
    c.put(&["PING"]).await;
    assert_eq!(
        c.raw().await,
        b"*2\r\n$4\r\npong\r\n$0\r\n\r\n",
        "limit reached: no confirmation"
    );
    assert!(kinds(&h).iter().any(|k| matches!(
        k,
        RedisEventKind::Anomaly {
            kind: AnomalyKind::SubscriptionLimit,
            ..
        }
    )));
}

#[tokio::test(start_paused = true)]
async fn pubsub_resp3_pushes_and_self_delivery() {
    let h = harness();
    let (mut c, _t) = connect(&h, alpha(), remote());
    assert!(
        c.call(&["HELLO", "3", "AUTH", "default", "alpha-pass"])
            .await
            .starts_with(b"%7")
    );
    assert_eq!(
        c.call(&["SUBSCRIBE", "news"]).await,
        b">3\r\n$9\r\nsubscribe\r\n$4\r\nnews\r\n:1\r\n"
    );
    assert_eq!(
        c.call(&["PSUBSCRIBE", "n*"]).await,
        b">3\r\n$10\r\npsubscribe\r\n$2\r\nn*\r\n:2\r\n"
    );
    assert_eq!(
        c.call(&["GET", "user:1001"]).await,
        b"$5\r\nalice\r\n",
        "RESP3 allows commands while subscribed"
    );
    c.put(&["PUBLISH", "news", "hello"]).await;
    assert_eq!(
        c.raw().await,
        b">3\r\n$7\r\nmessage\r\n$4\r\nnews\r\n$5\r\nhello\r\n"
    );
    assert_eq!(
        c.raw().await,
        b">4\r\n$8\r\npmessage\r\n$2\r\nn*\r\n$4\r\nnews\r\n$5\r\nhello\r\n"
    );
    assert_eq!(c.raw().await, b":2\r\n");
}

#[tokio::test(start_paused = true)]
async fn shutdown_variants() {
    let h = harness();
    let (mut c, task) = connect(&h, alpha(), remote());
    login(&mut c, "default", "alpha-pass").await;
    c.put(&["SHUTDOWN"]).await;
    assert_eq!(c.drain().await, b"", "alpha closes without a reply");
    assert_eq!(task.await.unwrap().unwrap().end_reason, EndReason::Shutdown);
    assert_eq!(h.sink.files()[0].meta.trigger, "SHUTDOWN");

    let (mut c, _t) = connect(&h, beta(), local());
    assert_eq!(
        c.call(&["SHUTDOWN", "NOSAVE"]).await,
        b"-ERR beta errors trying to SHUTDOWN\r\n"
    );
    assert_eq!(
        c.call(&["PING"]).await,
        b"+PONG\r\n",
        "a failed shutdown keeps the connection"
    );
    assert_eq!(h.sink.files().len(), 1, "NOSAVE: no would-be file");
}
