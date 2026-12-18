//! Interoperability with a maintained Rust client (`redis` 1.8.5) over real TCP on loopback.

mod common;

use std::collections::HashMap;
use std::sync::Arc;

use common::*;
use redis::AsyncCommands;
use rsh_base::{ConnInfo, Env};
use rsh_proto_redis::{RedisEventKind, RedisHandler, RedisPersona, serve_connection};
use tokio::net::TcpListener;

/// Serves `persona` on an ephemeral loopback port; the test, not the engine, listens.
async fn serve(h: &Harness, persona: Arc<RedisPersona>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let services: Arc<dyn RedisHandler> = h.services.clone();
    let env: Arc<dyn Env> = h.env.clone();
    tokio::spawn(async move {
        while let Ok((sock, peer)) = listener.accept().await {
            let mut conn = ConnInfo::for_test();
            conn.peer = peer;
            conn.local = sock.local_addr().unwrap_or(conn.local);
            tokio::spawn(serve_connection(
                sock,
                conn,
                Arc::clone(&persona),
                Arc::clone(&services),
                Arc::clone(&env),
            ));
        }
    });
    port
}

#[tokio::test]
async fn resp2_client_with_password() {
    let h = harness();
    let port = serve(&h, alpha()).await;
    let client =
        redis::Client::open(format!("redis://default:alpha-pass@127.0.0.1:{port}/0")).unwrap();
    let mut con = client
        .get_multiplexed_async_connection()
        .await
        .expect("connect");

    let v: String = con.get("user:1001").await.unwrap();
    assert_eq!(v, "alice");
    let missing: Option<String> = con.get("nope").await.unwrap();
    assert_eq!(missing, None);
    let _: () = con.set("k", "v1").await.unwrap();
    let n: i64 = con.incr("counter", 1).await.unwrap();
    assert_eq!(n, 42);
    let h_all: HashMap<String, String> = con.hgetall("settings").await.unwrap();
    assert_eq!(h_all.get("theme").map(String::as_str), Some("dark"));
    let _: i64 = con.rpush("jobs", "job-d").await.unwrap();
    let jobs: Vec<String> = con.lrange("jobs", 0, -1).await.unwrap();
    assert_eq!(jobs, vec!["job-a", "job-b", "job-c", "job-d"]);

    let (a, b): (String, i64) = redis::pipe()
        .atomic()
        .get("k")
        .incr("counter", 2)
        .query_async(&mut con)
        .await
        .unwrap();
    assert_eq!((a.as_str(), b), ("v1", 44));

    let mut keys: Vec<String> = Vec::new();
    {
        let mut it = con.scan_match::<_, String>("user:*").await.unwrap();
        while let Some(k) = it.next_item().await {
            keys.push(k.unwrap());
        }
    }
    keys.sort();
    assert_eq!(keys, vec!["user:1001", "user:1002"]);

    // EVALSHA → NOSCRIPT → EVAL fallback, answered from the recorded reply by SHA-1.
    let one: i64 = redis::Script::new("return 1")
        .invoke_async(&mut con)
        .await
        .unwrap();
    assert_eq!(one, 1);

    let info: redis::InfoDict = redis::cmd("INFO").query_async(&mut con).await.unwrap();
    assert_eq!(
        info.get::<String>("alpha_version").as_deref(),
        Some("0.9.1-alpha")
    );

    let err = redis::cmd("FOO")
        .query_async::<()>(&mut con)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("alpha: no command 'FOO'"), "{err}");

    let ks = kinds(&h);
    assert!(ks.iter().any(|k| matches!(k, RedisEventKind::ClientInfo { lib_name: Some(n), .. } if n.text.as_deref() == Some("redis-rs"))));
    assert!(ks.iter().any(|k| matches!(k, RedisEventKind::ClientInfo { lib_ver: Some(v), .. } if v.text.as_deref() == Some("1.8.5"))));
    assert!(
        ks.iter()
            .any(|k| matches!(k, RedisEventKind::Credential { .. }))
    );
    assert!(ks.iter().any(|k| matches!(
        k,
        RedisEventKind::Command {
            pipelined: true,
            ..
        }
    )));
}

#[tokio::test]
async fn resp3_client() {
    let h = harness();
    let port = serve(&h, alpha()).await;
    let client = redis::Client::open(format!(
        "redis://ops:ops-pass@127.0.0.1:{port}/2?protocol=resp3"
    ))
    .unwrap();
    let mut con = client
        .get_multiplexed_async_connection()
        .await
        .expect("connect");
    let v: String = con.get("cache:home").await.unwrap();
    assert_eq!(v, "<html>home</html>");
    let _: () = con
        .hset_multiple("h", &[("a", "1"), ("b", "2")])
        .await
        .unwrap();
    let m: HashMap<String, i64> = con.hgetall("h").await.unwrap();
    assert_eq!(m.len(), 2);
    let members: Vec<String> = con.smembers("none").await.unwrap();
    assert!(members.is_empty());
    let ttl: i64 = con.ttl("missing").await.unwrap();
    assert_eq!(ttl, -2);
    assert!(
        kinds(&h)
            .iter()
            .any(|k| matches!(k, RedisEventKind::ClientInfo { protocol: Some(p), .. } if p == "3"))
    );
}

#[tokio::test]
async fn wrong_password_is_an_authentication_error() {
    let h = harness();
    let port = serve(&h, alpha()).await;
    let client = redis::Client::open(format!("redis://default:guess@127.0.0.1:{port}/0")).unwrap();
    let err = client
        .get_multiplexed_async_connection()
        .await
        .expect_err("refused");
    assert!(err.to_string().contains("WRONGPASS"), "{err}");
    let creds: Vec<_> = kinds(&h)
        .into_iter()
        .filter(|k| matches!(k, RedisEventKind::Credential { .. }))
        .collect();
    assert_eq!(creds.len(), 1);
}

#[tokio::test]
async fn resp2_only_persona_without_password() {
    let h = harness();
    let port = serve(&h, beta()).await;
    let client = redis::Client::open(format!("redis://127.0.0.1:{port}/0")).unwrap();
    let mut con = client
        .get_multiplexed_async_connection()
        .await
        .expect("connect");
    let v: String = con.get("user:1002").await.unwrap();
    assert_eq!(v, "bob");
    let size: i64 = redis::cmd("DBSIZE").query_async(&mut con).await.unwrap();
    assert_eq!(size, 8);
    let r3 = redis::Client::open(format!("redis://127.0.0.1:{port}/0?protocol=resp3")).unwrap();
    assert!(
        r3.get_multiplexed_async_connection().await.is_err(),
        "no HELLO in this persona"
    );
}
