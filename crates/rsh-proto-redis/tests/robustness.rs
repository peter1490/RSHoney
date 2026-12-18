//! Hostile input end to end: arbitrary bytes and arbitrary command sequences never panic, keep
//! buffers bounded, produce valid RESP and always end the connection.

mod common;

use common::*;
use proptest::prelude::*;
use rsh_proto_redis::resp::parse_value;
use tokio::io::AsyncWriteExt;

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("runtime")
}

/// Every byte the server sent is a sequence of complete RESP values.
fn assert_valid_resp(mut out: &[u8]) {
    while !out.is_empty() {
        match parse_value(out, &client_limits()) {
            Ok(Some((_, n))) => out = &out[n..],
            other => panic!(
                "invalid server output {other:?}: {}",
                String::from_utf8_lossy(out)
            ),
        }
    }
}

fn fragment() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..64),
        Just(b"*1\r\n$4\r\nPING\r\n".to_vec()),
        Just(b"AUTH alpha-pass\r\n".to_vec()),
        Just(b"*2\r\n$3\r\nGET\r\n$9\r\nuser:1001\r\n".to_vec()),
        Just(b"*".to_vec()),
        Just(b"$".to_vec()),
        Just(b"\r\n".to_vec()),
        Just(b"\"".to_vec()),
        Just(b"*99999999\r\n".to_vec()),
        Just(b"$-1\r\n".to_vec()),
        Just(b"SUBSCRIBE x\r\n".to_vec()),
        Just(b"MULTI\r\n".to_vec()),
        Just(b"HELLO 3\r\n".to_vec()),
        "[a-zA-Z ]{0,16}\r\n".prop_map(String::into_bytes),
    ]
}

const NAMES: &[&str] = &[
    "GET",
    "SET",
    "DEL",
    "EXISTS",
    "TYPE",
    "KEYS",
    "SCAN",
    "INCR",
    "INCRBY",
    "APPEND",
    "EXPIRE",
    "PEXPIREAT",
    "TTL",
    "PERSIST",
    "RENAME",
    "HSET",
    "HGET",
    "HGETALL",
    "HDEL",
    "HINCRBY",
    "LPUSH",
    "RPOP",
    "LPOP",
    "LRANGE",
    "LINDEX",
    "SADD",
    "SREM",
    "SMEMBERS",
    "SELECT",
    "DBSIZE",
    "FLUSHDB",
    "FLUSHALL",
    "INFO",
    "COMMAND",
    "CONFIG",
    "CLIENT",
    "HELLO",
    "AUTH",
    "PING",
    "ECHO",
    "MULTI",
    "EXEC",
    "DISCARD",
    "WATCH",
    "SUBSCRIBE",
    "PSUBSCRIBE",
    "UNSUBSCRIBE",
    "PUBLISH",
    "EVAL",
    "EVALSHA",
    "SCRIPT",
    "MODULE",
    "DEBUG",
    "REPLICAOF",
    "SAVE",
    "BGSAVE",
    "MONITOR",
    "RESET",
    "TIME",
    "LASTSAVE",
    "ROLE",
    "MGET",
    "MSET",
    "SETEX",
    "GETSET",
    "SLOWLOG",
    "OBJECT",
    "NOPE",
    "cfg-7f3a",
    "get",
];

fn arg() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        Just(b"user:1001".to_vec()),
        Just(b"jobs".to_vec()),
        Just(b"settings".to_vec()),
        Just(b"*".to_vec()),
        Just(b"0".to_vec()),
        Just(b"-1".to_vec()),
        Just(b"9223372036854775807".to_vec()),
        Just(b"GET".to_vec()),
        Just(b"SET".to_vec()),
        Just(b"dir".to_vec()),
        Just(b"EX".to_vec()),
        Just(b"3".to_vec()),
        proptest::collection::vec(any::<u8>(), 0..48),
    ]
}

fn command() -> impl Strategy<Value = Vec<Vec<u8>>> {
    (
        proptest::sample::select(NAMES),
        proptest::collection::vec(arg(), 0..6),
    )
        .prop_map(|(n, mut a)| {
            a.insert(0, n.as_bytes().to_vec());
            a
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn arbitrary_bytes_end_cleanly(which in 0..2usize, chunks in proptest::collection::vec(fragment(), 0..12)) {
        rt().block_on(async move {
            let h = harness();
            let p = if which == 0 { alpha() } else { beta() };
            let (mut c, task) = connect(&h, p.clone(), local());
            for ch in &chunks {
                if c.io.write_all(ch).await.is_err() {
                    break;
                }
            }
            let _ = c.io.shutdown().await;
            let out = c.drain().await;
            assert_valid_resp(&out);
            let sum = task.await.expect("no panic").expect("served");
            assert!(sum.peak_buffered <= p.limits.max_query_buffer + 16 * 1024);
            assert!(sum.bytes_out == out.len() as u64);
        });
    }

    #[test]
    fn arbitrary_commands_after_login(which in 0..2usize, cmds in proptest::collection::vec(command(), 1..24)) {
        rt().block_on(async move {
            let h = harness();
            let p = if which == 0 { alpha() } else { beta() };
            let (mut c, task) = connect(&h, p.clone(), local());
            let mut all = Vec::new();
            if which == 0 {
                all.extend_from_slice(&encode(&[b"AUTH", b"default", b"alpha-pass"]));
            }
            for cmd in &cmds {
                let parts: Vec<&[u8]> = cmd.iter().map(Vec::as_slice).collect();
                all.extend_from_slice(&encode(&parts));
            }
            all.extend_from_slice(b"*1\r\n$4\r\nQUIT\r\n");
            let _ = c.io.write_all(&all).await;
            let _ = c.io.shutdown().await;
            let out = c.drain().await;
            assert_valid_resp(&out);
            task.await.expect("no panic").expect("served");
            // The seed is never altered: a different client sees it whole.
            let (mut other, _t) = connect(&h, p, peer("127.0.0.9"));
            if which == 0 {
                login(&mut other, "ops", "ops-pass").await;
            }
            assert_eq!(other.call(&["DBSIZE"]).await, b":8\r\n");
            assert_eq!(other.call(&["GET", "user:1001"]).await, b"$5\r\nalice\r\n");
            for e in h.log.events() {
                serde_json::to_string(&e).expect("event serialises");
            }
        });
    }
}
