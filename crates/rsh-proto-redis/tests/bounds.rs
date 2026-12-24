//! What one connection may cost: replies far larger than their request, long argument lists,
//! expired keys and dropped watches, with the captured persona.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use rsh_proto_redis::keyspace::StoreLimits;
use rsh_proto_redis::{EndReason, RedisEventKind, RedisPersona};

fn captured() -> Arc<RedisPersona> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/captured-redis-8.12.2/persona.yaml"
    );
    let text = std::fs::read_to_string(path).expect("persona");
    Arc::new(RedisPersona::from_yaml(&text).expect("persona"))
}

async fn end_of(task: Server) -> EndReason {
    task.await.unwrap().unwrap().end_reason
}

/// `head`, then `tail` `n` times.
fn repeated<'a>(head: &[&'a str], tail: &[&'a str], n: usize) -> Vec<&'a str> {
    let mut out = head.to_vec();
    for _ in 0..n {
        out.extend_from_slice(tail);
    }
    out
}

/// The process's largest resident size so far, in MiB.
#[cfg(target_os = "linux")]
fn peak_mib() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").expect("status");
    let line = status
        .lines()
        .find_map(|l| l.strip_prefix("VmHWM:"))
        .expect("VmHWM");
    let kib: usize = line.trim().trim_end_matches(" kB").parse().expect("kB");
    kib >> 10
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_reply_over_the_output_limit_is_refused_before_it_is_built() {
    let big = "x".repeat(1 << 20);
    let half = 300;
    let mut cases: Vec<Vec<Vec<&str>>> = vec![
        vec![vec!["SET", "k", &big], repeated(&["MGET"], &["k"], half)],
        vec![
            vec!["HSET", "h", "f", &big],
            repeated(&["HMGET", "h"], &["f"], half),
        ],
    ];
    let mut xread = repeated(&["XREAD", "STREAMS"], &["s"], half);
    xread.extend(repeated(&[], &["0"], half));
    cases.push(vec![vec!["XADD", "s", "1-1", "f", &big], xread]);
    let mut transaction = vec![vec!["SET", "k", &big], vec!["MULTI"]];
    transaction.extend(std::iter::repeat_n(vec!["GET", "k"], half));
    transaction.push(vec!["EXEC"]);
    cases.push(transaction);
    for commands in cases {
        let h = harness();
        let (mut c, task) = connect(&h, captured(), local());
        let (last, first) = commands.split_last().unwrap();
        for cmd in first {
            let r = c.call(cmd).await;
            assert_ne!(r.first(), Some(&b'-'), "{} {}", cmd[0], s(&r));
        }
        let before = peak_mib();
        c.put(last).await;
        assert_eq!(c.drain().await, b"", "{}", last[0]);
        assert_eq!(end_of(task).await, EndReason::OutputLimit, "{}", last[0]);
        let grew = peak_mib().saturating_sub(before);
        assert!(grew < 100, "{}: {grew} MiB for 300 MiB of reply", last[0]);
    }
}

#[tokio::test]
async fn command_descriptions_repeated_past_the_output_limit() {
    for sub in ["INFO", "DOCS"] {
        let h = harness();
        let (mut c, task) = connect(&h, captured(), local());
        c.put(&repeated(&["COMMAND", sub], &["get"], 60_000)).await;
        assert_eq!(c.drain().await, b"");
        assert_eq!(end_of(task).await, EndReason::OutputLimit, "{sub}");
    }
}

/// Many arguments take another way through the engine than a few: same replies, same order.
#[tokio::test]
async fn long_argument_lists_do_what_single_commands_do() {
    let h = harness();
    let names: Vec<String> = (0..60).map(|i| format!("m{}", i * 7 % 45)).collect();
    let (mut a, _ta) = connect(&h, captured(), peer("192.0.2.1"));
    let (mut b, _tb) = connect(&h, captured(), peer("192.0.2.2"));
    a.call(&["HELLO", "3"]).await;
    b.call(&["HELLO", "3"]).await;
    a.call(&["FLUSHALL"]).await;
    // One command with everything, against one command per name.
    for (cmd, key, value) in [
        ("SADD", "s", false),
        ("HSET", "h", true),
        ("SREM", "s", false),
        ("HDEL", "h", false),
    ] {
        let removes = matches!(cmd, "SREM" | "HDEL");
        let part = if removes { &names[..30] } else { &names[..] };
        let mut all = vec![cmd, key];
        let mut one = 0;
        for (i, n) in part.iter().enumerate() {
            all.push(n);
            let v = if i < 45 { "first" } else { "again" };
            let mut single = vec![cmd, "one", n];
            if key == "h" {
                single[1] = "oneh";
            }
            if value {
                all.push(v);
                single.push(v);
            }
            one += i64::from(a.call(&single).await == b":1\r\n");
        }
        assert_eq!(s(&a.call(&all).await), format!(":{one}\r\n"), "{cmd}");
        let (many, single) = match key {
            "h" => (["HGETALL", "h"], ["HGETALL", "oneh"]),
            _ => (["SMEMBERS", "s"], ["SMEMBERS", "one"]),
        };
        assert_eq!(s(&a.call(&many).await), s(&a.call(&single).await), "{cmd}");
    }
    let mut hmget = vec!["HMGET", "h"];
    hmget.extend(names.iter().map(String::as_str));
    let mut want = format!("*{}\r\n", names.len());
    for n in &names {
        want.push_str(&s(&a.call(&["HGET", "h", n]).await));
    }
    assert_eq!(s(&a.call(&hmget).await), want);
}

#[tokio::test]
async fn spop_removes_exactly_what_it_returns() {
    let h = harness();
    let (mut c, _t) = connect(&h, captured(), local());
    let names: Vec<String> = (0..200).map(|i| format!("m{i}")).collect();
    let mut add = vec!["SADD", "s"];
    add.extend(names.iter().map(String::as_str));
    c.call(&add).await;
    let members = |raw: Vec<u8>| -> Vec<String> {
        let mut v: Vec<String> = s(&raw)
            .split("\r\n")
            .filter(|l| l.starts_with('m'))
            .map(Into::into)
            .collect();
        v.sort();
        v
    };
    let popped = members(c.call(&["SPOP", "s", "77"]).await);
    let left = members(c.call(&["SMEMBERS", "s"]).await);
    assert_eq!((popped.len(), left.len()), (77, 123));
    let mut all = [popped, left].concat();
    all.sort();
    let mut names = names;
    names.sort();
    assert_eq!(all, names);
}

#[tokio::test]
async fn expired_keys_make_room() {
    for limits in [
        StoreLimits {
            max_keys: 20,
            ..StoreLimits::default()
        },
        StoreLimits {
            max_bytes: 4096,
            ..StoreLimits::default()
        },
    ] {
        let h = harness_with(limits);
        let (mut c, _t) = connect(&h, captured(), local());
        let v = "v".repeat(100);
        let mut n = 0;
        while c.call(&["SET", &format!("k{n}"), &v, "PX", "1000"]).await == b"+OK\r\n" {
            n += 1;
            assert!(n < 100, "never full");
        }
        // Nothing expired yet: still full. Later there is room again, in every way of writing.
        assert_eq!(c.call(&["SET", "x", &v]).await.first(), Some(&b'-'));
        h.env.advance(Duration::from_secs(5));
        assert_eq!(s(&c.call(&["SET", "x", &v]).await), "+OK\r\n");
        assert_eq!(s(&c.call(&["SETBIT", "bits", "7", "1"]).await), ":0\r\n");
        assert_eq!(s(&c.call(&["EXISTS", "k0", "x", "bits"]).await), ":2\r\n");
    }
}

/// A TTL given to a key that is already there makes room as well, after a search that found
/// nothing expired.
#[tokio::test]
async fn a_later_expiry_makes_room() {
    let h = harness_with(StoreLimits {
        max_keys: 3,
        ..StoreLimits::default()
    });
    let (mut c, _t) = connect(&h, captured(), local());
    for k in ["a", "b", "c"] {
        assert_eq!(s(&c.call(&["SET", k, "v"]).await), "+OK\r\n");
    }
    assert_eq!(c.call(&["SET", "d", "v"]).await.first(), Some(&b'-'));
    assert_eq!(s(&c.call(&["PEXPIRE", "b", "1000"]).await), ":1\r\n");
    assert_eq!(c.call(&["SET", "d", "v"]).await.first(), Some(&b'-'));
    h.env.advance(Duration::from_secs(2));
    assert_eq!(s(&c.call(&["SET", "d", "v"]).await), "+OK\r\n");
    assert_eq!(s(&c.call(&["EXISTS", "a", "b", "c", "d"]).await), ":3\r\n");
}

#[tokio::test]
async fn a_dropped_watch_is_no_use_of_the_view() {
    let h = harness_with(StoreLimits {
        max_principals: 2,
        ..StoreLimits::default()
    });
    // Later than the store's start.
    h.env.advance(Duration::from_secs(5));
    let (mut old, _t1) = connect(&h, captured(), peer("192.0.2.1"));
    old.call(&["SET", "mine", "1"]).await;
    h.env.advance(Duration::from_secs(5));
    let (mut recent, t2) = connect(&h, captured(), peer("192.0.2.2"));
    recent.call(&["SET", "mine", "1"]).await;
    recent.call(&["WATCH", "mine"]).await;
    drop(recent);
    t2.await.unwrap().unwrap();
    h.env.advance(Duration::from_secs(5));
    // A third principal takes the place of the one unused for longest.
    let (mut new, _t3) = connect(&h, captured(), peer("192.0.2.3"));
    new.call(&["SET", "mine", "1"]).await;
    let (mut again, _t4) = connect(&h, captured(), peer("192.0.2.2"));
    assert_eq!(s(&again.call(&["EXISTS", "mine"]).await), ":1\r\n");
}

#[tokio::test]
async fn hello_never_puts_the_password_in_a_command_event() {
    for cmd in [
        &["HELLO", "3", "SETNAME", "AUTH", "AUTH", "ops", "S3cretPw!"][..],
        &["HELLO", "AUTH", "ops", "S3cretPw!"][..],
        &["HELLO", "3", "AUTH", "ops", "S3cretPw!", "SETNAME", "x"][..],
    ] {
        let h = harness();
        let (mut c, _t) = connect(&h, captured(), local());
        c.call(cmd).await;
        for k in kinds(&h) {
            if matches!(k, RedisEventKind::Command { .. }) {
                let json = serde_json::to_string(&k).unwrap();
                assert!(!json.contains("S3cretPw!"), "{cmd:?}: {json}");
            }
        }
    }
}

/// Compared with Redis 8.12.2: refused arguments do not stop the server.
#[tokio::test]
async fn shutdown_with_wrong_arguments_stays_open() {
    let h = harness();
    let (mut c, task) = connect(&h, captured(), local());
    for args in [
        &["SHUTDOWN", "x"][..],
        &["SHUTDOWN", "SAVE", "NOSAVE"],
        &["SHUTDOWN", "NOSAVE", "ABORT"],
        &["SHUTDOWN", "ABORT", "NOW"],
    ] {
        assert_eq!(s(&c.call(args).await), "-ERR syntax error\r\n", "{args:?}");
    }
    assert_eq!(
        s(&c.call(&["SHUTDOWN", "ABORT"]).await),
        "-ERR No shutdown in progress.\r\n"
    );
    assert_eq!(c.call(&["PING"]).await, b"+PONG\r\n");
    c.put(&["SHUTDOWN", "nosave", "now"]).await;
    assert_eq!(c.drain().await, b"");
    assert_eq!(end_of(task).await, EndReason::Shutdown);
}

/// A replica that never acknowledges its payload does not make the feed keep every write.
#[tokio::test]
async fn an_unacknowledged_replica_is_dropped_at_the_output_limit() {
    let h = harness();
    let (mut replica, task) = connect(&h, captured(), peer("192.0.2.1"));
    replica
        .call(&["REPLCONF", "capa", "eof", "capa", "psync2"])
        .await;
    replica.put(&["PSYNC", "?", "-1"]).await;
    let reader = tokio::spawn(async move { replica.drain().await });
    while h.log.events().iter().all(|e| {
        !matches!(&e.kind, RedisEventKind::Anomaly { detail, .. } if detail.contains("payload"))
    }) {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let (mut c, _t) = connect(&h, captured(), peer("192.0.2.1"));
    let value = "x".repeat(1 << 20);
    for _ in 0..10 {
        c.call(&["SET", "k", &value]).await;
    }
    assert_eq!(end_of(task).await, EndReason::OutputLimit);
    let sent = reader.await.unwrap();
    assert!(sent.len() < 1 << 20, "nothing of the stream was sent");
}

/// Everything the server sends in the next `secs` seconds.
async fn sent_within(c: &mut Client, secs: u64) -> Vec<u8> {
    use tokio::io::AsyncReadExt;
    let end = tokio::time::Instant::now() + Duration::from_secs(secs);
    let mut out = Vec::new();
    while let Ok(Ok(n)) = tokio::time::timeout_at(end, c.io.read_buf(&mut out)).await {
        assert!(n > 0, "the server closed");
    }
    out
}

/// The stream, its pings included, starts at the replica's first acknowledgement.
#[tokio::test(start_paused = true)]
async fn a_replica_gets_no_ping_before_it_acknowledges() {
    let h = harness();
    let (mut replica, _t) = connect(&h, captured(), peer("192.0.2.1"));
    replica
        .call(&["REPLCONF", "capa", "eof", "capa", "psync2"])
        .await;
    replica.put(&["PSYNC", "?", "-1"]).await;
    let ping = |b: &[u8]| b.windows(8).any(|w| w == b"$4\r\nping");
    let payload = sent_within(&mut replica, 40).await;
    assert!(payload.windows(5).any(|w| w == b"REDIS"));
    assert!(!ping(&payload), "a ping in or after the payload");
    replica.put(&["REPLCONF", "ACK", "0"]).await;
    assert!(ping(&sent_within(&mut replica, 15).await));
}

/// Changes in place are bounded like whole values: refused before anything is allocated.
#[tokio::test]
async fn growing_a_string_past_the_limit_is_refused() {
    let h = harness();
    let (mut c, _t) = connect(&h, captured(), local());
    c.call(&["SET", "k", "v"]).await;
    for cmd in [
        &["SETBIT", "k", "4294967295", "1"][..],
        &["SETBIT", "new", "4294967295", "1"],
        &["BITFIELD", "k", "SET", "u8", "4294967288", "1"],
        &["SETRANGE", "k", "536870900", "x"],
    ] {
        let r = s(&c.call(cmd).await);
        assert!(r.starts_with("-OOM "), "{cmd:?}: {r}");
    }
    assert_eq!(c.call(&["GET", "k"]).await, b"$1\r\nv\r\n");
    assert_eq!(c.call(&["EXISTS", "new"]).await, b":0\r\n");
}

/// `EXEC` ends the watches of the connection, whether it ran or not.
#[tokio::test]
async fn a_transaction_ends_the_watches() {
    let h = harness();
    let (mut a, _ta) = connect(&h, captured(), local());
    let (mut b, _tb) = connect(&h, captured(), local());
    a.call(&["WATCH", "k"]).await;
    a.call(&["MULTI"]).await;
    assert_eq!(a.call(&["EXEC"]).await, b"*0\r\n");
    b.call(&["SET", "k", "changed"]).await;
    a.call(&["MULTI"]).await;
    a.call(&["PING"]).await;
    assert_eq!(a.call(&["EXEC"]).await, b"*1\r\n+PONG\r\n");
}

/// However the slow log is configured, a scope's entries take `max_slowlog_bytes`: the
/// oldest go first.
#[tokio::test]
async fn the_slow_log_is_bounded_by_its_bytes() {
    let h = harness();
    let p = captured();
    let (mut c, _task) = connect(&h, Arc::clone(&p), remote());
    for name in [
        "slowlog-max-len",
        "slowlog-entry-max-argc",
        "slowlog-entry-max-string-len",
    ] {
        assert_eq!(
            c.call(&["CONFIG", "SET", name, "1000000"]).await,
            b"+OK\r\n"
        );
    }
    assert_eq!(
        c.call(&["CONFIG", "SET", "slowlog-log-slower-than", "0"])
            .await,
        b"+OK\r\n"
    );
    let arg = "a".repeat(4096);
    let command = repeated(&["DEL"], &[&arg], 100);
    for _ in 0..100 {
        assert_eq!(c.call(&command).await, b":0\r\n");
    }
    let kept = c.call(&["SLOWLOG", "GET", "-1"]).await;
    let limit = p.limits.max_slowlog_bytes;
    assert!(kept.len() > 1 << 12, "nothing kept: {}", kept.len());
    // What the reply adds to the bytes kept is its framing and the "more bytes" notes.
    assert!(kept.len() < limit + limit / 2, "{} bytes kept", kept.len());
}

/// A scope's scripts are cached up to `max_scripts` and `max_script_cache_bytes`: the
/// oldest go first.
#[tokio::test]
async fn the_script_cache_is_bounded_by_its_bytes() {
    let h = harness();
    let p = captured();
    let (mut c, _task) = connect(&h, Arc::clone(&p), remote());
    let filler = "-".repeat(10_000);
    let mut digests = Vec::new();
    let count = p.limits.max_script_cache_bytes / filler.len() + 4;
    for i in 0..count {
        let source = format!("return {i} --{filler}");
        let reply = c.call(&["SCRIPT", "LOAD", &source]).await;
        let digest = String::from_utf8(reply).expect("digest");
        digests.push(digest.lines().nth(1).expect("digest").to_owned());
    }
    let first = c.call(&["SCRIPT", "EXISTS", &digests[0]]).await;
    assert_eq!(first, b"*1\r\n:0\r\n", "the oldest is gone");
    let last = c.call(&["SCRIPT", "EXISTS", &digests[count - 1]]).await;
    assert_eq!(last, b"*1\r\n:1\r\n");
}
