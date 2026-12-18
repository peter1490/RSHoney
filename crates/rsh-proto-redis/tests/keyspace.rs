//! The keyspace: per-principal overlays over an immutable seed, exact reply shapes.

mod common;

use std::time::Duration;

use common::*;
use rsh_base::Env;
use rsh_proto_redis::keyspace::StoreLimits;
use rsh_proto_redis::{AnomalyKind, RedisEventKind};

#[tokio::test(start_paused = true)]
async fn overlay_persists_for_one_principal_and_is_isolated_from_others() {
    let h = harness();
    {
        let (mut c, _t) = connect(&h, alpha(), remote());
        login(&mut c, "default", "alpha-pass").await;
        assert_eq!(c.call(&["SET", "user:1001", "mallory"]).await, b"+OK\r\n");
        assert_eq!(c.call(&["SET", "dropper", "curl x|sh"]).await, b"+OK\r\n");
        assert_eq!(c.call(&["DEL", "user:1002"]).await, b":1\r\n");
        assert_eq!(c.call(&["RPUSH", "jobs", "job-d"]).await, b":4\r\n");
        c.put(&["QUIT"]).await;
        c.drain().await;
    }
    // Same principal, later connection from another address: writes visible.
    {
        let (mut c, _t) = connect(&h, alpha(), peer("198.51.100.99"));
        login(&mut c, "default", "alpha-pass").await;
        assert_eq!(c.call(&["GET", "user:1001"]).await, b"$7\r\nmallory\r\n");
        assert_eq!(c.call(&["GET", "dropper"]).await, b"$9\r\ncurl x|sh\r\n");
        assert_eq!(c.call(&["EXISTS", "user:1002"]).await, b":0\r\n");
        assert_eq!(
            c.call(&["LRANGE", "jobs", "0", "-1"]).await,
            b"*4\r\n$5\r\njob-a\r\n$5\r\njob-b\r\n$5\r\njob-c\r\n$5\r\njob-d\r\n"
        );
    }
    // Another principal sees the seed only.
    {
        let (mut c, _t) = connect(&h, alpha(), remote());
        login(&mut c, "ops", "ops-pass").await;
        assert_eq!(c.call(&["GET", "user:1001"]).await, b"$5\r\nalice\r\n");
        assert_eq!(c.call(&["GET", "dropper"]).await, b"$-1\r\n");
        assert_eq!(c.call(&["GET", "user:1002"]).await, b"$3\r\nbob\r\n");
        assert_eq!(c.call(&["LLEN", "jobs"]).await, b":3\r\n");
    }
    // Unauthenticated personas key overlays by client address.
    {
        let (mut c, _t) = connect(&h, beta(), local());
        assert_eq!(c.call(&["SET", "k", "v"]).await, b"+OK\r\n");
    }
    {
        let (mut c, _t) = connect(&h, beta(), local());
        assert_eq!(c.call(&["GET", "k"]).await, b"$1\r\nv\r\n");
    }
    {
        let (mut c, _t) = connect(&h, beta(), peer("::1"));
        assert_eq!(c.call(&["GET", "k"]).await, b"$-1\r\n");
    }
    assert_eq!(h.store.principals(), 4);
}

#[tokio::test(start_paused = true)]
async fn strings_counters_and_errors() {
    let h = harness();
    let (mut c, _t) = connect(&h, beta(), local());
    assert_eq!(c.call(&["INCR", "counter"]).await, b":42\r\n");
    assert_eq!(c.call(&["INCRBY", "counter", "-2"]).await, b":40\r\n");
    assert_eq!(
        c.call(&["DECRBY", "counter", "x"]).await,
        b"-ERR beta value is not an integer\r\n"
    );
    assert_eq!(
        c.call(&["INCR", "user:1001"]).await,
        b"-ERR beta value is not an integer\r\n"
    );
    assert_eq!(
        c.call(&["SET", "big", "9223372036854775807"]).await,
        b"+OK\r\n"
    );
    assert_eq!(
        c.call(&["INCR", "big"]).await,
        b"-ERR beta value is not an integer\r\n"
    );
    assert_eq!(
        c.call(&["GET", "jobs"]).await,
        b"-WRONGTYPE beta operation against a key of the wrong kind\r\n"
    );
    assert_eq!(c.call(&["APPEND", "user:1001", "!"]).await, b":6\r\n");
    assert_eq!(c.call(&["STRLEN", "user:1001"]).await, b":6\r\n");
    assert_eq!(c.call(&["SET", "a", "1", "NX"]).await, b"+OK\r\n");
    assert_eq!(c.call(&["SET", "a", "2", "NX"]).await, b"$-1\r\n");
    assert_eq!(
        c.call(&["SET", "a", "3", "XX", "GET"]).await,
        b"$1\r\n1\r\n"
    );
    assert_eq!(
        c.call(&["SET", "a", "4", "EX", "0"]).await,
        b"-ERR beta invalid expire time in set\r\n"
    );
    assert_eq!(
        c.call(&["SET", "a", "4", "NX", "XX"]).await,
        b"-ERR beta syntax error\r\n"
    );
    assert_eq!(c.call(&["SETNX", "a", "z"]).await, b":0\r\n");
    assert_eq!(
        c.call(&["GETDEL", "a"]).await,
        b"-ERR beta unknown command `GETDEL`, with args beginning with: `a`, \r\n",
        "not in beta's table"
    );
    assert_eq!(c.call(&["GETSET", "a", "5"]).await, b"$1\r\n3\r\n");
    assert_eq!(c.call(&["MSET", "m1", "x", "m2", "y"]).await, b"+OK\r\n");
    assert_eq!(
        c.call(&["MSET", "m1", "x", "m2"]).await,
        b"-ERR beta wrong number of arguments for 'mset'\r\n"
    );
    assert_eq!(
        c.call(&["MGET", "m1", "jobs", "m2", "zz"]).await,
        b"*4\r\n$1\r\nx\r\n$-1\r\n$1\r\ny\r\n$-1\r\n"
    );
    assert_eq!(
        c.call(&["RENAME", "nokey", "b"]).await,
        b"-ERR beta no such key\r\n"
    );
    assert_eq!(c.call(&["RENAMENX", "m1", "m2"]).await, b":0\r\n");
    assert_eq!(c.call(&["RENAME", "m1", "m3"]).await, b"+OK\r\n");
    assert_eq!(c.call(&["GET", "m3"]).await, b"$1\r\nx\r\n");
    assert_eq!(
        c.call(&["GET", "blob"]).await,
        b"$4\r\n\x00\xff\x10\x80\r\n"
    );
}

#[tokio::test(start_paused = true)]
async fn hashes_lists_sets() {
    let h = harness();
    let (mut c, _t) = connect(&h, beta(), local());
    assert_eq!(
        c.call(&["HSET", "settings", "theme", "light", "tz", "utc"])
            .await,
        b":1\r\n"
    );
    assert_eq!(
        c.call(&["HGET", "settings", "theme"]).await,
        b"$5\r\nlight\r\n"
    );
    assert_eq!(
        c.call(&["HMGET", "settings", "lang", "zz"]).await,
        b"*2\r\n$2\r\nen\r\n$-1\r\n"
    );
    assert_eq!(c.call(&["HLEN", "settings"]).await, b":3\r\n");
    assert_eq!(c.call(&["HDEL", "settings", "tz", "zz"]).await, b":1\r\n");
    assert_eq!(c.call(&["HINCRBY", "settings", "n", "5"]).await, b":5\r\n");
    assert_eq!(c.call(&["HEXISTS", "settings", "n"]).await, b":1\r\n");
    assert_eq!(
        c.call(&["HSET", "settings", "odd"]).await,
        b"-ERR beta wrong number of arguments for 'hset'\r\n"
    );
    assert_eq!(c.call(&["LPUSH", "q", "a", "b"]).await, b":2\r\n");
    assert_eq!(
        c.call(&["LRANGE", "q", "0", "-1"]).await,
        b"*2\r\n$1\r\nb\r\n$1\r\na\r\n"
    );
    assert_eq!(c.call(&["LINDEX", "q", "-1"]).await, b"$1\r\na\r\n");
    assert_eq!(c.call(&["LINDEX", "q", "5"]).await, b"$-1\r\n");
    assert_eq!(c.call(&["RPOP", "q"]).await, b"$1\r\na\r\n");
    assert_eq!(c.call(&["LPOP", "q", "5"]).await, b"*1\r\n$1\r\nb\r\n");
    assert_eq!(c.call(&["LPOP", "q"]).await, b"$-1\r\n");
    assert_eq!(c.call(&["LPOP", "q", "2"]).await, b"*-1\r\n");
    assert_eq!(
        c.call(&["EXISTS", "q"]).await,
        b":0\r\n",
        "empty list removed"
    );
    assert_eq!(c.call(&["SADD", "tags", "red", "blue"]).await, b":1\r\n");
    assert_eq!(c.call(&["SCARD", "tags"]).await, b":3\r\n");
    assert_eq!(c.call(&["SISMEMBER", "tags", "blue"]).await, b":1\r\n");
    assert_eq!(
        c.call(&["SREM", "tags", "red", "green", "blue"]).await,
        b":3\r\n"
    );
    assert_eq!(c.call(&["TYPE", "tags"]).await, b"+none\r\n");
    assert_eq!(c.call(&["SMEMBERS", "nothing"]).await, b"*0\r\n");
}

#[tokio::test(start_paused = true)]
async fn expiry_uses_env_time_and_seed_ttls_rearm() {
    let h = harness();
    let (mut c, _t) = connect(&h, beta(), local());
    assert_eq!(c.call(&["TTL", "session:9f2c"]).await, b":3600\r\n");
    h.env.advance(Duration::from_secs(3599));
    assert_eq!(c.call(&["TTL", "session:9f2c"]).await, b":1\r\n");
    h.env.advance(Duration::from_secs(2));
    assert_eq!(
        c.call(&["TTL", "session:9f2c"]).await,
        b":3599\r\n",
        "seed TTL re-arms"
    );
    assert_eq!(c.call(&["SET", "t", "v", "PX", "1500"]).await, b"+OK\r\n");
    assert_eq!(c.call(&["PTTL", "t"]).await, b":1500\r\n");
    assert_eq!(c.call(&["TTL", "t"]).await, b":2\r\n");
    assert_eq!(c.call(&["TTL", "user:1001"]).await, b":-1\r\n");
    assert_eq!(c.call(&["TTL", "missing"]).await, b":-2\r\n");
    assert_eq!(
        c.call(&["EXPIRE", "user:1001", "10", "XX"]).await,
        b":0\r\n"
    );
    assert_eq!(
        c.call(&["EXPIRE", "user:1001", "10", "NX"]).await,
        b":1\r\n"
    );
    assert_eq!(c.call(&["EXPIRE", "user:1001", "5", "GT"]).await, b":0\r\n");
    assert_eq!(c.call(&["PERSIST", "user:1001"]).await, b":1\r\n");
    h.env.advance(Duration::from_millis(1500));
    assert_eq!(c.call(&["GET", "t"]).await, b"$-1\r\n");
    assert_eq!(c.call(&["EXPIRE", "user:1002", "-1"]).await, b":1\r\n");
    assert_eq!(c.call(&["EXISTS", "user:1002"]).await, b":0\r\n");
}

#[tokio::test(start_paused = true)]
async fn scan_keys_select_flush() {
    let h = harness();
    let (mut c, _t) = connect(&h, beta(), local());
    assert_eq!(
        c.call(&["SCAN", "0", "MATCH", "user:*", "COUNT", "100"])
            .await,
        b"*2\r\n$1\r\n0\r\n*2\r\n$9\r\nuser:1001\r\n$9\r\nuser:1002\r\n"
    );
    assert_eq!(
        c.call(&["SCAN", "0", "COUNT", "3"]).await,
        b"*2\r\n$1\r\n3\r\n*3\r\n$4\r\nblob\r\n$7\r\ncounter\r\n$4\r\njobs\r\n"
    );
    assert_eq!(
        c.call(&["SCAN", "6", "COUNT", "3"]).await,
        b"*2\r\n$1\r\n0\r\n*2\r\n$9\r\nuser:1001\r\n$9\r\nuser:1002\r\n"
    );
    assert_eq!(
        c.call(&["SCAN", "0", "TYPE", "hash"]).await,
        b"*2\r\n$1\r\n0\r\n*1\r\n$8\r\nsettings\r\n"
    );
    assert_eq!(
        c.call(&["SCAN", "x"]).await,
        b"-ERR beta invalid cursor\r\n"
    );
    assert_eq!(
        c.call(&["KEYS", "[tu]*"]).await,
        b"*3\r\n$4\r\ntags\r\n$9\r\nuser:1001\r\n$9\r\nuser:1002\r\n"
    );
    assert_eq!(c.call(&["FLUSHDB"]).await, b"+OK\r\n");
    assert_eq!(c.call(&["DBSIZE"]).await, b":0\r\n");
    assert_eq!(c.call(&["SELECT", "2"]).await, b"+OK\r\n");
    assert_eq!(c.call(&["DBSIZE"]).await, b":1\r\n");
    assert_eq!(c.call(&["RANDOMKEY"]).await, b"$10\r\ncache:home\r\n");
    drop(c);
    // The seed is untouched for everyone else.
    let (mut c2, _t2) = connect(&h, beta(), peer("::1"));
    assert_eq!(c2.call(&["DBSIZE"]).await, b":8\r\n");
}

#[tokio::test(start_paused = true)]
async fn transactions() {
    let h = harness();
    let (mut c, _t) = connect(&h, beta(), local());
    assert_eq!(c.call(&["EXEC"]).await, b"-ERR beta EXEC without MULTI\r\n");
    assert_eq!(c.call(&["MULTI"]).await, b"+OK\r\n");
    assert_eq!(
        c.call(&["MULTI"]).await,
        b"-ERR beta MULTI calls can not be nested\r\n"
    );
    assert_eq!(c.call(&["SET", "x", "1"]).await, b"+QUEUED\r\n");
    assert_eq!(c.call(&["INCR", "x"]).await, b"+QUEUED\r\n");
    assert_eq!(c.call(&["GET", "jobs"]).await, b"+QUEUED\r\n");
    assert_eq!(
        c.call(&["EXEC"]).await,
        b"*3\r\n+OK\r\n:2\r\n-WRONGTYPE beta operation against a key of the wrong kind\r\n"
    );
    assert_eq!(c.call(&["MULTI"]).await, b"+OK\r\n");
    assert_eq!(
        c.call(&["NOPE"]).await,
        b"-ERR beta unknown command `NOPE`, with args beginning with: \r\n"
    );
    assert_eq!(c.call(&["SET", "x", "9"]).await, b"+QUEUED\r\n");
    assert_eq!(
        c.call(&["EXEC"]).await,
        b"-EXECABORT beta transaction discarded because of previous errors\r\n"
    );
    assert_eq!(c.call(&["GET", "x"]).await, b"$1\r\n2\r\n");
    assert_eq!(c.call(&["MULTI"]).await, b"+OK\r\n");
    for _ in 0..4 {
        assert_eq!(c.call(&["PING"]).await, b"+QUEUED\r\n");
    }
    assert_eq!(
        c.call(&["PING"]).await,
        b"-OOM beta command not allowed when used memory is too high\r\n"
    );
    assert_eq!(c.call(&["DISCARD"]).await, b"+OK\r\n");
    assert_eq!(
        c.call(&["DISCARD"]).await,
        b"-ERR beta DISCARD without MULTI\r\n"
    );
    assert!(kinds(&h).iter().any(|k| matches!(
        k,
        RedisEventKind::Anomaly {
            kind: AnomalyKind::MultiQueueFull,
            ..
        }
    )));
}

#[tokio::test(start_paused = true)]
async fn overlay_limits_refuse_writes() {
    let h = harness_with(StoreLimits {
        max_principals: 2,
        max_keys: 3,
        max_bytes: 1 << 20,
    });
    let (mut c, _t) = connect(&h, beta(), local());
    for k in ["a", "b", "c"] {
        assert_eq!(c.call(&["SET", k, "v"]).await, b"+OK\r\n");
    }
    assert_eq!(
        c.call(&["SET", "d", "v"]).await,
        b"-OOM beta command not allowed when used memory is too high\r\n"
    );
    assert_eq!(
        c.call(&["SET", "a", "w"]).await,
        b"+OK\r\n",
        "rewriting an overlay key is allowed"
    );
    assert!(kinds(&h).iter().any(|k| matches!(
        k,
        RedisEventKind::Anomaly {
            kind: AnomalyKind::OverlayFull,
            ..
        }
    )));
    drop(c);
    // Principals beyond the limit evict the least recently used overlay.
    for (i, ip) in ["127.0.0.2", "127.0.0.3"].iter().enumerate() {
        h.env.advance(Duration::from_secs(1));
        let (mut c, _t) = connect(&h, beta(), peer(ip));
        assert_eq!(c.call(&["SET", "mine", &i.to_string()]).await, b"+OK\r\n");
    }
    assert_eq!(h.store.principals(), 2);
    let (mut c, _t) = connect(&h, beta(), local());
    assert_eq!(
        c.call(&["GET", "a"]).await,
        b"$-1\r\n",
        "evicted overlay is gone"
    );
    assert_eq!(
        c.call(&["GET", "user:1001"]).await,
        b"$5\r\nalice\r\n",
        "seed still there"
    );
    let _ = h.env.now();
}
