//! The core commands computed on the keyspace, beyond what the captured replay shows: waking
//! and unblocking other connections, `MIGRATE` contacting nobody, the passwords command lines
//! carry, and hostile arguments.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use proptest::prelude::*;
use rsh_base::{AuthDecision, CapturedSecret};
use rsh_proto_redis::{RedisEventKind, RedisPersona};

fn captured() -> Arc<RedisPersona> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/captured-redis-8.12.2/persona.yaml"
    );
    let text = std::fs::read_to_string(path).expect("persona");
    Arc::new(RedisPersona::from_yaml(&text).expect("persona"))
}

/// One attacker: connections from one address share the view of the keys.
fn join(h: &Harness, persona: &Arc<RedisPersona>) -> (Client, Server) {
    connect(h, Arc::clone(persona), peer("192.0.2.1"))
}

/// Lets every connection run until it waits for something.
async fn settle() {
    tokio::time::sleep(Duration::from_millis(50)).await;
}

async fn text(c: &mut Client, args: &[&str]) -> String {
    s(&c.call(args).await)
}

async fn client_id(c: &mut Client) -> String {
    let reply = text(c, &["CLIENT", "ID"]).await;
    reply.trim_start_matches(':').trim_end().to_owned()
}

#[tokio::test]
async fn client_unblock_ends_the_wait_as_asked() {
    let h = harness();
    let p = captured();
    let (mut a, _a) = join(&h, &p);
    let (mut b, _b) = join(&h, &p);
    let id = client_id(&mut a).await;
    for (mode, expected) in [
        (None, "*-1\r\n"),
        (
            Some("ERROR"),
            "-UNBLOCKED client unblocked via CLIENT UNBLOCK\r\n",
        ),
    ] {
        a.put(&["BLPOP", "none", "0"]).await;
        settle().await;
        let mut args = vec!["CLIENT", "UNBLOCK", &id];
        args.extend(mode);
        assert_eq!(text(&mut b, &args).await, ":1\r\n");
        assert_eq!(s(&a.raw().await), expected);
        // Nothing waits any more.
        assert_eq!(text(&mut b, &args).await, ":0\r\n");
    }
    // A later push stays in the list: no stale waiter takes it.
    assert_eq!(text(&mut b, &["RPUSH", "none", "v"]).await, ":1\r\n");
    assert_eq!(text(&mut b, &["LLEN", "none"]).await, ":1\r\n");
}

#[tokio::test]
async fn swapdb_serves_who_waits_for_the_key_it_brings() {
    let h = harness();
    let p = captured();
    let (mut a, _a) = join(&h, &p);
    let (mut b, _b) = join(&h, &p);
    a.put(&["BLPOP", "swapped", "0"]).await;
    settle().await;
    assert_eq!(text(&mut b, &["SELECT", "1"]).await, "+OK\r\n");
    assert_eq!(text(&mut b, &["RPUSH", "swapped", "v"]).await, ":1\r\n");
    assert_eq!(text(&mut b, &["SWAPDB", "0", "1"]).await, "+OK\r\n");
    assert_eq!(s(&a.raw().await), "*2\r\n$7\r\nswapped\r\n$1\r\nv\r\n");
    assert_eq!(text(&mut b, &["LLEN", "swapped"]).await, ":0\r\n");
}

#[tokio::test]
async fn swapdb_exchanges_every_key_and_back() {
    let h = harness();
    let p = captured();
    let (mut a, _a) = join(&h, &p);
    assert_eq!(text(&mut a, &["SET", "zero", "0"]).await, "+OK\r\n");
    assert_eq!(text(&mut a, &["SELECT", "3"]).await, "+OK\r\n");
    assert_eq!(text(&mut a, &["SET", "three", "3"]).await, "+OK\r\n");
    assert_eq!(text(&mut a, &["SWAPDB", "0", "3"]).await, "+OK\r\n");
    assert_eq!(text(&mut a, &["GET", "zero"]).await, "$1\r\n0\r\n");
    assert_eq!(text(&mut a, &["GET", "three"]).await, "$-1\r\n");
    assert_eq!(text(&mut a, &["SELECT", "0"]).await, "+OK\r\n");
    assert_eq!(text(&mut a, &["GET", "three"]).await, "$1\r\n3\r\n");
    assert_eq!(text(&mut a, &["SWAPDB", "3", "0"]).await, "+OK\r\n");
    assert_eq!(text(&mut a, &["GET", "zero"]).await, "$1\r\n0\r\n");
    assert_eq!(text(&mut a, &["GET", "three"]).await, "$-1\r\n");
}

/// The target of `MIGRATE` is a listener of this test: it must see no connection.
#[tokio::test]
async fn migrate_records_the_target_and_connects_to_nothing() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener");
    listener.set_nonblocking(true).expect("nonblocking");
    let port = listener.local_addr().expect("address").port().to_string();
    let h = harness();
    let p = captured();
    let (mut a, _a) = join(&h, &p);
    assert_eq!(text(&mut a, &["SET", "k", "v"]).await, "+OK\r\n");
    let args = [
        "MIGRATE",
        "127.0.0.1",
        &port,
        "k",
        "0",
        "20",
        "AUTH2",
        "bob",
        "s3cret",
    ];
    assert_eq!(
        text(&mut a, &args).await,
        "-IOERR error or timeout connecting to the client\r\n"
    );
    assert_eq!(text(&mut a, &["EXISTS", "k"]).await, ":1\r\n");
    assert!(
        listener.accept().is_err(),
        "MIGRATE connected to its target"
    );
    let kinds = kinds(&h);
    assert!(kinds.iter().any(|k| matches!(k,
        RedisEventKind::Admin { command, args }
            if command == "MIGRATE" && args.iter().any(|a| a.text.as_deref() == Some("127.0.0.1")))));
    assert!(kinds.iter().any(|k| matches!(k,
        RedisEventKind::Credential { credential, via, decision: AuthDecision::Reject, .. }
            if via == "MIGRATE"
                && credential.username.as_deref() == Some("bob")
                && credential.secret
                    == CapturedSecret::Plaintext { password: "s3cret".into() })));
}

/// Every password a command line carries reaches the farm once, as a credential, and no
/// other event holds it.
#[tokio::test]
async fn passwords_in_command_lines_are_credentials_and_nothing_else() {
    let lines: &[(&[&str], &str)] = &[
        (&["CONFIG", "SET", "requirepass", "pw-config"], "pw-config"),
        (&["CONFIG", "SET", "masterauth", "pw-master"], "pw-master"),
        (
            &["ACL", "SETUSER", "eve", "on", ">pw-rule", "~*"],
            "pw-rule",
        ),
        (
            &["ACL", "SETUSER", "eve", "(+get >pw-selector)"],
            "pw-selector",
        ),
        (
            &["ACL", "DRYRUN", "default", "AUTH", "pw-dryrun"],
            "pw-dryrun",
        ),
        (
            &["COMMAND", "GETKEYS", "AUTH", "bob", "pw-getkeys"],
            "pw-getkeys",
        ),
        (&["HELLO", "9", "AUTH", "bob", "pw-hello"], "pw-hello"),
        (&["AUTH", "a", "b", "pw-arity"], "pw-arity"),
    ];
    for (line, secret) in lines {
        let h = harness();
        let p = captured();
        let (mut a, _a) = join(&h, &p);
        let _ = a.call(line).await;
        let events = events(&h);
        let credentials: Vec<&RedisEventKind> = events
            .iter()
            .map(|e| &e.kind)
            .filter(|k| matches!(k, RedisEventKind::Credential { .. }))
            .collect();
        assert!(
            credentials.iter().any(|k| matches!(k,
                RedisEventKind::Credential { credential, .. }
                    if credential.secret
                        == CapturedSecret::Plaintext { password: (*secret).into() })),
            "{line:?}: no credential in {credentials:?}"
        );
        for e in &events {
            if !matches!(e.kind, RedisEventKind::Credential { .. }) {
                let json = serde_json::to_string(e).expect("event");
                assert!(!json.contains(secret), "{line:?}: the secret is in {json}");
            }
        }
    }
}

/// A login is reported by the login alone.
#[tokio::test]
async fn a_login_is_one_credential() {
    let h = harness();
    let p = captured();
    let (mut a, _a) = join(&h, &p);
    let _ = a.call(&["AUTH", "default", "pw-login"]).await;
    let _ = a.call(&["HELLO", "3", "AUTH", "default", "pw-hello"]).await;
    let n = kinds(&h)
        .iter()
        .filter(|k| matches!(k, RedisEventKind::Credential { .. }))
        .count();
    assert_eq!(n, 2);
}

#[tokio::test]
async fn a_wait_without_timeout_ends_at_the_cap() {
    let h = harness();
    let mut p = (*captured()).clone();
    p.limits.max_wait_ms = 20;
    let p = Arc::new(p);
    let (mut a, _a) = join(&h, &p);
    let got = tokio::time::timeout(Duration::from_secs(5), a.call(&["WAIT", "1", "0"])).await;
    assert_eq!(s(&got.expect("answered")), ":0\r\n");
}

#[tokio::test]
async fn a_loaded_function_is_called_and_forgotten() {
    let h = harness();
    let p = captured();
    let (mut a, _a) = join(&h, &p);
    let code = "#!lua name=lib1\nredis.register_function('one', function() return 1 end)";
    assert_eq!(
        text(&mut a, &["FUNCTION", "LOAD", code]).await,
        "$4\r\nlib1\r\n"
    );
    assert_eq!(text(&mut a, &["FCALL", "one", "0"]).await, ":1\r\n");
    assert!(
        text(&mut a, &["FUNCTION", "LIST", "WITHCODE"])
            .await
            .contains("register_function")
    );
    assert_eq!(
        text(&mut a, &["FUNCTION", "DELETE", "lib1"]).await,
        "+OK\r\n"
    );
    assert_eq!(
        text(&mut a, &["FCALL", "one", "0"]).await,
        "-ERR Function not found\r\n"
    );
}

/// A write from a script is carried out, and a later read sees it.
#[tokio::test]
async fn a_script_of_one_command_runs_it() {
    let h = harness();
    let p = captured();
    let (mut a, _a) = join(&h, &p);
    let script = "return redis.call('set', KEYS[1], ARGV[1])";
    assert_eq!(
        text(&mut a, &["EVAL", script, "1", "s", "v"]).await,
        "+OK\r\n"
    );
    assert_eq!(text(&mut a, &["GET", "s"]).await, "$1\r\nv\r\n");
}

/// The command names and words the new handlers read.
fn word() -> impl Strategy<Value = String> {
    prop_oneof![
        3 => prop::sample::select(vec![
            "k", "l", "s", "z", "h", "0", "1", "-1", "2", "9223372036854775807",
            "-9223372036854775808", "1e400", "inf", "", "*", "#", "w_*", "h_*->f", "FIELDS",
            "STORE", "BY", "GET", "LIMIT", "ALPHA", "WEIGHTS", "AGGREGATE", "MIN", "WITHSCORES",
            "KEYS", "AUTH", "AUTH2", "NX", "XX", "EX", "PX", "IFEQ", "IFNE", "IDX", "LEN",
            "MINMATCHLEN", "ON", "OFF", "BCAST", "PREFIX", "REDIRECT", "ID", "TYPE", "USER",
            "MKSTREAM", "GROUP", "STREAMS", ">", "$", "+", "(", "FLUSH", "LOAD", "LIST",
            "default", "return 1", "return redis.call('get','k')", "#!lua name=x\n",
            "return redis.call('sort','l','store','l')", "return {KEYS[1],ARGV[9]}",
        ]).prop_map(str::to_owned),
        1 => "[ -~]{0,12}",
    ]
}

fn command() -> impl Strategy<Value = Vec<String>> {
    let name = prop::sample::select(vec![
        "WAIT",
        "WAITAOF",
        "SWAPDB",
        "MSETNX",
        "MSETEX",
        "INCRBYFLOAT",
        "HINCRBYFLOAT",
        "DELEX",
        "DIGEST",
        "SET",
        "LCS",
        "SORT",
        "SORT_RO",
        "ZUNION",
        "ZINTER",
        "ZDIFF",
        "ZUNIONSTORE",
        "ZINTERSTORE",
        "ZDIFFSTORE",
        "ZINTERCARD",
        "ZRANGESTORE",
        "ZRANDMEMBER",
        "PUBSUB",
        "CLIENT",
        "ACL",
        "COMMAND",
        "SLOWLOG",
        "LATENCY",
        "MIGRATE",
        "RESTORE",
        "DUMP",
        "HTTL",
        "HPERSIST",
        "HEXPIRE",
        "HGETDEL",
        "HGETEX",
        "HSETEX",
        "XGROUP",
        "XINFO",
        "XACK",
        "XPENDING",
        "XREADGROUP",
        "XREAD",
        "XRANGE",
        "GEODIST",
        "GEOPOS",
        "GEOHASH",
        "GEOSEARCH",
        "EVAL",
        "EVAL_RO",
        "SCRIPT",
        "FUNCTION",
        "FCALL",
        "REPLCONF",
        "BGSAVE",
        "EXPIRE",
        "ZRANGEBYLEX",
        "LPOP",
        "REPLICAOF",
        "RPUSH",
        "SADD",
        "ZADD",
        "HSET",
    ]);
    let sub = prop::sample::select(vec![
        "PAUSE",
        "KILL",
        "LIST",
        "UNBLOCK",
        "TRACKING",
        "CACHING",
        "TRACKINGINFO",
        "SETINFO",
        "GENPASS",
        "CAT",
        "DRYRUN",
        "GETKEYS",
        "GETKEYSANDFLAGS",
        "CHANNELS",
        "NUMSUB",
        "GET",
        "LOAD",
        "STATS",
        "DELETE",
        "RESTORE",
        "CREATE",
    ]);
    (
        name,
        prop::option::of(sub),
        prop::collection::vec(word(), 0..8),
    )
        .prop_map(|(name, sub, rest)| {
            let mut v = vec![name.to_owned()];
            v.extend(sub.map(str::to_owned));
            v.extend(rest);
            v
        })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 128, ..ProptestConfig::default() })]

    /// Whatever the arguments, every command is answered or blocks for a bounded time, and
    /// the connection goes on.
    #[test]
    fn hostile_arguments_never_end_the_session(lines in prop::collection::vec(command(), 1..24)) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .expect("runtime");
        rt.block_on(async {
            let h = harness();
            let mut p = (*captured()).clone();
            p.limits.max_wait_ms = 5;
            let p = Arc::new(p);
            let (mut a, server) = join(&h, &p);
            for line in &lines {
                let args: Vec<&str> = line.iter().map(String::as_str).collect();
                let _ = tokio::time::timeout(Duration::from_secs(3600), a.call(&args)).await;
            }
            // A blocked command may still be waiting; the session has not failed.
            assert!(!server.is_finished(), "{lines:?}");
        });
    }
}

/// What is left unimplemented is recorded as a miss; a write is refused with a text the real
/// server can give to any write.
#[tokio::test]
async fn a_miss_is_recorded_and_answered_as_the_persona_says() {
    let h = harness();
    let p = captured();
    let (mut a, _a) = join(&h, &p);
    assert_eq!(
        text(&mut a, &["VADD", "v", "VALUES", "1", "1.0", "a"]).await,
        "-OOM command not allowed when used memory > 'maxmemory'.\r\n"
    );
    assert_eq!(
        text(&mut a, &["PFDEBUG", "GETREG", "x"]).await,
        "-OOM command not allowed when used memory > 'maxmemory'.\r\n"
    );
    assert_eq!(
        // A drawing of another size than the default one is not drawn.
        text(&mut a, &["LOLWUT", "VERSION", "5", "10"]).await,
        "-ERR syntax error\r\n"
    );
    let missed: Vec<String> = kinds(&h)
        .into_iter()
        .filter_map(|k| match k {
            RedisEventKind::Miss { command, .. } => Some(command),
            _ => None,
        })
        .collect();
    assert_eq!(missed, ["VADD", "PFDEBUG", "LOLWUT"]);
}

/// A pipeline of short writes on a long string copies the string each time. Other tasks of the
/// thread must run while it is answered: counted as turns they get, not as time.
#[tokio::test]
async fn a_pipeline_of_writes_on_a_long_value_lets_others_run() {
    use std::sync::atomic::{AtomicU64, Ordering};

    const WRITES: usize = 64;
    let h = harness();
    let p = captured();
    let (mut a, _a) = join(&h, &p);
    // 4 MiB, a quarter of what one turn may copy.
    assert_eq!(
        text(&mut a, &["SETRANGE", "long", "4194303", "x"]).await,
        ":4194304\r\n"
    );
    let turns = Arc::new(AtomicU64::new(0));
    let counter = Arc::clone(&turns);
    let ticker = tokio::spawn(async move {
        loop {
            counter.fetch_add(1, Ordering::Relaxed);
            tokio::task::yield_now().await;
        }
    });
    let pipeline: Vec<u8> = (0..WRITES)
        .flat_map(|_| encode(&[b"SETRANGE", b"long", b"0", b"y"]))
        .collect();
    let before = turns.load(Ordering::Relaxed);
    a.send(&pipeline).await;
    for _ in 0..WRITES {
        assert_eq!(s(&a.raw().await), ":4194304\r\n");
    }
    let seen = turns.load(Ordering::Relaxed) - before;
    ticker.abort();
    assert!(
        seen >= WRITES as u64 / 8,
        "{seen} turns for {WRITES} writes"
    );
}

/// Every parameter is matched against a bounded number of patterns, however many are sent;
/// plain names are looked up and count against nothing.
#[tokio::test]
async fn config_get_with_very_many_patterns() {
    let h = harness();
    let p = captured();
    let (mut a, _a) = join(&h, &p);
    let answer = text(&mut a, &["CONFIG", "GET", "maxmemory"]).await;
    assert!(answer.contains("maxmemory"), "{answer}");
    let mut args: Vec<String> = vec!["CONFIG".into(), "GET".into()];
    args.extend((0..5000).map(|i| format!("nothing-{i:05}")));
    args.extend((0..900).map(|i| format!("nothing-{i:05}*")));
    args.push("maxmemory".into());
    let asked: Vec<&str> = args.iter().map(String::as_str).collect();
    assert_eq!(text(&mut a, &asked).await, answer);
    // A pattern past the bound is not matched; a plain name still is.
    let mut args: Vec<String> = vec!["CONFIG".into(), "GET".into()];
    args.extend((0..2000).map(|i| format!("0-{i:05}*")));
    args.push("maxmemor?".into());
    let asked: Vec<&str> = args.iter().map(String::as_str).collect();
    assert!(!text(&mut a, &asked).await.contains("maxmemory"));
    args.push("maxmemory".into());
    let asked: Vec<&str> = args.iter().map(String::as_str).collect();
    assert_eq!(text(&mut a, &asked).await, answer);
}
