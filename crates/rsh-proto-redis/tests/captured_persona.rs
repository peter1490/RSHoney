//! The captured Redis 8.12.2 persona end to end: secrets withheld from command events, the
//! pipeline batch bound, command and error statistics, protected commands, and arbitrary bytes
//! through the `redis` wire dialect.

mod common;

use std::sync::Arc;

use common::{Client, encode};
use proptest::prelude::*;
use rsh_base::{Env, TestEnv};
use rsh_proto_redis::keyspace::{Store, StoreLimits};
use rsh_proto_redis::resp::{Limits, WireDialect, parse_request_with, parse_value};
use rsh_proto_redis::{
    EventLog, REDACTED, RedisEventKind, RedisHandler, RedisPersona, RedisServices, serve_connection,
};
use tokio::io::AsyncWriteExt;

const DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/captured-redis-8.12.2"
);

fn persona() -> RedisPersona {
    let text = std::fs::read_to_string(format!("{DIR}/persona.yaml")).expect("persona");
    RedisPersona::from_yaml(&text).expect("captured persona")
}

struct Rig {
    log: EventLog,
    services: Arc<RedisServices>,
    env: Arc<TestEnv>,
}

fn rig() -> Rig {
    let env = Arc::new(TestEnv::new(1_797_401_926, 11));
    let seed = std::fs::read_to_string(format!("{DIR}/seed.yaml")).expect("seed");
    let store = Arc::new(Store::from_yaml(&seed, StoreLimits::default(), env.now()).expect("seed"));
    let log = EventLog::new(10_000);
    let services = Arc::new(RedisServices::new(store).with_observer(Arc::new(log.clone())));
    Rig { log, services, env }
}

fn open(r: &Rig, p: Arc<RedisPersona>) -> (Client, tokio::task::JoinHandle<()>) {
    let (a, b) = tokio::io::duplex(1 << 22);
    let mut conn = rsh_base::ConnInfo::for_test();
    conn.peer = "10.231.12.2:41000".parse().expect("addr");
    conn.local = "10.231.12.10:6379".parse().expect("addr");
    let h: Arc<dyn RedisHandler> = r.services.clone();
    let env: Arc<dyn Env> = r.env.clone();
    let task = tokio::spawn(async move {
        let _ = serve_connection(b, conn, p, h, env).await;
    });
    (Client::new(a), task)
}

#[tokio::test]
async fn secrets_never_reach_command_events() {
    let r = rig();
    let (mut c, _t) = open(&r, Arc::new(persona()));
    let calls: &[&[&str]] = &[
        &["AUTH", "s3cret-a"],
        &["AUTH", "default", "s3cret-b"],
        &["HELLO", "3", "AUTH", "default", "s3cret-c", "SETNAME", "x"],
        &[
            "ACL",
            "SETUSER",
            "bob",
            "on",
            ">s3cret-d",
            "#s3cret-e",
            "~*",
        ],
        &[
            "MIGRATE", "10.0.0.9", "6379", "", "0", "100", "AUTH", "s3cret-f", "KEYS", "k",
        ],
        &[
            "MIGRATE", "10.0.0.9", "6379", "", "0", "100", "AUTH2", "u", "s3cret-g", "KEYS", "k",
        ],
        &["CONFIG", "SET", "requirepass", "s3cret-h"],
        &["CONFIG", "SET", "masterauth", "s3cret-i"],
    ];
    for call in calls {
        let _ = c.call(call).await;
    }
    let mut redacted = 0;
    for e in r.log.events() {
        let json = serde_json::to_string(&e).expect("event serialises");
        match e.kind {
            RedisEventKind::Credential { .. } => {}
            _ => assert!(!json.contains("s3cret"), "secret leaked in {json}"),
        }
        redacted += json.matches(REDACTED).count();
    }
    assert!(redacted >= 9, "every secret is marked, found {redacted}");
}

#[tokio::test]
async fn a_deep_pipeline_is_answered_in_batches() {
    let mut p = persona();
    p.limits.max_pipeline = 4;
    let r = rig();
    let (mut c, _t) = open(&r, Arc::new(p));
    let mut all = Vec::new();
    for _ in 0..1000 {
        all.extend_from_slice(&encode(&[b"PING"]));
    }
    c.io.write_all(&all).await.expect("write");
    let mut got = Vec::new();
    while got.len() < 7000 {
        got.extend_from_slice(&c.raw().await);
    }
    assert_eq!(got, b"+PONG\r\n".repeat(1000));
}

#[tokio::test]
async fn statistics_follow_the_decoys_own_calls() {
    let r = rig();
    let p = Arc::new(persona());
    let base = p.stats.as_ref().expect("stats");
    let calls_before = |name: &str| {
        base.commands
            .iter()
            .find(|c| c.name == name)
            .map_or(0, |c| c.calls)
    };
    let failed_before = base
        .commands
        .iter()
        .find(|c| c.name == "get")
        .map_or(0, |c| c.failed);
    let errs_before: u64 = base
        .errors
        .iter()
        .find(|(c, _)| c == "WRONGTYPE")
        .map_or(0, |(_, n)| *n);
    let (mut c, _t) = open(&r, Arc::clone(&p));
    c.call(&["DBSIZE"]).await;
    c.call(&["DBSIZE"]).await;
    assert!(
        c.call(&["GET", "user:1001"])
            .await
            .starts_with(b"-WRONGTYPE")
    );
    let stats = String::from_utf8(c.call(&["INFO", "commandstats"]).await).expect("text");
    let line = stats
        .lines()
        .find(|l| l.starts_with("cmdstat_dbsize:"))
        .expect("dbsize line");
    assert!(
        line.starts_with(&format!(
            "cmdstat_dbsize:calls={},",
            calls_before("dbsize") + 2
        )),
        "{line}"
    );
    let get = stats
        .lines()
        .find(|l| l.starts_with("cmdstat_get:"))
        .expect("get line");
    assert!(
        get.ends_with(&format!(",failed_calls={}", failed_before + 1)),
        "{get}"
    );
    let errs = String::from_utf8(c.call(&["INFO", "errorstats"]).await).expect("text");
    assert!(
        errs.contains(&format!(
            "errorstat_WRONGTYPE:count={}\r\n",
            errs_before + 1
        )),
        "{errs}"
    );
}

#[tokio::test]
async fn protected_commands_are_refused_but_reported() {
    let r = rig();
    let (mut c, _t) = open(&r, Arc::new(persona()));
    let load = c.call(&["MODULE", "LOAD", "/tmp/exp.so"]).await;
    assert!(load.starts_with(b"-ERR MODULE command not allowed."));
    let debug = c.call(&["DEBUG", "SLEEP", "0"]).await;
    assert!(debug.starts_with(b"-ERR DEBUG command not allowed."));
    let dir = c.call(&["CONFIG", "SET", "dir", "/root/.ssh"]).await;
    assert!(dir.ends_with(b"- can't set protected config\r\n"));
    let kinds: Vec<_> = r.log.events().into_iter().map(|e| e.kind).collect();
    assert!(
        kinds
            .iter()
            .any(|k| matches!(k, RedisEventKind::ModuleLoad { .. }))
    );
}

fn server_limits() -> Limits {
    let p = persona();
    Limits {
        max_bulk_len: p.limits.max_bulk_len,
        max_multibulk_len: p.limits.max_multibulk_len,
        max_inline_len: p.limits.max_inline_len,
        max_depth: 8,
    }
}

fn client_limits() -> Limits {
    Limits {
        max_bulk_len: 1 << 26,
        max_multibulk_len: 1 << 20,
        max_inline_len: 1 << 20,
        max_depth: 64,
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn redis_dialect_parses_arbitrary_bytes_without_panic(
        bytes in proptest::collection::vec(any::<u8>(), 0..512),
    ) {
        let limits = server_limits();
        let mut rest: &[u8] = &bytes;
        while let Ok(Some(req)) = parse_request_with(rest, &limits, WireDialect::Redis) {
            prop_assert!(req.raw_len > 0 && req.raw_len <= rest.len());
            rest = &rest[req.raw_len..];
        }
    }

    #[test]
    fn captured_persona_survives_arbitrary_bytes(
        chunks in proptest::collection::vec(
            prop_oneof![
                proptest::collection::vec(any::<u8>(), 0..64),
                Just(b"*2\r\n$4\r\nINFO\r\n$10\r\neverything\r\n".to_vec()),
                Just(b"HELLO 3\r\n".to_vec()),
                Just(b"CLIENT INFO\r\n".to_vec()),
                Just(b"*3\r\n$4\r\nAUTH\r\n$7\r\ndefault\r\n$1\r\nx\r\n".to_vec()),
                Just(b"MONITOR\r\n".to_vec()),
                Just(b"SCAN 0 COUNT 1\r\n".to_vec()),
                Just(b"$9999999999\r\n".to_vec()),
                Just(b"*\x00\r\n".to_vec()),
            ],
            0..10,
        ),
    ) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .expect("runtime");
        rt.block_on(async move {
            let r = rig();
            let (mut c, task) = open(&r, Arc::new(persona()));
            for ch in &chunks {
                if c.io.write_all(ch).await.is_err() {
                    break;
                }
            }
            let _ = c.io.shutdown().await;
            let mut out: &[u8] = &c.drain().await;
            while !out.is_empty() {
                match parse_value(out, &client_limits()) {
                    Ok(Some((_, n))) => out = &out[n..],
                    other => panic!("invalid server output {other:?}"),
                }
            }
            task.await.expect("no panic");
        });
    }
}

/// Module commands the decoy does not implement answer as the module-less server did: on a
/// missing key and on a key of another type (S13).
#[tokio::test]
async fn vector_set_commands_answer_as_captured() {
    let r = rig();
    let (mut c, _t) = open(&r, Arc::new(persona()));
    let wrong = "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n";
    for (args, want) in [
        (&["VCARD", "n:nv"][..], ":0\r\n"),
        (&["VDIM", "n:nv"], "-ERR key does not exist\r\n"),
        (&["VEMB", "n:nv", "a"], "$-1\r\n"),
        (&["VINFO", "n:nv"], "*-1\r\n"),
        (&["VRANDMEMBER", "n:nv"], "$-1\r\n"),
        (&["VRANDMEMBER", "n:nv", "3"], "*0\r\n"),
        (&["VSIM", "n:nv", "ELE", "a"], "*0\r\n"),
        (&["VSIM", "n:nv", "VALUES", "2", "1", "2"], "*0\r\n"),
        (&["VREM", "n:nv", "a"], ":0\r\n"),
        (&["VCARD", "config:maintenance"], wrong),
        (&["VEMB", "config:maintenance", "a"], wrong),
        (
            &["VADD", "config:maintenance", "VALUES", "2", "1", "2", "a"],
            wrong,
        ),
        (
            &["VCARD"],
            "-ERR wrong number of arguments for 'VCARD' command\r\n",
        ),
    ] {
        assert_eq!(common::s(&c.call(args).await), want, "{args:?}");
    }
}

/// A persona that shows a module has answers for its commands, or does not load.
#[test]
fn advertised_modules_need_answers_for_their_commands() {
    let text = std::fs::read_to_string(format!("{DIR}/persona.yaml")).expect("persona");
    let without = text
        .lines()
        .filter(|l| !l.starts_with(r#"  - {"command": "VCARD""#))
        .collect::<Vec<_>>()
        .join("\n");
    let e = RedisPersona::from_yaml(&without).expect_err("an unanswered module command");
    assert!(e.to_string().contains("vcard"), "{e}");
    // The other personas show no module and need no command table of one.
    let shown = common::fixture("illustrative-alpha.yaml").replace(
        "module_list: { array: [] }",
        r#"module_list: { array: [{ array: [{ bulk: "name" }, { bulk: "search" }] }] }"#,
    );
    assert!(
        shown.contains(r#"bulk: "search""#),
        "the fixture has the line"
    );
    let e = RedisPersona::from_yaml(&shown).expect_err("a module without its commands");
    assert!(e.to_string().contains("modules are advertised"), "{e}");
}
