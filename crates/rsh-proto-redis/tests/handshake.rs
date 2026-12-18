//! Byte-exact handshakes and first exchanges for the two illustrative personas.

mod common;

use common::*;
use rsh_proto_redis::{EndReason, RedisEventKind};

#[tokio::test(start_paused = true)]
async fn alpha_hello3_with_auth_and_setname() {
    let h = harness();
    let (mut c, task) = connect(&h, alpha(), remote());
    let reply = c
        .call(&[
            "HELLO",
            "3",
            "AUTH",
            "default",
            "alpha-pass",
            "SETNAME",
            "scanner",
        ])
        .await;
    let expected = b"%7\r\n\
$6\r\nserver\r\n$8\r\nalpha-kv\r\n\
$7\r\nversion\r\n$11\r\n0.9.1-alpha\r\n\
$5\r\nproto\r\n:3\r\n\
$2\r\nid\r\n:41\r\n\
$4\r\nmode\r\n$10\r\nstandalone\r\n\
$4\r\nrole\r\n$6\r\nmaster\r\n\
$7\r\nmodules\r\n*0\r\n";
    assert_eq!(s(&reply), s(expected));
    assert_eq!(c.call(&["PING"]).await, b"+PONG\r\n");
    assert_eq!(c.call(&["CLIENT", "GETNAME"]).await, b"$7\r\nscanner\r\n");
    assert_eq!(c.call(&["GET", "user:1001"]).await, b"$5\r\nalice\r\n");
    assert_eq!(c.call(&["GET", "nope"]).await, b"_\r\n");
    assert_eq!(
        c.call(&["HGETALL", "settings"]).await,
        b"%2\r\n$5\r\ntheme\r\n$4\r\ndark\r\n$4\r\nlang\r\n$2\r\nen\r\n"
    );
    assert_eq!(
        c.call(&["SMEMBERS", "tags"]).await,
        b"~2\r\n$3\r\nred\r\n$5\r\ngreen\r\n"
    );
    let info = c.call(&["INFO", "server"]).await;
    let body = "# Server\r\nalpha_version:0.9.1-alpha\r\nrun_id:a1f0c0ffee0ddba11a1f0c0ffee0ddba11a1f0c0\r\ntcp_port:6379\r\nuptime_in_seconds:86400\r\nuptime_in_days:1\r\n";
    assert_eq!(s(&info), format!("={}\r\ntxt:{body}\r\n", body.len() + 4));
    assert_eq!(c.call(&["QUIT"]).await, b"+OK\r\n");
    let sum = task.await.unwrap().unwrap();
    assert_eq!(sum.end_reason, EndReason::Quit);
    assert_eq!(sum.protocol, 3);
    assert!(sum.authenticated);
    assert_eq!(sum.principal.as_deref(), Some("honey-default"));
    assert_eq!(sum.client_name.as_deref(), Some("scanner"));
    let ks = kinds(&h);
    assert!(matches!(
        ks.first(),
        Some(RedisEventKind::SessionStart { .. })
    ));
    assert!(
        ks.iter()
            .any(|k| matches!(k, RedisEventKind::ClientInfo { protocol: Some(p), .. } if p == "3"))
    );
    assert!(matches!(ks.last(), Some(RedisEventKind::SessionEnd { .. })));
}

#[tokio::test(start_paused = true)]
async fn alpha_before_auth() {
    let h = harness();
    let (mut c, _task) = connect(&h, alpha(), remote());
    assert_eq!(
        c.call(&["GET", "user:1001"]).await,
        b"-NOAUTH alpha wants a password first\r\n"
    );
    // Lookup and arity come before authentication in this persona.
    assert_eq!(
        c.call(&["FOO", "a", "b"]).await,
        b"-ERR alpha: no command 'FOO' (args: 'a' 'b' )\r\n"
    );
    assert_eq!(
        c.call(&["GET"]).await,
        b"-ERR alpha: bad argument count for 'get'\r\n"
    );
    assert_eq!(
        c.call(&["HELLO", "3"]).await,
        b"-NOAUTH alpha wants HELLO with AUTH\r\n"
    );
    assert_eq!(
        c.call(&["HELLO", "4"]).await,
        b"-NOPROTO alpha does not speak that protocol\r\n"
    );
    assert_eq!(
        c.call(&["HELLO", "x"]).await,
        b"-ERR alpha: not an integer\r\n"
    );
    assert_eq!(
        c.call(&["HELLO", "3", "BOGUS"]).await,
        b"-ERR alpha: syntax\r\n"
    );
    // Inline commands are understood, with the same replies.
    c.send(b"PING\r\n").await;
    assert_eq!(c.raw().await, b"-NOAUTH alpha wants a password first\r\n");
}

#[tokio::test(start_paused = true)]
async fn alpha_hello2_is_a_flat_array() {
    let h = harness();
    let (mut c, _task) = connect(&h, alpha(), remote());
    let reply = c
        .call(&["HELLO", "2", "AUTH", "default", "alpha-pass"])
        .await;
    let expected = b"*14\r\n\
$6\r\nserver\r\n$8\r\nalpha-kv\r\n\
$7\r\nversion\r\n$11\r\n0.9.1-alpha\r\n\
$5\r\nproto\r\n:2\r\n\
$2\r\nid\r\n:41\r\n\
$4\r\nmode\r\n$10\r\nstandalone\r\n\
$4\r\nrole\r\n$6\r\nmaster\r\n\
$7\r\nmodules\r\n*0\r\n";
    assert_eq!(s(&reply), s(expected));
    assert_eq!(c.call(&["GET", "nope"]).await, b"$-1\r\n");
    assert_eq!(
        c.call(&["HGETALL", "settings"]).await,
        b"*4\r\n$5\r\ntheme\r\n$4\r\ndark\r\n$4\r\nlang\r\n$2\r\nen\r\n"
    );
    let info = c.call(&["INFO", "clients"]).await;
    assert_eq!(s(&info), "$32\r\n# Clients\r\nconnected_clients:2\r\n\r\n");
}

#[tokio::test(start_paused = true)]
async fn alpha_command_table() {
    let h = harness();
    let (mut c, _task) = connect(&h, alpha(), remote());
    login(&mut c, "default", "alpha-pass").await;
    assert_eq!(
        s(&c.call(&["COMMAND", "INFO", "get", "nosuch"]).await),
        "*2\r\n*10\r\n$3\r\nget\r\n:2\r\n*2\r\n+readonly\r\n+fast\r\n:1\r\n:1\r\n:1\r\n*2\r\n+@read\r\n+@string\r\n*0\r\n*0\r\n*0\r\n$-1\r\n"
    );
    assert_eq!(c.call(&["COMMAND", "COUNT"]).await, b":110\r\n");
    assert_eq!(
        c.call(&["CONFIG", "NOPE"]).await,
        b"-ERR alpha: no subcommand 'NOPE' for 'config'\r\n"
    );
    assert_eq!(
        c.call(&["CONFIG", "GET"]).await,
        b"-ERR alpha: bad argument count for 'config|get'\r\n"
    );
    assert_eq!(
        c.call(&["CONFIG", "GET", "d*", "BIND"]).await,
        b"*8\r\n$3\r\ndir\r\n$17\r\n/var/lib/alpha-kv\r\n$10\r\ndbfilename\r\n$9\r\nalpha.rdb\r\n$4\r\nbind\r\n$7\r\n0.0.0.0\r\n$9\r\ndatabases\r\n$1\r\n4\r\n"
    );
    assert_eq!(
        c.call(&["OBJECT", "ENCODING", "user:1001"]).await,
        b"$6\r\nembstr\r\n"
    );
    assert_eq!(c.call(&["DEBUG", "RAW"]).await, b"+raw\r\n");
}

#[tokio::test(start_paused = true)]
async fn beta_loopback_session() {
    let h = harness();
    let (mut c, task) = connect(&h, beta(), local());
    assert_eq!(c.call(&["PING"]).await, b"+PONG\r\n");
    assert_eq!(
        c.call(&["HELLO", "3"]).await,
        b"-ERR beta unknown command `HELLO`, with args beginning with: `3`, \r\n"
    );
    assert_eq!(
        c.call(&["CONFIG", "GET", "dir"]).await,
        b"-ERR beta unknown command `CONFIG`, with args beginning with: `GET`, `dir`, \r\n"
    );
    assert_eq!(
        c.call(&["cfg-7f3a", "GET", "dir"]).await,
        b"*2\r\n$3\r\ndir\r\n$5\r\n/data\r\n"
    );
    assert_eq!(
        c.call(&["FLUSHALL"]).await,
        b"-ERR beta unknown command `FLUSHALL`, with args beginning with: \r\n"
    );
    assert_eq!(
        c.call(&["AUTH", "x"]).await,
        b"-ERR beta: client sent AUTH but no password is set\r\n"
    );
    assert_eq!(
        c.call(&["AUTH", "u", "x"]).await,
        b"-ERR beta syntax error\r\n"
    );
    assert_eq!(c.call(&["GET", "user:1002"]).await, b"$3\r\nbob\r\n");
    assert_eq!(c.call(&["TYPE", "jobs"]).await, b"+list\r\n");
    assert_eq!(c.call(&["DBSIZE"]).await, b":8\r\n");
    assert_eq!(
        c.call(&["SELECT", "16"]).await,
        b"-ERR beta invalid DB index\r\n"
    );
    assert_eq!(c.call(&["SELECT", "2"]).await, b"+OK\r\n");
    assert_eq!(c.call(&["KEYS", "*"]).await, b"*1\r\n$10\r\ncache:home\r\n");
    let info = s(&c.call(&["INFO"]).await);
    assert!(info.starts_with("$"), "bulk, not verbatim: {info}");
    assert!(info.contains("# Server\r\nbeta_version:4.4.4-beta\r\ntcp_port:7379\r\nuptime_in_seconds:3600\r\n\r\n# Clients\r\nconnected_clients:1\r\n\r\n# Keyspace\r\ndb0:keys=8,expires=1\r\ndb2:keys=1,expires=0\r\n"));
    assert_eq!(
        c.call(&["COMMAND", "INFO", "get"]).await,
        b"*1\r\n*6\r\n$3\r\nget\r\n:2\r\n*2\r\n+readonly\r\n+fast\r\n:1\r\n:1\r\n:1\r\n"
    );
    c.put(&["QUIT"]).await;
    assert_eq!(c.raw().await, b"+OK\r\n");
    let sum = task.await.unwrap().unwrap();
    assert_eq!(sum.end_reason, EndReason::Quit);
    assert_eq!(sum.protocol, 2);
    assert!(!sum.authenticated);
}

#[tokio::test(start_paused = true)]
async fn beta_protected_mode_refuses_remote_clients() {
    let h = harness();
    let (mut c, task) = connect(&h, beta(), remote());
    let all = c.drain().await;
    assert_eq!(
        all,
        b"-DENIED beta: protected mode, connect from loopback\r\n"
    );
    let sum = task.await.unwrap().unwrap();
    assert_eq!(sum.end_reason, EndReason::ProtectedMode);
    assert!(
        kinds(&h)
            .iter()
            .any(|k| matches!(k, RedisEventKind::ProtectedModeRefusal))
    );
}

#[tokio::test(start_paused = true)]
async fn alpha_http_probe_closes_silently() {
    let h = harness();
    let (mut c, task) = connect(&h, alpha(), remote());
    c.send(b"POST / HTTP/1.1\r\nHost: decoy\r\n\r\n").await;
    assert_eq!(c.drain().await, b"");
    assert_eq!(
        task.await.unwrap().unwrap().end_reason,
        EndReason::PolicyClose
    );
}

#[tokio::test(start_paused = true)]
async fn same_bytes_for_inline_and_multibulk() {
    let h = harness();
    let (mut c, task) = connect(&h, beta(), local());
    c.send(b"GET user:1001\r\nget \"user:1001\"\n").await;
    assert_eq!(c.raw().await, b"$5\r\nalice\r\n");
    assert_eq!(c.raw().await, b"$5\r\nalice\r\n");
    c.send(b"QUIT\r\n").await;
    assert_eq!(c.raw().await, b"+OK\r\n");
    let sum = task.await.unwrap().unwrap();
    assert_eq!(sum.inline_commands, 3);
    assert_eq!(
        sum.pipelined_commands, 2,
        "both commands arrived in one read"
    );
    let names: Vec<String> = kinds(&h)
        .into_iter()
        .filter_map(|k| match k {
            RedisEventKind::Command { name, .. } => name.text,
            _ => None,
        })
        .collect();
    assert_eq!(names, vec!["GET", "get", "QUIT"], "casing kept as sent");
}
