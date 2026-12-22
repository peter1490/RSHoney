//! Interoperability with the official tools, in a container, when Docker and the image are
//! available locally (no pull: the test skips instead). Image: `RSH_PROTO_REDIS_IMAGE`,
//! default `redis:8-alpine`. Containers are named `rsh-proto-redis-*`, limited to 256 MB and
//! removed afterwards.

mod common;

use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use rsh_base::{ConnInfo, Env};
use rsh_proto_redis::{RedisEventKind, RedisHandler, RedisPersona, serve_connection};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::process::Command;

fn image() -> String {
    std::env::var("RSH_PROTO_REDIS_IMAGE").unwrap_or_else(|_| "redis:8-alpine".into())
}

async fn docker_ready() -> bool {
    let ok = Command::new("docker")
        .args(["image", "inspect", &image()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .is_ok_and(|s| s.success());
    if !ok {
        eprintln!(
            "skipping: docker or image {} not available locally",
            image()
        );
    }
    ok
}

/// Removes the container even if the test fails.
struct Container(String);

impl Drop for Container {
    fn drop(&mut self) {
        let _ = std::process::Command::new("docker")
            .args(["rm", "-f", &self.0])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn name(tag: &str) -> Container {
    Container(format!("rsh-proto-redis-{tag}-{}", std::process::id()))
}

/// Runs a throwaway container with `stdin`, returns (success, stdout + stderr).
async fn run(c: &Container, args: &[&str], stdin: &[u8]) -> (bool, String) {
    let mut cmd = Command::new("docker");
    cmd.args(["run", "-i", "--rm", "--name", &c.0, "--memory", "256m"]);
    // The server listens on loopback. Docker Desktop forwards host.docker.internal there; on
    // Linux that name is the bridge address, so the client container shares the host network.
    if cfg!(target_os = "linux") {
        cmd.args(["--network", "host"]);
    } else {
        cmd.args(["--add-host", "host.docker.internal:host-gateway"]);
    }
    cmd.arg(image());
    cmd.args(args);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("docker run");
    if let Some(mut si) = child.stdin.take() {
        si.write_all(stdin).await.expect("stdin");
        drop(si);
    }
    let out = tokio::time::timeout(Duration::from_secs(120), child.wait_with_output())
        .await
        .expect("container finished in time")
        .expect("output");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), text)
}

/// The server's address as the client container reaches it (see `run`).
const SERVER_HOST: &str = if cfg!(target_os = "linux") {
    "127.0.0.1"
} else {
    "host.docker.internal"
};

async fn serve(h: &Harness, persona: Arc<RedisPersona>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let services: Arc<dyn RedisHandler> = h.services.clone();
    let env: Arc<dyn Env> = h.env.clone();
    tokio::spawn(async move {
        while let Ok((sock, peer)) = listener.accept().await {
            let mut conn = ConnInfo::for_test();
            conn.peer = peer;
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
async fn redis_cli_talks_to_the_engine() {
    if !docker_ready().await {
        return;
    }
    let h = harness();
    let port = serve(&h, alpha()).await;
    let port_s = port.to_string();
    let script = b"PING\nSET greeting hello\nGET greeting\nGET user:1001\nHGETALL settings\nTYPE jobs\nNOPE x\n";
    let c = name("cli2");
    let (ok, out) = run(
        &c,
        &[
            "redis-cli",
            "-h",
            SERVER_HOST,
            "-p",
            &port_s,
            "--user",
            "default",
            "--pass",
            "alpha-pass",
            "--no-auth-warning",
        ],
        script,
    )
    .await;
    assert!(ok, "redis-cli failed: {out}");
    let lines: Vec<&str> = out.lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(
        lines,
        vec![
            "PONG",
            "OK",
            "hello",
            "alice",
            "theme",
            "dark",
            "lang",
            "en",
            "list",
            "ERR alpha: no command 'NOPE' (args: 'x' )"
        ],
        "{out}"
    );

    let c = name("cli3");
    let (ok, out) = run(
        &c,
        &[
            "redis-cli",
            "-3",
            "-h",
            SERVER_HOST,
            "-p",
            &port_s,
            "--user",
            "ops",
            "--pass",
            "ops-pass",
            "--no-auth-warning",
        ],
        b"HGETALL settings\nINFO clients\n",
    )
    .await;
    assert!(ok, "redis-cli -3 failed: {out}");
    assert!(
        out.contains("theme") && out.contains("connected_clients:"),
        "{out}"
    );
    let ks = kinds(&h);
    assert!(
        ks.iter()
            .any(|k| matches!(k, RedisEventKind::ClientInfo { protocol: Some(p), .. } if p == "3"))
    );
    assert!(
        ks.iter()
            .filter(|k| matches!(k, RedisEventKind::Credential { .. }))
            .count()
            >= 2
    );
}

#[tokio::test]
async fn redis_check_rdb_accepts_the_would_be_file() {
    if !docker_ready().await {
        return;
    }
    let h = harness();
    let (mut cl, _t) = connect(&h, alpha(), remote());
    login(&mut cl, "default", "alpha-pass").await;
    // Every value type, integer-encoded strings, expiries, and a large value.
    assert_eq!(
        cl.call(&["SET", "ssh", "\n\nssh-ed25519 AAAAinvented x@y\n\n"])
            .await,
        b"+OK\r\n"
    );
    assert_eq!(
        cl.call(&["SET", "n", "-70000", "EX", "100"]).await,
        b"+OK\r\n"
    );
    assert_eq!(
        cl.call(&["SET", "big", &"q".repeat(20_000)]).await,
        b"+OK\r\n"
    );
    assert_eq!(cl.call(&["SELECT", "3"]).await, b"+OK\r\n");
    assert_eq!(cl.call(&["SADD", "s", "1", "2", "300"]).await, b":3\r\n");
    assert_eq!(cl.call(&["SAVE"]).await, b"+OK\r\n");
    let file = h.sink.files().into_iter().next().expect("file");
    let c = name("rdb");
    let (ok, out) = run(
        &c,
        &[
            "sh",
            "-c",
            "cat > /tmp/dump.rdb && redis-check-rdb /tmp/dump.rdb",
        ],
        &file.content,
    )
    .await;
    assert!(ok, "redis-check-rdb rejected the file: {out}");
    eprintln!("{out}");
}
