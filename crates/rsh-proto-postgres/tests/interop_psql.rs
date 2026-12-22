//! End-to-end tests with the official command-line client: `psql` from the official image
//! (default `postgres:18-alpine`, override with `RSH_PG_PSQL_IMAGE`) talks to the engine on an
//! ephemeral loopback port. Only the client runs in the container; nothing is captured from it
//! into personas. Skips cleanly when Docker or the image is missing; never pulls.

mod common;

use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use common::*;
use rsh_base::{ConnInfo, Env, TestEnv, TlsUpgrader};
use rsh_proto_postgres::{
    EventLog, PgEventKind, PgPersona, PgServices, RecordedResponder, serve_connection,
};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

/// Containers run one at a time (memory on the test machine is tight).
static DOCKER: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static RUN: AtomicU32 = AtomicU32::new(0);

fn image() -> String {
    std::env::var("RSH_PG_PSQL_IMAGE").unwrap_or_else(|_| "postgres:18-alpine".into())
}

fn docker_ready() -> bool {
    let ok = std::process::Command::new("docker")
        .args(["image", "inspect", &image()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ok {
        eprintln!("skipping: docker or image {} unavailable", image());
    }
    ok
}

struct Server {
    port: u16,
    log: EventLog,
    accept: tokio::task::JoinHandle<()>,
}

async fn serve(persona: PgPersona, tls: Option<Arc<dyn TlsUpgrader>>) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = EventLog::new(10_000);
    let log2 = log.clone();
    let persona = Arc::new(persona);
    let accept = tokio::spawn(async move {
        while let Ok((sock, peer)) = listener.accept().await {
            let mut conn = ConnInfo::for_test();
            conn.peer = peer;
            let mut services = PgServices::new(Arc::new(responder()))
                .with_observer(Arc::new(log2.clone()))
                .with_auth_policy(Arc::new(default_honey()));
            if let Some(t) = &tls {
                services = services.with_tls(t.clone());
            }
            let persona = persona.clone();
            tokio::spawn(async move {
                let env: Arc<dyn Env> = Arc::new(TestEnv::new(1_767_225_600, 3));
                let _ = serve_connection(sock, conn, persona, Arc::new(services), env).await;
            });
        }
    });
    Server { port, log, accept }
}

struct Output {
    ok: bool,
    stdout: String,
    stderr: String,
}

async fn psql(conninfo: &str, password: &str, script: &str) -> Output {
    let name = format!(
        "rsh-proto-postgres-psql-{}-{}",
        std::process::id(),
        RUN.fetch_add(1, Ordering::SeqCst)
    );
    let mut cmd = tokio::process::Command::new("docker");
    cmd.args(["run", "--rm", "-i", "--name", &name, "--memory", "512m"]);
    // The server listens on loopback. Docker Desktop forwards host.docker.internal there; on
    // Linux that name is the bridge address, so the client container shares the host network.
    if cfg!(target_os = "linux") {
        cmd.args(["--network", "host"]);
    } else {
        cmd.args([
            "--network",
            "bridge",
            "--add-host=host.docker.internal:host-gateway",
        ]);
    }
    cmd.args([
        "-e",
        &format!("PGPASSWORD={password}"),
        "--entrypoint",
        "psql",
        &image(),
        conninfo,
        "-X",
        "-At",
        "-v",
        "ON_ERROR_STOP=0",
        "-f",
        "-",
    ])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .kill_on_drop(true);
    let mut child = cmd.spawn().expect("docker runs");
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(script.as_bytes()).await.unwrap();
    drop(stdin);
    let out = tokio::time::timeout(Duration::from_secs(120), child.wait_with_output()).await;
    let out = match out {
        Ok(Ok(o)) => o,
        other => {
            let _ = std::process::Command::new("docker")
                .args(["rm", "-f", &name])
                .output();
            panic!("psql did not finish: {other:?}");
        }
    };
    let o = Output {
        ok: out.status.success(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    };
    eprintln!(
        "$ psql {conninfo}\n--- stdout\n{}--- stderr\n{}",
        o.stdout, o.stderr
    );
    o
}

/// The server's address as the client container reaches it (see `psql`).
const SERVER_HOST: &str = if cfg!(target_os = "linux") {
    "127.0.0.1"
} else {
    "host.docker.internal"
};

const SCRIPT: &str = "select version();
SELECT * FROM vault;
select current_user, 1;
select id from accounts where name = $1 \\bind alice \\g
\\copy loot from stdin
1\talice
2\tbob
\\.
";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn psql_with_each_password_method() {
    if !docker_ready() {
        return;
    }
    let _guard = DOCKER.lock().await;
    let srv = serve(alpha(), None).await;
    for (user, pw) in [
        ("admin", "s3cret"),
        ("legacy", "oldpass"),
        ("clearuser", "clearpw"),
    ] {
        let conninfo = format!(
            "host={SERVER_HOST} port={} user={user} dbname=appdb sslmode=disable",
            srv.port
        );
        let o = psql(&conninfo, pw, SCRIPT).await;
        assert!(o.ok, "psql failed for {user}");
        let lines: Vec<&str> = o.stdout.lines().collect();
        assert_eq!(lines[0], "ExampleSQL 99.1 on example-os");
        assert_eq!(lines[1], format!("{user}|7"));
        assert_eq!(lines[2], "41");
        assert!(
            o.stderr.contains("example: no relation \"vault\""),
            "{}",
            o.stderr
        );
        assert_eq!(lines[3], "COPY 2");
    }
    // A wrong password is a clean failure with the persona's text.
    let conninfo = format!(
        "host={SERVER_HOST} port={} user=admin dbname=appdb sslmode=disable",
        srv.port
    );
    let o = psql(&conninfo, "wrong", "select 1;").await;
    assert!(!o.ok);
    assert!(
        o.stderr
            .contains("example: login refused for role \"admin\""),
        "{}",
        o.stderr
    );
    srv.accept.abort();
    let ev = srv.log.events();
    let startups = ev
        .iter()
        .filter_map(|e| match &e.kind {
            PgEventKind::ClientStartup { params, .. } => Some(params.clone()),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert!(!startups.is_empty());
    assert!(
        startups[0]
            .iter()
            .any(|p| p.name == "application_name" && p.value == "psql")
    );
    assert!(
        ev.iter()
            .any(|e| matches!(&e.kind, PgEventKind::Upload { .. }))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn psql_scram_plus_over_tls() {
    if !docker_ready() {
        return;
    }
    let _guard = DOCKER.lock().await;
    let up = rustls_upgrader();
    let mut p = alpha();
    p.auth.scram.tls_server_end_point = Some(end_point_hash(&up.cert_der));
    let srv = serve(p, Some(up)).await;
    let conninfo = format!(
        "host={SERVER_HOST} port={} user=admin dbname=appdb sslmode=require channel_binding=require",
        srv.port
    );
    let o = psql(&conninfo, "s3cret", "select version();").await;
    assert!(o.ok);
    assert_eq!(o.stdout.trim(), "ExampleSQL 99.1 on example-os");
    srv.accept.abort();
    assert!(srv.log.events().iter().any(|e| matches!(
        &e.kind,
        PgEventKind::SaslNegotiation { chosen, .. } if chosen == "SCRAM-SHA-256-PLUS"
    )));
}

/// The captured persona and exchanges with the lab's accounts, on an ephemeral port.
async fn serve_captured(adjust: fn(&mut PgPersona)) -> Server {
    const DIR: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/captured-postgres-18.7"
    );
    let read = |name: &str| std::fs::read_to_string(format!("{DIR}/{name}")).unwrap();
    let mut persona: PgPersona = serde_yaml_ng::from_str(&read("persona.yaml")).unwrap();
    adjust(&mut persona);
    persona.validate().unwrap();
    let responder = RecordedResponder::from_yaml(&read("exchanges.yaml")).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = EventLog::new(10_000);
    let services = Arc::new(
        PgServices::new(Arc::new(responder))
            .with_observer(Arc::new(log.clone()))
            .with_auth_policy(Arc::new(Honey::with(&[
                ("postgres", "LabPg-2026"),
                ("reporting", "reporting-2026"),
            ]))),
    );
    let persona = Arc::new(persona);
    let accept = tokio::spawn(async move {
        while let Ok((sock, peer)) = listener.accept().await {
            let mut conn = ConnInfo::for_test();
            conn.peer = peer;
            let (persona, services) = (persona.clone(), services.clone());
            tokio::spawn(async move {
                let env: Arc<dyn Env> = Arc::new(TestEnv::new(1_767_225_600, 3));
                let _ = serve_connection(sock, conn, persona, services, env).await;
            });
        }
    });
    Server { port, log, accept }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn psql_cursors_roles_and_replication_refusals() {
    if !docker_ready() {
        return;
    }
    let _guard = DOCKER.lock().await;
    let srv = serve_captured(|_| {}).await;
    let base = format!(
        "host={SERVER_HOST} port={} dbname=northwind sslmode=disable",
        srv.port
    );
    let script = "BEGIN;
DECLARE c CURSOR FOR SELECT datname FROM pg_database;
FETCH 2 FROM c;
MOVE 1 IN c;
FETCH ALL FROM c;
FETCH 0 FROM c;
CLOSE c;
FETCH 1 FROM c;
ROLLBACK;
SET ROLE reporting;
SELECT current_user;
SELECT user, session_user;
RESET ROLE;
SELECT current_user;
";
    let o = psql(&format!("{base} user=postgres"), "LabPg-2026", script).await;
    assert!(o.ok);
    assert_eq!(
        o.stdout.lines().collect::<Vec<_>>(),
        [
            "BEGIN",
            "DECLARE CURSOR",
            "postgres",
            "northwind",
            "MOVE 1",
            "template0",
            "CLOSE CURSOR",
            "ROLLBACK",
            "SET",
            "reporting",
            "reporting|postgres",
            "RESET",
            "postgres",
        ]
    );
    assert!(
        o.stderr.contains("ERROR:  cursor \"c\" does not exist"),
        "{}",
        o.stderr
    );

    let o = psql(
        &format!("{base} user=reporting replication=database"),
        "reporting-2026",
        "select 1;",
    )
    .await;
    assert!(!o.ok);
    assert!(
        o.stderr
            .contains("FATAL:  permission denied to start WAL sender")
            && o.stderr.contains("REPLICATION attribute"),
        "{}",
        o.stderr
    );
    let o = psql(
        &format!("{base} user=postgres replication=true"),
        "LabPg-2026",
        "select 1;",
    )
    .await;
    assert!(!o.ok);
    assert!(
        o.stderr
            .contains("no pg_hba.conf entry for replication connection from host"),
        "{}",
        o.stderr
    );
    srv.accept.abort();
}

/// libpq 18 asks for the discovery document first. The engine's OAUTHBEARER exchange is what
/// it expects: it reads the error result, checks the issuer against it and only then gives up
/// for want of an OAuth flow of its own (the image has none, and there is no issuer).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn psql_oauth_discovery() {
    if !docker_ready() {
        return;
    }
    let _guard = DOCKER.lock().await;
    let srv = serve_captured(|p| {
        let rule = "{ connection: any, method: oauth }";
        p.auth.rules.insert(0, serde_yaml_ng::from_str(rule).unwrap());
        // UNVERIFIED — not captured from a reference system.
        let result = r#"{ "status": "invalid_token", "openid-configuration": "https://issuer.example.invalid/.well-known/openid-configuration", "scope": "openid" }"#;
        p.auth.oauth = Some(rsh_proto_postgres::OauthConfig {
            error_result: rsh_proto_postgres::template::Template::new(
                result.replace('{', "{{").replace('}', "}}"),
            ),
            max_token_bytes: None,
        });
    })
    .await;
    let conninfo = format!(
        "host={SERVER_HOST} port={} user=postgres dbname=northwind sslmode=disable \
         oauth_issuer=https://issuer.example.invalid oauth_client_id=rshlab",
        srv.port
    );
    let o = psql(&conninfo, "unused", "select 1;").await;
    assert!(!o.ok);
    srv.accept.abort();
    let ev = srv.log.events();
    assert!(
        ev.iter().any(|e| matches!(
            &e.kind,
            PgEventKind::SaslNegotiation { chosen, .. } if chosen == "OAUTHBEARER"
        )),
        "psql did not choose OAUTHBEARER: {}",
        o.stderr
    );
    // It got as far as needing a token of its own: it either went to fetch the discovery
    // document that the error result names, or has no flow to do so with.
    assert!(
        o.stderr.contains("OpenID discovery") || o.stderr.contains("OAuth flows"),
        "{}",
        o.stderr
    );
}
