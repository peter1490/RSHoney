//! MariaDB Connector/C (the `mariadb` client's library) against the engine: bulk execution,
//! a server-side cursor, cached metadata and direct execution. What the program prints must
//! be what it printed against the MariaDB 11.8 server the fixtures were captured from.
//!
//! Skips unless Docker and the image `rsh-proto-mysql-capi:1` are there:
//! `docker build -t rsh-proto-mysql-capi:1 crates/rsh-proto-mysql/tests/docker/capi`.

mod common;
mod maria;

use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use maria::{Tables, persona};
use rsh_base::{CapturedSecret, ConnInfo, Env, SystemEnv};
use rsh_proto_mysql::{
    AnomalyKind, EventLog, MyEventKind, MyPersona, MyServices, ParsecConfig, serve_connection,
};

const IMAGE: &str = "rsh-proto-mysql-capi:1";

/// Printed against `mariadb:11.8` on 2026-12-21 (captured-mariadb-11.8/PROVENANCE.md).
const REFERENCE: &str = "\
bulk of three: 3 affected, insert id 1, info Records: 3  Duplicates: 0  Warnings: 0
bulk with DEFAULT: 1 affected, insert id 4, info (none)
bulk that collides: error 1062 23000: Duplicate entry 'a' for key 'v'
cursor: id v n
  1 a 1
  2 b 2
  3 c NULL
cached: id v
  1 a
cached: id v
  2 b
cached: id v
  1 a
cached: id v
direct: ?
  direct
query: 1
";

fn image_present() -> bool {
    Command::new("docker")
        .args(["image", "inspect", IMAGE])
        .output()
        .is_ok_and(|o| o.status.success())
}

/// The engine on a loopback port, and what a client container needs to reach it.
struct Server {
    port: String,
    seen_as: &'static str,
    network: &'static [&'static str],
    log: EventLog,
    task: tokio::task::JoinHandle<()>,
}

async fn serve(persona: MyPersona) -> Server {
    // Linux: the client shares the host's network namespace; elsewhere it calls the host.
    let (listen, seen_as, network): (&str, &str, &[&str]) = if cfg!(target_os = "linux") {
        ("127.0.0.1:0", "127.0.0.1", &["--network", "host"])
    } else {
        ("127.0.0.1:0", "host.docker.internal", &[])
    };
    let listener = tokio::net::TcpListener::bind(listen).await.expect("bind");
    let port = listener.local_addr().expect("address").port();
    let persona = Arc::new(persona);
    let log = EventLog::new(10_000);
    let services = Arc::new(
        MyServices::new(Arc::new(Tables { updated: false }))
            .with_observer(Arc::new(log.clone()))
            .with_auth_policy(Arc::new(common::Honey::with(&[
                ("root", "LabRoot-2026"),
                ("pu", "parsec-pw-2026"),
            ])))
            .with_tls(common::rustls_upgrader()),
    );
    let server = tokio::spawn(async move {
        let env: Arc<dyn Env> = Arc::new(SystemEnv::default());
        while let Ok((stream, peer)) = listener.accept().await {
            let mut conn = ConnInfo::for_test();
            conn.peer = peer;
            tokio::spawn(serve_connection(
                stream,
                conn,
                persona.clone(),
                services.clone(),
                env.clone(),
            ));
        }
    });
    Server {
        port: port.to_string(),
        seen_as,
        network,
        log,
        task: server,
    }
}

/// Runs the client with `user`, `password` and any further argument.
async fn client(server: &Server, name: &str, rest: &[&str]) -> std::process::Output {
    let name = format!("rsh-proto-mysql-capi-{name}-{}", std::process::id());
    let mut args = vec!["run", "--rm", "--name", &name, "--memory", "256m"];
    args.extend_from_slice(server.network);
    args.extend_from_slice(&[IMAGE, server.seen_as, &server.port]);
    args.extend_from_slice(rest);
    let out = tokio::time::timeout(
        Duration::from_secs(90),
        tokio::process::Command::new("docker")
            .args(&args)
            .kill_on_drop(true)
            .output(),
    )
    .await;
    if out.is_err() {
        let _ = Command::new("docker").args(["rm", "-f", &name]).output();
    }
    out.expect("client ends").expect("docker runs")
}

#[tokio::test(flavor = "multi_thread")]
async fn connector_c_gets_what_it_gets_from_mariadb() {
    if !image_present() {
        eprintln!("skipped: no docker image {IMAGE}");
        return;
    }
    let server = serve(persona()).await;
    let out = client(&server, "extensions", &["root", "LabRoot-2026"]).await;
    server.task.abort();
    let log = server.log;
    let printed = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        printed,
        REFERENCE,
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success());
    // The same output could come from single executions: check the extensions were used.
    let events = log.events();
    let count = |wanted: &str| {
        events
            .iter()
            .filter(
                |e| matches!(&e.kind, MyEventKind::Command { command, .. } if command == wanted),
            )
            .count()
    };
    assert_eq!(count("stmt_bulk_execute"), 3);
    assert!(
        count("stmt_fetch") >= 2,
        "the cursor was fetched in batches"
    );
    assert!(events.iter().any(|e| matches!(
        &e.kind,
        MyEventKind::Anomaly {
            kind: AnomalyKind::CursorRequested { .. }
        }
    )));
}

/// The connector's `parsec` plugin logs in with the right password only, and what it sent is
/// captured.
#[tokio::test(flavor = "multi_thread")]
async fn connector_c_logs_in_with_parsec() {
    if !image_present() {
        eprintln!("skipped: no docker image {IMAGE}");
        return;
    }
    let mut persona = persona();
    persona.auth.parsec = Some(ParsecConfig {
        iteration_factor: 0,
        salt_seed_hex: "00112233".into(),
    });
    persona.auth.rules.insert(
        0,
        serde_yaml_ng::from_str("{ users: [pu], plugin: parsec }").expect("rule"),
    );
    persona.validate().expect("valid");
    let server = serve(persona).await;
    let good = client(&server, "parsec", &["pu", "parsec-pw-2026", "login"]).await;

    assert_eq!(
        String::from_utf8_lossy(&good.stdout),
        "logged in: 1\n",
        "stderr: {}",
        String::from_utf8_lossy(&good.stderr)
    );
    let bad = client(&server, "parsec-wrong", &["pu", "guess", "login"]).await;
    server.task.abort();
    // MariaDB says `using password: NO` here (captured-mariadb-11.8, parsec-salt).
    let said = String::from_utf8_lossy(&bad.stdout);
    assert!(
        said.contains("Access denied for user 'pu'") && said.contains("using password: NO"),
        "{said}"
    );
    // Each connection first answers with its own default plugin; that is captured too.
    let attempts: Vec<_> = server
        .log
        .events()
        .into_iter()
        .filter_map(|e| match e.kind {
            MyEventKind::Credential {
                credential,
                verified,
                ..
            } if credential.mechanism == "parsec" => Some((credential, verified)),
            _ => None,
        })
        .collect();
    assert_eq!(attempts.len(), 2, "{attempts:?}");
    for ((credential, verified), expected) in attempts.iter().zip([true, false]) {
        assert_eq!(*verified, Some(expected));
        let CapturedSecret::ChallengeResponse {
            challenge,
            response,
            ..
        } = &credential.secret
        else {
            panic!("{credential:?}");
        };
        // Server nonce and client nonce; the signature.
        assert_eq!((challenge.len(), response.len()), (64, 64));
    }
}
