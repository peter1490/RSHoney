//! End-to-end tests with a real MySQL-family command-line client in a container: by default
//! the MariaDB project's `mariadb` client from the small image built from `tests/docker`
//! (`rsh-proto-mysql-cli:1`); override with `RSH_MYSQL_CLI_IMAGE` and `RSH_MYSQL_CLI_BIN`
//! (for example an official `mysql` image and `mysql`). The client talks to the engine on an
//! ephemeral loopback port. Only the client runs in the container; nothing is captured from
//! it into personas. Skips cleanly when Docker or the image is missing; never pulls.

mod common;

use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use common::*;
use rsh_base::{CapturedSecret, ConnInfo, Env, TestEnv, TlsUpgrader};
use rsh_proto_mysql::{
    EventLog, FileRequestKind, MyEventKind, MyPersona, MyServices, PasswordPath, serve_connection,
};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

/// Containers run one at a time (memory on the test machine is tight).
static DOCKER: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static RUN: AtomicU32 = AtomicU32::new(0);

fn image() -> String {
    std::env::var("RSH_MYSQL_CLI_IMAGE").unwrap_or_else(|_| "rsh-proto-mysql-cli:1".into())
}

fn bin() -> String {
    std::env::var("RSH_MYSQL_CLI_BIN").unwrap_or_else(|_| "mariadb".into())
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
        eprintln!(
            "skipping: docker or image {} unavailable \
             (docker build -t rsh-proto-mysql-cli:1 crates/rsh-proto-mysql/tests/docker)",
            image()
        );
    }
    ok
}

struct Server {
    port: u16,
    log: EventLog,
    accept: tokio::task::JoinHandle<()>,
}

async fn serve(persona: MyPersona, tls: Option<Arc<dyn TlsUpgrader>>) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = EventLog::new(10_000);
    let log2 = log.clone();
    let persona = Arc::new(persona);
    let accept = tokio::spawn(async move {
        while let Ok((sock, peer)) = listener.accept().await {
            let mut conn = ConnInfo::for_test();
            conn.peer = peer;
            if let Ok(local) = sock.local_addr() {
                conn.local = local;
            }
            let mut services = MyServices::new(Arc::new(responder()))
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

async fn cli(port: u16, user: &str, pw: &str, extra: &[&str], script: &str) -> Output {
    let name = format!(
        "rsh-proto-mysql-cli-{}-{}",
        std::process::id(),
        RUN.fetch_add(1, Ordering::SeqCst)
    );
    let port = port.to_string();
    let password = format!("--password={pw}");
    // The server listens on loopback. Docker Desktop forwards host.docker.internal there; on
    // Linux that name is the bridge address, so the client container shares the host network.
    let (network, host) = if cfg!(target_os = "linux") {
        ("host", "--host=127.0.0.1")
    } else {
        ("bridge", "--host=host.docker.internal")
    };
    let mut args: Vec<&str> = vec![
        "run",
        "--rm",
        "-i",
        "--name",
        &name,
        "--memory",
        "512m",
        "--network",
        network,
    ];
    if network == "bridge" {
        args.push("--add-host=host.docker.internal:host-gateway");
    }
    let image = image();
    let bin = bin();
    args.extend([
        image.as_str(),
        bin.as_str(),
        host,
        "--port",
        &port,
        "--user",
        user,
        &password,
        "--batch",
        "--skip-column-names",
        "--force",
        "--no-auto-rehash",
        "--connect-timeout=20",
    ]);
    args.extend_from_slice(extra);
    let mut cmd = tokio::process::Command::new("docker");
    cmd.args(&args)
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
            panic!("client did not finish: {other:?}");
        }
    };
    let o = Output {
        ok: out.status.success(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    };
    eprintln!(
        "$ {bin} -u {user} {extra:?}\n--- stdout\n{}--- stderr\n{}",
        o.stdout, o.stderr
    );
    o
}

const SCRIPT: &str = "SELECT VERSION();
SELECT 1;
SELECT * FROM nowhere;
SELECT name, balance, created FROM app.users WHERE id = 9;
CALL app.report();
";

fn check_script_output(o: &Output, version: &str) {
    let lines: Vec<&str> = o.stdout.lines().collect();
    assert_eq!(
        lines,
        vec![
            version,
            "1",
            "alice\t1200\t2024-01-02 03:04:05",
            "carol\tNULL\t2024-06-30 23:59:59",
            "3",
            "a",
            "b",
        ],
        "{}",
        o.stderr
    );
    assert!(
        o.stderr
            .contains("at line 3: Illustrative syntax complaint"),
        "{}",
        o.stderr
    );
}

fn plaintexts(log: &EventLog) -> Vec<(String, Option<PasswordPath>)> {
    log.events()
        .iter()
        .filter_map(|e| match &e.kind {
            MyEventKind::Credential {
                credential, path, ..
            } => match &credential.secret {
                CapturedSecret::Plaintext { password } => Some((password.clone(), *path)),
                _ => None,
            },
            _ => None,
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_with_each_password_plugin() {
    if !docker_ready() {
        return;
    }
    let _guard = DOCKER.lock().await;
    let srv = serve(alpha(), None).await;
    // caching_sha2 (switched from the client's default plugin, fast path), native, and
    // sha256_password over the public-key exchange.
    for (user, pw) in [
        ("admin", "s3cret"),
        ("legacy", "oldpass"),
        ("shauser", "sha-pw"),
    ] {
        let o = cli(srv.port, user, pw, &["--skip-ssl"], SCRIPT).await;
        check_script_output(&o, "7.3.0-illustrative-alpha");
    }
    // A wrong password is a clean failure with the persona's text.
    let o = cli(srv.port, "admin", "wrong", &["--skip-ssl"], "SELECT 1;").await;
    assert!(!o.ok);
    assert!(
        o.stderr.contains("Illustrative refusal for 'admin'@"),
        "{}",
        o.stderr
    );
    srv.accept.abort();
    let ev = srv.log.events();
    let principals: Vec<String> = ev
        .iter()
        .filter_map(|e| match &e.kind {
            MyEventKind::LoginComplete { principal, .. } => Some(principal.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(principals, vec!["admin", "legacy", "shauser"]);
    assert!(
        plaintexts(&srv.log)
            .iter()
            .any(|(p, path)| p == "sha-pw" && matches!(path, Some(PasswordPath::Rsa { .. })))
    );
    assert!(ev.iter().any(|e| matches!(
        &e.kind,
        MyEventKind::ClientHello { driver: Some(d), .. } if d.contains("libmariadb") || d.contains("mysql")
    )));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_caching_sha2_full_auth_with_key_retrieval() {
    if !docker_ready() {
        return;
    }
    let _guard = DOCKER.lock().await;
    let srv = serve(beta(), None).await;
    let o = cli(
        srv.port,
        "modern",
        "m0dern",
        &["--skip-ssl"],
        "select version();\n",
    )
    .await;
    assert!(o.ok, "{}", o.stderr);
    assert_eq!(o.stdout.trim(), "5.9.77-fictional-beta");
    srv.accept.abort();
    assert!(
        plaintexts(&srv.log)
            .iter()
            .any(|(p, path)| p == "m0dern" && matches!(path, Some(PasswordPath::Rsa { .. })))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_over_tls_with_clear_text_plugins() {
    if !docker_ready() {
        return;
    }
    let _guard = DOCKER.lock().await;
    let up: Arc<dyn TlsUpgrader> = rustls_upgrader();
    let srv = serve(alpha(), Some(up)).await;
    // The MariaDB client allows mysql_clear_password without an option (the
    // `--enable-cleartext-plugin` switch is obsolete there).
    for (user, pw) in [
        ("clearuser", "clearpw"),
        ("shauser", "sha-pw"),
        ("admin", "s3cret"),
    ] {
        let args = ["--ssl", "--skip-ssl-verify-server-cert"];
        let o = cli(srv.port, user, pw, &args, SCRIPT).await;
        check_script_output(&o, "7.3.0-illustrative-alpha");
    }
    srv.accept.abort();
    let ev = srv.log.events();
    let tls = ev
        .iter()
        .filter(|e| matches!(&e.kind, MyEventKind::TlsUpgrade { .. }))
        .count();
    assert_eq!(tls, 3);
    let p = plaintexts(&srv.log);
    assert!(
        p.iter()
            .any(|(p, path)| p == "clearpw" && path == &Some(PasswordPath::Tls))
    );
    assert!(
        p.iter()
            .any(|(p, path)| p == "sha-pw" && path == &Some(PasswordPath::Tls))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_local_infile_is_refused_without_reading_files() {
    if !docker_ready() {
        return;
    }
    let _guard = DOCKER.lock().await;
    let srv = serve(alpha(), None).await;
    let o = cli(
        srv.port,
        "admin",
        "s3cret",
        &["--skip-ssl", "--local-infile=1", "--database=app"],
        "LOAD DATA LOCAL INFILE '/etc/hostname' INTO TABLE t;\nSELECT 1;\n",
    )
    .await;
    assert_eq!(o.stdout.trim(), "1", "{}", o.stderr);
    assert!(o.stderr.contains("at line 1"), "{}", o.stderr);
    srv.accept.abort();
    let ev = srv.log.events();
    assert!(ev.iter().any(|e| matches!(
        &e.kind,
        MyEventKind::FileRequest { kind: FileRequestKind::LocalInfile, path } if path == "/etc/hostname"
    )));
    // The engine never asked for the file, so no upload arrived.
    assert!(
        !ev.iter()
            .any(|e| matches!(&e.kind, MyEventKind::UploadStart { .. }))
    );
}
