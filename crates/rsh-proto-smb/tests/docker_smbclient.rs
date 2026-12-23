//! End-to-end tests against a real SMB client: Samba's `smbclient` in a small container
//! (`tests/docker/Dockerfile`, image `rsh-proto-smb-smbclient:1`) talks to the engine on an
//! ephemeral loopback port. Skips cleanly when Docker or the image is missing; never needs the
//! internet at test time.
//!
//! The token exchange here is a test-only NTLMSSP double (MD4, HMAC-MD5, RC4) so that the real
//! client can log on anonymously and as the honey account, which also exercises signing with a
//! session key the client derived on its own.

mod common;

use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use common::ntlm::{NtlmAuth, rc4};
use common::*;
use parking_lot::Mutex;
use rsh_base::{ConnInfo, TestEnv};
use rsh_proto_smb::{AuthOutcome, BasicHandler, SmbEvent, SmbFilesystem, serve_connection};
use tokio::net::TcpListener;

const IMAGE: &str = "rsh-proto-smb-smbclient:1";

/// Docker containers run one at a time (memory on the test machine is tight).
static DOCKER: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static RUN: AtomicU32 = AtomicU32::new(0);

#[test]
fn rc4_known_answer() {
    // RFC 6229 is keystream-only; the classic "Key"/"Plaintext" vector.
    assert_eq!(
        rc4(b"Key", b"Plaintext"),
        [0xBB, 0xF3, 0x16, 0xE8, 0xD9, 0x40, 0xAF, 0x0A, 0xD3]
    );
}

// ---------------------------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------------------------

fn docker_ready() -> bool {
    let ok = std::process::Command::new("docker")
        .args(["image", "inspect", IMAGE])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ok {
        eprintln!(
            "skipping: docker or image {IMAGE} unavailable \
             (docker build -t {IMAGE} crates/rsh-proto-smb/tests/docker)"
        );
    }
    ok
}

struct Server {
    port: u16,
    events: Events,
    accept: tokio::task::JoinHandle<()>,
}

async fn serve() -> Server {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
    let events: Events = Arc::new(Mutex::new(Vec::new()));
    let sink = events.clone();
    let public: Arc<dyn SmbFilesystem> = public_fs();
    let finance: Arc<dyn SmbFilesystem> = finance_fs();
    let handler = Arc::new(
        BasicHandler::new(Arc::new(NtlmAuth))
            .with_share("Public", public)
            .with_share("Finance", finance)
            .with_sink(Arc::new(move |_c, e| sink.lock().push(e))),
    );
    let persona = Arc::new(persona());
    let accept = tokio::spawn(async move {
        while let Ok((stream, peer)) = listener.accept().await {
            let mut conn = ConnInfo::for_test();
            conn.peer = peer;
            let (persona, handler) = (persona.clone(), handler.clone());
            tokio::spawn(async move {
                let r =
                    serve_connection(stream, conn, persona, handler, Arc::new(TestEnv::default()))
                        .await;
                if let Err(e) = r {
                    eprintln!("connection ended with {e}");
                }
            });
        }
    });
    Server {
        port,
        events,
        accept,
    }
}

struct Output {
    ok: bool,
    stdout: String,
    stderr: String,
}

/// How a client container reaches the engine's loopback listener. Docker Desktop forwards
/// `host.docker.internal` to the host's loopback; on Linux that name is the bridge address,
/// where nothing listens, so the client container shares the host network instead.
const SERVER_HOST: &str = if cfg!(target_os = "linux") {
    "127.0.0.1"
} else {
    "host.docker.internal"
};

async fn smbclient(args: &[&str]) -> Output {
    let name = format!(
        "rsh-proto-smb-e2e-{}-{}",
        std::process::id(),
        RUN.fetch_add(1, Ordering::SeqCst)
    );
    let network: &[&str] = if cfg!(target_os = "linux") {
        &["--network", "host"]
    } else {
        &[]
    };
    let mut cmd = tokio::process::Command::new("docker");
    cmd.args([
        "run", "--rm", "--name", &name, "--memory", "128m", "--ulimit", "core=1:1",
    ])
    .args(network)
    .arg(IMAGE)
    .args(args)
    .kill_on_drop(true);
    let out = tokio::time::timeout(Duration::from_secs(120), cmd.output()).await;
    let out = match out {
        Ok(Ok(o)) => o,
        other => {
            let _ = std::process::Command::new("docker")
                .args(["rm", "-f", &name])
                .output();
            panic!("smbclient did not finish: {other:?}");
        }
    };
    let o = Output {
        ok: out.status.success(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    };
    eprintln!("$ smbclient {}\n{}{}", args.join(" "), o.stdout, o.stderr);
    o
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn smbclient_anonymous_lists_shares_directory_and_reads_a_file() {
    if !docker_ready() {
        return;
    }
    let _guard = DOCKER.lock().await;
    let server = serve().await;
    let port = server.port.to_string();

    let list = smbclient(&["-L", &format!("//{SERVER_HOST}"), "-p", &port, "-N", "-g"]).await;
    assert!(
        list.stdout.contains("Disk|Public|Store documents"),
        "share list"
    );
    assert!(list.stdout.contains("Disk|Finance|"));
    assert!(list.stdout.contains("IPC|IPC$|Remote IPC"));

    let get = smbclient(&[
        &format!("//{SERVER_HOST}/Public"),
        "-p",
        &port,
        "-N",
        "-c",
        "ls; cd Archives; ls; cd \\; get Bienvenue.txt /dev/stdout",
    ])
    .await;
    assert!(get.ok, "smbclient failed: {}", get.stderr);
    for name in ["Bienvenue.txt", "Procedures", "Plans", "inventaire.csv"] {
        assert!(get.stdout.contains(name), "listing has {name}");
    }
    assert!(get.stdout.contains("Bienvenue au magasin 012"));

    server.accept.abort();
    let ev = server.events.lock();
    assert!(ev.iter().any(|e| matches!(
        e,
        SmbEvent::Authentication {
            outcome: AuthOutcome::Anonymous,
            ..
        }
    )));
    assert!(ev.iter().any(|e| matches!(
        e,
        SmbEvent::RpcCall { operation: Some(op), .. } if op == "NetrShareEnum"
    )));
    assert!(ev.iter().any(|e| matches!(
        e,
        SmbEvent::FileRead { path, returned: 26, .. } if path == "\\Bienvenue.txt"
    )));
    let dialects: Vec<u16> = ev
        .iter()
        .filter_map(|e| match e {
            SmbEvent::Negotiate(n) => n.selected_dialect,
            _ => None,
        })
        .collect();
    assert!(
        dialects.contains(&0x0311),
        "real client negotiated 3.1.1: {dialects:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn smbclient_honey_account_signed_session() {
    if !docker_ready() {
        return;
    }
    let _guard = DOCKER.lock().await;
    let server = serve().await;
    let port = server.port.to_string();
    let user = format!("{HONEY_USER}%{HONEY_PASS}");

    for (proto, share) in [
        ("SMB3_11", "Finance"),
        ("SMB3_00", "Finance"),
        ("SMB2_10", "Public"),
    ] {
        let out = smbclient(&[
            &format!("//{SERVER_HOST}/{share}"),
            "-p",
            &port,
            "-U",
            &user,
            "-W",
            "RETAIL",
            "--use-kerberos=off",
            "--client-protection=sign",
            "-m",
            proto,
            "-c",
            "ls",
        ])
        .await;
        assert!(out.ok, "{proto}: {}", out.stderr);
        assert!(
            out.stdout.contains("Budget 2026.xlsx") || out.stdout.contains("Bienvenue.txt"),
            "{proto}: listing"
        );
    }

    let bad = smbclient(&[
        &format!("//{SERVER_HOST}/Finance"),
        "-p",
        &port,
        "-U",
        "administrator%Password1",
        "-W",
        "RETAIL",
        "--use-kerberos=off",
        "-c",
        "ls",
    ])
    .await;
    assert!(!bad.ok);
    assert!(format!("{}{}", bad.stdout, bad.stderr).contains("NT_STATUS_LOGON_FAILURE"));

    server.accept.abort();
    let ev = server.events.lock();
    let signed = ev
        .iter()
        .filter(|e| {
            matches!(
                e,
                SmbEvent::Authentication {
                    outcome: AuthOutcome::Authenticated,
                    signing: true,
                    ..
                }
            )
        })
        .count();
    assert_eq!(signed, 3, "three signed honey sessions");
    assert!(!ev.iter().any(|e| matches!(
        e,
        SmbEvent::Anomaly {
            kind: rsh_proto_smb::AnomalyKind::BadSignature,
            ..
        }
    )));
    assert!(ev.iter().any(|e| matches!(
        e,
        SmbEvent::Authentication { outcome: AuthOutcome::Rejected, credential, .. }
            if credential.username.as_deref() == Some("administrator")
    )));
}
