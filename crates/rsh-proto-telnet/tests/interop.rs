//! Interoperability with a real client: curl's `telnet://` support. Skipped cleanly when curl
//! is missing or built without Telnet. Real TCP on 127.0.0.1, real time.

mod common;

use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use rsh_base::ConnInfo;
use rsh_proto_telnet::{EventLog, TelnetServices, serve_connection};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

async fn curl_has_telnet() -> bool {
    match tokio::process::Command::new("curl")
        .arg("-V")
        .output()
        .await
    {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout)
            .lines()
            .any(|l| l.starts_with("Protocols:") && l.split_whitespace().any(|p| p == "telnet")),
        _ => false,
    }
}

#[tokio::test]
async fn curl_negotiates_logs_in_and_runs_commands() {
    if !curl_has_telnet().await {
        eprintln!("skipped: curl with telnet support not found");
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let log = EventLog::new(10_000);
    let auth = Arc::new(TestAuth::default());
    let services = TelnetServices::new()
        .with_observer(Arc::new(log.clone()))
        .with_auth_policy(auth)
        .with_backend(Arc::new(shell()));
    let server = tokio::spawn(async move {
        let (stream, peer) = listener.accept().await.expect("accept");
        let mut conn = ConnInfo::for_test();
        conn.peer = peer;
        conn.local = addr;
        serve_connection(
            stream,
            conn,
            Arc::new(heron()),
            Arc::new(services),
            Arc::new(rsh_base::SystemEnv::new()),
        )
        .await
    });

    let mut child = tokio::process::Command::new("curl")
        .args([
            "-s",
            "-v",
            "--max-time",
            "20",
            "-t",
            "TTYPE=vt100",
            "-t",
            "NEW_ENV=USER,admin",
            &format!("telnet://{addr}"),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn curl");
    let mut stdin = child.stdin.take().expect("stdin");
    // Typed ahead: the engine holds it until the login prompt wants it.
    // curl's command-line tool reads stdin with a blocking read inside its Telnet loop, so
    // stdin must reach end of file for curl to keep servicing the socket.
    stdin
        .write_all(b"hunter2\r\nid\r\nexit\r\n")
        .await
        .expect("stdin write");
    stdin.flush().await.expect("flush");
    drop(stdin);

    let summary = tokio::time::timeout(Duration::from_secs(30), server)
        .await
        .expect("server ends")
        .expect("joins")
        .expect("ok");
    let out = tokio::time::timeout(Duration::from_secs(30), child.wait_with_output())
        .await
        .expect("curl ends")
        .expect("curl output");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let trace = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        text.contains("HeronOS 3.2 (heron)"),
        "stdout {text:?}\ncurl trace:\n{trace}"
    );

    assert!(text.contains("HeronOS 3.2 (heron)"), "{text}");
    assert!(text.contains("Password: "), "{text}");
    assert!(text.contains("uid=0(root) gid=0(root)"), "{text}");
    assert!(text.contains("signed off"), "{text}");
    assert_eq!(summary.principal.as_deref(), Some("admin"));
    assert_eq!(
        summary.username.as_deref(),
        Some("admin"),
        "USER came from NEW-ENVIRON"
    );
    let fp = &summary.fingerprint;
    assert!(
        fp.terminal_types
            .iter()
            .any(|t| t.eq_ignore_ascii_case("vt100")),
        "{fp:?}"
    );
    assert!(fp.environment.iter().any(|v| v.name == b"USER"), "{fp:?}");
    assert!(!fp.negotiation.is_empty());
    eprintln!("curl negotiation: {}", fp.negotiation_signature());
    let creds = credentials(&log.events());
    assert_eq!(creds.len(), 1);
    assert_eq!(password(&creds[0].0), "hunter2");
}
