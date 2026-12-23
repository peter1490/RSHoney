//! impacket's `mssqlclient.py` against the alpha persona. It sends TDS 7.1 and no MARS option,
//! and waits for ever if the server answers one it did not send.
//!
//! Uses the impacket image of the LDAP crate (`rsh-proto-ldap-impacket:1`, built from
//! `crates/rsh-proto-ldap/tests/docker`); skips cleanly without Docker or the image.

mod common;

use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use rsh_base::ConnInfo;
use rsh_proto_tds::{TdsSummary, serve_connection};
use tokio::net::TcpListener;

const IMAGE: &str = "rsh-proto-ldap-impacket:1";

fn image_present() -> bool {
    let ok = std::process::Command::new("docker")
        .args(["image", "inspect", IMAGE])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !ok {
        eprintln!("skipping: Docker or image {IMAGE} not available");
    }
    ok
}

/// Logs in as `sa` with `password` and runs one query.
async fn mssqlclient(password: &str) -> (String, TdsSummary) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("address").port();
    let (services, _log) = services();
    let services = services.with_tls(Arc::new(RustlsUpgrader::with_versions(&[], true)));
    let server = tokio::spawn(async move {
        let (stream, peer) = listener.accept().await.expect("accept");
        let mut conn = ConnInfo::for_test();
        conn.peer = peer;
        serve_connection(stream, conn, alpha(), Arc::new(services), env())
            .await
            .expect("persona valid")
    });

    let name = format!("rsh-proto-tds-impacket-{}-{port}", std::process::id());
    let mut cmd = tokio::process::Command::new("docker");
    cmd.args([
        "run", "--rm", "--name", &name, "--memory", "256m", "--ulimit", "core=1:1",
    ]);
    let host = if cfg!(target_os = "linux") {
        cmd.args(["--network", "host"]);
        "127.0.0.1"
    } else {
        "host.docker.internal"
    };
    cmd.args([IMAGE, "/usr/bin/mssqlclient.py"])
        .arg(format!("sa:{password}@{host}"))
        .args(["-port", &port.to_string(), "-db", "alphadb"])
        .args(["-command", "select @@version"])
        .stdin(Stdio::null())
        .kill_on_drop(true);
    let out = tokio::time::timeout(Duration::from_secs(60), cmd.output()).await;
    let _ = std::process::Command::new("docker")
        .args(["rm", "-f", &name])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let out = out
        .expect("mssqlclient.py did not finish")
        .expect("docker run");
    let client = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let summary = tokio::time::timeout(Duration::from_secs(30), server)
        .await
        .expect("engine did not finish")
        .expect("engine task");
    (client, summary)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn impacket_logs_in_and_queries() {
    if !image_present() {
        return;
    }
    let (client, summary) = mssqlclient("alpha-pass").await;
    assert!(
        client.contains("Illustrative Server 9.9 on ALPHA-HOST"),
        "{client}"
    );
    assert_eq!(summary.principal.as_deref(), Some("sa"), "{client}");
    assert_eq!(summary.tds_version, Some(0x7100_0001), "{client}");

    let (client, summary) = mssqlclient("wrong").await;
    assert!(client.contains("ERROR(ALPHA-DB)"), "{client}");
    assert_eq!(summary.principal, None, "{client}");
}
