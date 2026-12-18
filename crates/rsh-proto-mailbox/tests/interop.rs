//! Interoperability over real TCP sockets on port 0: the async-imap client library, and the
//! `curl` command-line client for `imap://` and `pop3://` when it is installed (skipped
//! otherwise). No paused time here: real clients, real sockets.

mod common;

use std::net::SocketAddr;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use futures::StreamExt as _;
use rsh_base::ConnInfo;
use rsh_proto_mailbox::{EndReason, MailboxSummary};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

const LIMIT: Duration = Duration::from_secs(30);

/// Accepts `n` connections and serves each one with the given engine.
async fn serve(n: usize, rig: &Rig, imap: bool) -> (SocketAddr, JoinHandle<Vec<MailboxSummary>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind port 0");
    let addr = listener.local_addr().expect("local addr");
    let services = Arc::new(rig.services(Some(Arc::new(PassThroughTls))));
    let task = tokio::spawn(async move {
        let mut out = Vec::new();
        for _ in 0..n {
            let (sock, peer) = listener.accept().await.expect("accept");
            let mut conn = ConnInfo::for_test();
            conn.peer = peer;
            conn.local = addr;
            let h = services.clone();
            let s = if imap {
                rsh_proto_mailbox::imap::serve_connection(sock, conn, Arc::new(imap_a()), h, env())
                    .await
            } else {
                rsh_proto_mailbox::pop3::serve_connection(sock, conn, Arc::new(pop3_a()), h, env())
                    .await
            };
            out.push(s.expect("valid persona"));
        }
        out
    });
    (addr, task)
}

#[tokio::test]
async fn async_imap_client_browses_the_mailbox() {
    let rig = Rig::new();
    let (addr, server) = serve(1, &rig, true).await;
    tokio::time::timeout(LIMIT, async {
        let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let mut client = async_imap::Client::new(tcp);
        client
            .read_response()
            .await
            .expect("greeting")
            .expect("greeting present");
        let mut session = client
            .login("alice", "s3cret")
            .await
            .map_err(|(e, _)| e)
            .expect("login");

        let caps = session.capabilities().await.expect("capabilities");
        assert!(caps.has_str("IMAP4rev1") && caps.has_str("UIDPLUS"));

        let names: Vec<String> = session
            .list(Some(""), Some("*"))
            .await
            .expect("list")
            .map(|n| n.expect("name").name().to_owned())
            .collect()
            .await;
        assert!(
            names.contains(&"INBOX".to_owned()) && names.contains(&"Archive/2025".to_owned()),
            "{names:?}"
        );

        let mb = session.select("INBOX").await.expect("select");
        assert_eq!(mb.exists, 4);
        assert_eq!(mb.uid_validity, Some(1_714_000_001));
        assert_eq!(mb.uid_next, Some(6));

        let fetched: Vec<_> = session
            .fetch(
                "1:*",
                "(UID FLAGS RFC822.SIZE ENVELOPE BODYSTRUCTURE BODY.PEEK[])",
            )
            .await
            .expect("fetch")
            .collect::<Vec<_>>()
            .await;
        assert_eq!(fetched.len(), 4);
        let mut subjects = Vec::new();
        for f in fetched {
            let f = f.expect("fetch item");
            assert!(f.uid.is_some() && f.bodystructure().is_some());
            let body = f.body().expect("body");
            assert_eq!(Some(body.len() as u32), f.size);
            let env = f.envelope().expect("envelope");
            subjects.push(
                String::from_utf8_lossy(env.subject.as_deref().unwrap_or_default()).into_owned(),
            );
        }
        assert_eq!(subjects[0], "VPN maintenance window");
        assert_eq!(subjects[2], "Q1 figures (confidential)");

        let hits = session.uid_search("BODY password").await.expect("search");
        let mut hits: Vec<u32> = hits.into_iter().collect();
        hits.sort_unstable();
        assert_eq!(hits, vec![4, 5]);

        session
            .append(
                "Drafts",
                Some("(\\Draft)"),
                None,
                "Subject: draft\r\n\r\nbody\r\n",
            )
            .await
            .expect("append");
        let _: Vec<_> = session
            .store("1", "+FLAGS (\\Flagged)")
            .await
            .expect("store")
            .collect()
            .await;
        session.logout().await.expect("logout");
    })
    .await
    .expect("async-imap session finished in time");
    let s = server.await.expect("server task");
    assert_eq!(s[0].end_reason, EndReason::Logout);
    assert_eq!(s[0].authenticated_as.as_deref(), Some("alice"));
    assert_eq!(s[0].appended, 1);
}

/// Whether `curl` is installed and speaks the protocol.
fn curl_supports(proto: &str) -> bool {
    match Command::new("curl").arg("--version").output() {
        Ok(o) if o.status.success() => {
            let v = String::from_utf8_lossy(&o.stdout).into_owned();
            v.lines()
                .find(|l| l.starts_with("Protocols:"))
                .is_some_and(|l| l.split_whitespace().any(|p| p == proto))
        }
        _ => false,
    }
}

async fn curl(args: Vec<String>) -> (bool, String, String) {
    tokio::task::spawn_blocking(move || {
        let o = Command::new("curl")
            .args([
                "--silent",
                "--show-error",
                "--max-time",
                "20",
                "--noproxy",
                "*",
            ])
            .args(&args)
            .env_remove("ALL_PROXY")
            .env_remove("all_proxy")
            .output()
            .expect("run curl");
        (
            o.status.success(),
            String::from_utf8_lossy(&o.stdout).into_owned(),
            String::from_utf8_lossy(&o.stderr).into_owned(),
        )
    })
    .await
    .expect("curl task")
}

#[tokio::test]
async fn curl_imap_lists_and_fetches() {
    if !curl_supports("imap") {
        eprintln!("skipping: curl with imap support is not installed");
        return;
    }
    let rig = Rig::new();
    let (addr, server) = serve(2, &rig, true).await;
    let (ok, out, err) = curl(vec![
        format!("imap://{addr}/"),
        "--user".into(),
        "alice:s3cret".into(),
    ])
    .await;
    assert!(ok, "curl failed: {err}");
    assert!(
        out.contains("INBOX") && out.contains("Archive/2025"),
        "{out}"
    );
    let (ok, out, err) = curl(vec![
        format!("imap://{addr}/INBOX;UID=1"),
        "--user".into(),
        "alice:s3cret".into(),
    ])
    .await;
    assert!(ok, "curl failed: {err}");
    assert!(out.contains("Subject: VPN maintenance window"), "{out}");
    assert!(out.contains("\n.Lines starting with a dot"), "{out}");
    let s = tokio::time::timeout(LIMIT, server)
        .await
        .expect("server done")
        .expect("server task");
    assert!(
        s.iter()
            .all(|s| s.authenticated_as.as_deref() == Some("alice"))
    );
    let mechs: Vec<String> = credentials(&rig)
        .into_iter()
        .map(|(c, _)| c.mechanism)
        .collect();
    eprintln!("curl imap mechanisms: {mechs:?}");
    assert_eq!(mechs.len(), 2);
}

#[tokio::test]
async fn curl_pop3_lists_and_retrieves() {
    if !curl_supports("pop3") {
        eprintln!("skipping: curl with pop3 support is not installed");
        return;
    }
    let rig = Rig::new();
    let (addr, server) = serve(2, &rig, false).await;
    let (ok, out, err) = curl(vec![
        format!("pop3://{addr}/"),
        "--user".into(),
        "alice:s3cret".into(),
    ])
    .await;
    assert!(ok, "curl failed: {err}");
    assert_eq!(out.replace("\r\n", "\n"), "1 418\n2 665\n3 758\n4 564\n");
    let (ok, out, err) = curl(vec![
        format!("pop3://{addr}/1"),
        "--user".into(),
        "alice:s3cret".into(),
    ])
    .await;
    assert!(ok, "curl failed: {err}");
    // curl undoes the dot-stuffing.
    assert!(out.contains("\r\n.Lines starting with a dot"), "{out}");
    assert!(!out.contains("..Lines"), "{out}");
    let s = tokio::time::timeout(LIMIT, server)
        .await
        .expect("server done")
        .expect("server task");
    assert!(
        s.iter()
            .all(|s| s.authenticated_as.as_deref() == Some("alice"))
    );
    let mechs: Vec<String> = credentials(&rig)
        .into_iter()
        .map(|(c, _)| c.mechanism)
        .collect();
    eprintln!("curl pop3 mechanisms: {mechs:?}");
    assert_eq!(mechs.len(), 2);
}
