//! Interoperability with real clients over loopback TCP: `curl` (plain FTP, explicit FTPS with
//! `--ssl-reqd`, implicit `ftps://`, uploads) and the `suppaftp` crate. The curl tests skip
//! cleanly when curl or its FTP support is missing.

mod common;

use std::net::SocketAddr;
use std::sync::Arc;

use common::*;
use rsh_base::{ConnInfo, TlsUpgrader};
use rsh_proto_ftp::{FtpEventKind, serve_connection};
use suppaftp::tokio::AsyncFtpStream;
use suppaftp::types::FileType;
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;

/// Runs curl with fixed, test-controlled arguments. `None` when curl is unavailable or lacks
/// the protocol.
async fn curl(protocol: &str, args: &[&str]) -> Option<std::process::Output> {
    let version = match tokio::process::Command::new("curl")
        .arg("-V")
        .output()
        .await
    {
        Ok(v) => v,
        Err(_) => {
            eprintln!("skipping: curl not found");
            return None;
        }
    };
    let protocols = String::from_utf8_lossy(&version.stdout).to_string();
    let supported = protocols
        .lines()
        .find(|l| l.starts_with("Protocols:"))
        .is_some_and(|l| l.split_whitespace().any(|p| p == protocol));
    if !supported {
        eprintln!("skipping: curl lacks {protocol}");
        return None;
    }
    let out = tokio::process::Command::new("curl")
        .args(["-sS", "--max-time", "30"])
        .args(args)
        .output()
        .await
        .expect("curl runs");
    Some(out)
}

fn ok_stdout(out: &std::process::Output) -> Vec<u8> {
    assert!(
        out.status.success(),
        "curl failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout.clone()
}

async fn kestrel_server() -> (SocketAddr, Probes) {
    let (svc, probes) = services("kestrel");
    let svc = svc.with_tls(Arc::new(RustlsTls::new()));
    let (addr, _task) = serve_tcp(kestrel(), svc).await;
    (addr, probes)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn curl_anonymous_download_and_listing() {
    let (addr, probes) = kestrel_server().await;
    let url = format!("ftp://127.0.0.1:{}/pub/readme.txt", addr.port());
    let Some(out) = curl("ftp", &[&url]).await else {
        return;
    };
    assert_eq!(ok_stdout(&out), b"Kestrel public area.\nNothing to see.\n");

    let url = format!("ftp://127.0.0.1:{}/pub/", addr.port());
    let out = curl("ftp", &["--list-only", &url]).await.unwrap();
    assert_eq!(
        String::from_utf8(ok_stdout(&out)).unwrap(),
        // curl lists in TYPE A and turns CRLF into LF on output.
        "archive-2023.tar.gz\nbig.iso\nfirmware.bin\nlatest\nreadme.txt\n"
    );
    let url = format!("ftp://127.0.0.1:{}/pub/", addr.port());
    let out = curl("ftp", &[&url]).await.unwrap();
    let listing = String::from_utf8(ok_stdout(&out)).unwrap();
    assert!(listing.contains(" latest -> firmware.bin\n"), "{listing}");
    assert!(probes.kinds().iter().any(|k| matches!(
        k,
        FtpEventKind::Credential { credential, .. } if credential.username.as_deref() == Some("anonymous")
    )));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn curl_upload_as_user() {
    let (addr, probes) = kestrel_server().await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("payload.bin");
    let payload: Vec<u8> = (0..50_000u32).map(|i| (i * 7 % 256) as u8).collect();
    std::fs::write(&path, &payload).unwrap();
    let url = format!(
        "ftp://alice:wonderland@127.0.0.1:{}/upload.bin",
        addr.port()
    );
    let Some(out) = curl("ftp", &["-T", path.to_str().unwrap(), &url]).await else {
        return;
    };
    ok_stdout(&out);
    let ups = probes.sink.uploads();
    assert_eq!(ups.len(), 1);
    assert_eq!(ups[0].data, payload);
    assert_eq!(ups[0].info.path, "/home/alice/upload.bin");
    // And it can be fetched back.
    let out = curl("ftp", &[&url]).await.unwrap();
    assert_eq!(ok_stdout(&out), payload);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn curl_explicit_ftps() {
    let (addr, probes) = kestrel_server().await;
    let url = format!("ftp://alice:wonderland@127.0.0.1:{}/notes.txt", addr.port());
    let Some(out) = curl("ftp", &["--ssl-reqd", "-k", &url]).await else {
        return;
    };
    assert_eq!(ok_stdout(&out), b"line one\nline two\n");
    let kinds = probes.kinds();
    assert!(kinds.iter().any(|k| matches!(k, FtpEventKind::Tls(_))));
    assert!(
        kinds
            .iter()
            .any(|k| matches!(k, FtpEventKind::DataConnection { tls: true, .. }))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn curl_implicit_ftps() {
    let (svc, _probes) = services("kestrel");
    let tls = Arc::new(RustlsTls::new());
    let svc = Arc::new(svc.with_tls(tls.clone()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((s, peer)) = listener.accept().await {
            let conn = ConnInfo {
                peer,
                local: addr,
                ..ConnInfo::for_test()
            };
            let tls = tls.clone();
            let svc = svc.clone();
            tokio::spawn(async move {
                let Ok((io, summary)) = tls.upgrade(Box::new(s), &conn).await else {
                    return;
                };
                let conn = ConnInfo {
                    tls: Some(summary),
                    ..conn
                };
                let env = Arc::new(rsh_base::SystemEnv::new());
                let _ = serve_connection(io, conn, kestrel(), svc, env).await;
            });
        }
    });
    let url = format!(
        "ftps://alice:wonderland@127.0.0.1:{}/notes.txt",
        addr.port()
    );
    let Some(out) = curl("ftps", &["-k", &url]).await else {
        return;
    };
    assert_eq!(ok_stdout(&out), b"line one\nline two\n");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn suppaftp_session() {
    let (addr, probes) = kestrel_server().await;
    let mut ftp = AsyncFtpStream::connect(addr).await.expect("connect");
    assert!(
        ftp.get_welcome_msg()
            .unwrap_or_default()
            .contains("Kestrel FTPd 2.4")
    );
    assert!(ftp.login("alice", "nope").await.is_err());
    ftp.login("alice", "wonderland").await.expect("login");
    assert_eq!(ftp.pwd().await.unwrap(), "/");
    let list = ftp.list(None).await.unwrap();
    assert_eq!(list.len(), 3, "{list:?}");
    assert!(list[1].ends_with(" notes.txt"));
    ftp.transfer_type(FileType::Binary).await.unwrap();
    let payload: Vec<u8> = (0..12_345u32).map(|i| (i % 253) as u8).collect();
    let sent = ftp
        .put_file("blob.bin", &mut payload.as_slice())
        .await
        .unwrap();
    assert_eq!(sent, payload.len() as u64);
    assert_eq!(ftp.size("blob.bin").await.unwrap(), payload.len());
    let mut stream = ftp.retr_as_stream("blob.bin").await.unwrap();
    let mut back = Vec::new();
    stream.read_to_end(&mut back).await.unwrap();
    stream.finish().await.unwrap();
    assert_eq!(back, payload);
    let when = ftp.mdtm("notes.txt").await.unwrap();
    assert_eq!(when.to_string(), "2025-11-20T10:15:00");
    ftp.mkdir("made").await.unwrap();
    ftp.cwd("made").await.unwrap();
    assert_eq!(ftp.pwd().await.unwrap(), "/made");
    ftp.cdup().await.unwrap();
    ftp.rename("blob.bin", "made/blob2.bin").await.unwrap();
    assert_eq!(
        ftp.nlst(Some("made")).await.unwrap(),
        vec!["made/blob2.bin".to_owned()]
    );
    ftp.rm("made/blob2.bin").await.unwrap();
    ftp.rmdir("made").await.unwrap();
    ftp.quit().await.unwrap();
    let ups = probes.sink.uploads();
    assert_eq!(ups.len(), 1);
    assert_eq!(ups[0].data, payload);
}
