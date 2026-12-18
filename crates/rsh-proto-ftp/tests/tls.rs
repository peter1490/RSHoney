//! Explicit and implicit TLS on the control and data connections, with a real rustls server
//! (throw-away certificate) and a rustls client.

mod common;

use std::sync::Arc;

use common::*;
use rsh_base::{BoxFuture, BoxedIo, ConnInfo, TlsSummary, TlsUpgrader, UpgradeError};
use rsh_proto_ftp::{
    AnomalyKind, DataOutcome, EndReason, FtpEventKind, TlsOutcome, serve_connection,
};
use tokio::io::AsyncWriteExt;

const KESTREL_FEAT_TLS: &str = "211-Kestrel extensions:\r\n EPRT\r\n EPSV\r\n MDTM\r\n PASV\r\n PBSZ\r\n PROT\r\n REST STREAM\r\n SIZE\r\n UTF8\r\n211 End\r\n";

struct FailingTls;

impl TlsUpgrader for FailingTls {
    fn upgrade<'a>(
        &'a self,
        _io: BoxedIo,
        _conn: &'a ConnInfo,
    ) -> BoxFuture<'a, Result<(BoxedIo, TlsSummary), UpgradeError>> {
        Box::pin(async { Err(UpgradeError("handshake failure".into())) })
    }
}

#[tokio::test]
async fn explicit_tls_control_and_protected_data() {
    let (svc, probes) = services("kestrel");
    let svc = svc.with_tls(Arc::new(RustlsTls::new()));
    let (mut c, task) = start(kestrel(), svc, loopback_conn(), env());
    c.reply().await;
    assert_eq!(c.cmd("PBSZ 0").await, "503 Kestrel: PBSZ needs TLS\r\n");
    assert_eq!(c.cmd("PROT P").await, "503 Kestrel: PBSZ first\r\n");
    assert_eq!(
        c.cmd("AUTH KERBEROS").await,
        "504 Kestrel: KERBEROS unknown\r\n"
    );
    assert_eq!(c.cmd("AUTH TLS").await, "234 Kestrel: starting TLS\r\n");
    let mut c = Client::new(tls_connect(c.into_inner()).await);
    assert_eq!(c.cmd("FEAT").await, KESTREL_FEAT_TLS);
    assert_eq!(
        c.cmd("AUTH TLS").await,
        "503 Kestrel: TLS is already on\r\n"
    );
    assert_eq!(c.cmd("PROT P").await, "503 Kestrel: PBSZ first\r\n");
    assert_eq!(c.cmd("PBSZ 0").await, "200 PBSZ=0\r\n");
    assert_eq!(c.cmd("PROT S").await, "536 Kestrel: level not offered\r\n");
    assert_eq!(c.cmd("PROT P").await, "200 Kestrel: data protected\r\n");
    login_alice(&mut c).await;
    let port = epsv_port(&c.cmd("EPSV").await);
    let data = data_connect(port).await;
    c.send(b"RETR notes.txt\r\n").await;
    let data = tls_connect(data).await;
    assert!(c.reply().await.starts_with("150 "));
    assert_eq!(read_all(data).await, b"line one\r\nline two\r\n");
    assert_eq!(c.reply().await, "226 Kestrel: sent 18 bytes\r\n");
    assert_eq!(c.cmd("QUIT").await, "221 Kestrel: see you\r\n");
    let summary = task.await.unwrap().unwrap();
    assert!(summary.tls.is_some());
    let kinds = probes.kinds();
    assert!(kinds.iter().any(|k| matches!(
        k,
        FtpEventKind::Tls(TlsOutcome::Upgraded { mechanism, discarded_bytes: 0, .. }) if mechanism == "TLS"
    )));
    assert!(kinds.iter().any(|k| matches!(
        k,
        FtpEventKind::DataConnection {
            outcome: DataOutcome::Established,
            tls: true,
            ..
        }
    )));
}

#[tokio::test]
async fn plaintext_pipelined_after_auth_is_discarded() {
    let (svc, probes) = services("kestrel");
    let svc = svc.with_tls(Arc::new(RustlsTls::new()));
    let (mut c, _task) = start(kestrel(), svc, loopback_conn(), env());
    c.reply().await;
    c.send(b"AUTH TLS\r\nUSER injected\r\n").await;
    assert_eq!(c.reply().await, "234 Kestrel: starting TLS\r\n");
    let mut c = Client::new(tls_connect(c.into_inner()).await);
    // The injected USER was dropped: PASS has no USER before it.
    assert_eq!(c.cmd("PASS x").await, "503 Kestrel: USER comes first\r\n");
    let kinds = probes.kinds();
    assert!(kinds.iter().any(|k| matches!(
        k,
        FtpEventKind::Anomaly {
            kind: AnomalyKind::AuthTlsInjection,
            ..
        }
    )));
    assert!(kinds.iter().any(|k| matches!(
        k,
        FtpEventKind::Tls(TlsOutcome::Upgraded {
            discarded_bytes: 15,
            ..
        })
    )));
}

#[tokio::test]
async fn data_tls_failure_and_required_protection() {
    let mut p = persona("kestrel");
    if let Some(t) = p.tls.as_mut() {
        t.require_private_data = true;
    }
    let (svc, probes) = services("kestrel");
    let svc = svc.with_tls(Arc::new(RustlsTls::new()));
    let (mut c, _task) = start(Arc::new(p), svc, loopback_conn(), env());
    c.reply().await;
    c.cmd("AUTH TLS").await;
    let mut c = Client::new(tls_connect(c.into_inner()).await);
    login_alice(&mut c).await;
    c.cmd("PASV").await;
    assert_eq!(
        c.cmd("LIST").await,
        "521 Kestrel: protect the data channel\r\n"
    );
    c.cmd("PBSZ 0").await;
    c.cmd("PROT P").await;
    let port = pasv_port(&c.cmd("PASV").await);
    let mut data = data_connect(port).await;
    c.send(b"LIST\r\n").await;
    // A plain-text client on a protected data channel: the handshake fails.
    data.write_all(b"this is not a client hello\r\n")
        .await
        .unwrap();
    assert_eq!(c.reply().await, "425 Kestrel: data TLS failed\r\n");
    assert!(probes.kinds().iter().any(|k| matches!(
        k,
        FtpEventKind::DataConnection {
            outcome: DataOutcome::Failed,
            tls: true,
            ..
        }
    )));
}

#[tokio::test]
async fn tls_required_before_login_except_anonymous() {
    let mut p = persona("kestrel");
    if let Some(t) = p.tls.as_mut() {
        t.require_before_login = true;
    }
    let p = Arc::new(p);
    let (svc, _probes) = services("kestrel");
    let svc = svc.with_tls(Arc::new(RustlsTls::new()));
    let (mut c, _task) = start(Arc::clone(&p), svc, loopback_conn(), env());
    c.reply().await;
    assert_eq!(c.cmd("USER alice").await, "530 Kestrel: TLS first\r\n");
    assert_eq!(
        c.cmd("PASS wonderland").await,
        "503 Kestrel: USER comes first\r\n"
    );
    assert_eq!(
        c.cmd("USER anonymous").await,
        "331 Kestrel: guest login, any password\r\n"
    );
    c.cmd("AUTH TLS").await;
    let mut c = Client::new(tls_connect(c.into_inner()).await);
    login_alice(&mut c).await;
}

#[tokio::test]
async fn auth_without_upgrader_and_failed_handshake() {
    let (svc, _p) = services("kestrel");
    let (mut c, _task) = start(kestrel(), svc, loopback_conn(), env());
    c.reply().await;
    assert_eq!(
        c.cmd("AUTH TLS").await,
        "431 Kestrel: TLS is not configured\r\n"
    );

    let (svc, probes) = services("kestrel");
    let svc = svc.with_tls(Arc::new(FailingTls));
    let (mut c, task) = start(kestrel(), svc, loopback_conn(), env());
    c.reply().await;
    assert_eq!(c.cmd("AUTH SSL").await, "234 Kestrel: starting SSL\r\n");
    let summary = task.await.unwrap().unwrap();
    assert!(matches!(summary.end_reason, EndReason::TlsFailed { .. }));
    assert!(
        probes
            .kinds()
            .iter()
            .any(|k| matches!(k, FtpEventKind::Tls(TlsOutcome::Failed { .. })))
    );
}

#[tokio::test]
async fn implicit_tls_starts_with_protected_data() {
    // The caller terminates TLS on the control connection; the engine still needs the
    // upgrader for protected data connections.
    let tls = Arc::new(RustlsTls::new());
    let (svc, probes) = services("kestrel");
    let svc = svc.with_tls(tls.clone());
    let (client, server) = tokio::io::duplex(1 << 16);
    let task = tokio::spawn(async move {
        let conn = loopback_conn();
        let (io, summary) = tls.upgrade(Box::new(server), &conn).await.unwrap();
        let conn = ConnInfo {
            tls: Some(summary),
            ..conn
        };
        serve_connection(io, conn, kestrel(), Arc::new(svc), env()).await
    });
    let mut c = Client::new(tls_connect(client).await);
    assert!(c.reply().await.starts_with("220 "));
    login_alice(&mut c).await;
    let port = pasv_port(&c.cmd("PASV").await);
    let data = data_connect(port).await;
    c.send(b"LIST\r\n").await;
    let data = tls_connect(data).await;
    assert!(c.reply().await.starts_with("150 "));
    assert!(!read_all(data).await.is_empty());
    assert_eq!(c.reply().await, "226 Kestrel: listing done\r\n");
    c.cmd("QUIT").await;
    let summary = task.await.unwrap().unwrap();
    assert!(summary.tls.is_some());
    assert!(matches!(
        probes.kinds().first(),
        Some(FtpEventKind::SessionStart { tls: true })
    ));
}
