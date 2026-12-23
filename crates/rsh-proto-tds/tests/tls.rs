//! Strict (TLS-first) mode with a hand-written client over rustls, strict requirement
//! violations, and TLS failures.

mod common;

use std::sync::Arc;

use common::*;
use rsh_base::{BoxFuture, BoxedIo, ConnInfo, TlsSummary, TlsUpgrader, UpgradeError};
use rsh_proto_tds::codec::prelogin::encrypt;
use rsh_proto_tds::codec::token::Token;
use rsh_proto_tds::{AnomalyKind, EndReason, StrictMode, TdsEventKind, TlsOutcome};

#[tokio::test]
async fn beta_accepts_tls_first_connections() {
    let tls = Arc::new(RustlsUpgrader::new(&["tds/8.0"]));
    let (s, log) = services();
    let (c, h) = spawn(beta(), s.with_tls(tls.clone()));
    let connector = client_tls(&tls.cert_der, &["tds/8.0"]);
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let stream = connector.connect(name, c.io).await.expect("TLS handshake");
    let mut c = Client::new(stream);
    // Pre-login inside TLS: beta's answer for "required" is 3, mode full (already TLS).
    let r = c.prelogin(encrypt::REQ).await;
    assert_eq!(r.payload[32], 0x03);
    let t = c
        .login(&login_as("beta_user", "beta-pass", ""))
        .await
        .tokens(0x7400_0004);
    assert!(t.iter().any(|t| matches!(t, Token::LoginAck { .. })));
    let t = c.batch("select @@version").await.tokens(0x7400_0004);
    assert!(t.iter().any(|t| matches!(t, Token::Row { .. })));
    c.close().await;
    let summary = h.await.unwrap().unwrap();
    assert_eq!(
        summary.tls.as_ref().and_then(|t| t.alpn.as_deref()),
        Some("tds/8.0")
    );
    let ev = kinds(&log);
    assert!(
        matches!(&ev[1], TdsEventKind::Tls(TlsOutcome::Upgraded { stage, .. }) if stage == "strict")
    );
}

/// TLS-first connections can have a TLS configuration of their own: here the client trusts
/// the strict certificate only.
#[tokio::test]
async fn strict_mode_has_its_own_upgrader() {
    let in_band = Arc::new(RustlsUpgrader::with_versions(&[], true));
    let strict = Arc::new(RustlsUpgrader::new(&["tds/8.0"]));
    let (s, _) = services();
    let services = s.with_tls(in_band).with_strict_tls(strict.clone());
    let (c, h) = spawn(beta(), services);
    let connector = client_tls(&strict.cert_der, &["tds/8.0"]);
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let stream = connector.connect(name, c.io).await.expect("TLS handshake");
    let mut c = Client::new(stream);
    c.prelogin(encrypt::REQ).await;
    c.close().await;
    let summary = h.await.unwrap().unwrap();
    assert_eq!(
        summary.tls.as_ref().map(|t| t.version.as_str()),
        Some("TLSv1_3")
    );
}

#[tokio::test]
async fn beta_still_accepts_plain_prelogin() {
    let (s, _) = services();
    let (mut c, h) = spawn(beta(), s.with_tls(Arc::new(RustlsUpgrader::new(&[]))));
    let r = logged_in(&mut c, "beta_user", "beta-pass").await;
    assert!(
        r.tokens(0x7400_0004)
            .iter()
            .any(|t| matches!(t, Token::LoginAck { .. }))
    );
    c.close().await;
    assert!(h.await.unwrap().unwrap().tls.is_none());
}

#[tokio::test]
async fn strict_requirement_refuses_plain_prelogin() {
    let mut p = persona("beta");
    p.tls.strict = StrictMode::Require;
    let (s, log) = services();
    let (mut c, h) = spawn(Arc::new(p), s.with_tls(Arc::new(RustlsUpgrader::new(&[]))));
    c.send(
        rsh_proto_tds::codec::packet::ptype::PRELOGIN,
        &prelogin_payload(encrypt::NOT_SUP, false),
    )
    .await;
    assert!(c.expect_closed().await);
    assert_eq!(h.await.unwrap().unwrap().end_reason, EndReason::PolicyClose);
    assert!(kinds(&log).iter().any(|k| matches!(
        k,
        TdsEventKind::Anomaly {
            kind: AnomalyKind::StrictTlsExpected,
            ..
        }
    )));
}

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
async fn failed_in_band_handshake_ends_the_connection() {
    let (s, log) = services();
    let (mut c, h) = spawn(alpha(), s.with_tls(Arc::new(FailingTls)));
    let r = c.prelogin(encrypt::ON).await;
    assert_eq!(r.payload[32], 0x01);
    let summary = h.await.unwrap().unwrap();
    assert_eq!(
        summary.end_reason,
        EndReason::TlsFailed {
            error: "handshake failure".into()
        }
    );
    assert!(
        kinds(&log)
            .iter()
            .any(|k| matches!(k, TdsEventKind::Tls(TlsOutcome::Failed { .. })))
    );
}

#[tokio::test(start_paused = true)]
async fn stalled_in_band_handshake_times_out() {
    let (s, _) = services();
    let (mut c, h) = spawn(alpha(), s.with_tls(Arc::new(RustlsUpgrader::new(&[]))));
    let _ = c.prelogin(encrypt::ON).await;
    // Never send a ClientHello.
    let summary = h.await.unwrap().unwrap();
    assert_eq!(
        summary.end_reason,
        EndReason::Timeout {
            state: "tls".into()
        }
    );
}
