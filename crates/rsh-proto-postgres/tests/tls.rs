//! In-band TLS (SSLRequest), direct TLS, early data handling and SCRAM channel binding over a
//! real rustls session with a throw-away certificate.

mod common;

use std::sync::Arc;

use common::*;
use rsh_base::{TlsUpgrader, UpgradeError};
use rsh_proto_postgres::{
    AnomalyKind, EndReason, PgEventKind, PgPersona, TlsOutcome, UnverifiableBinding,
};
use tokio::io::{AsyncReadExt, DuplexStream};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

fn server_name() -> rustls::pki_types::ServerName<'static> {
    rustls::pki_types::ServerName::try_from("db.example.test").unwrap()
}

/// Starts the engine with TLS, sends SSLRequest, expects `S`, and completes the handshake.
async fn tls_session(
    persona: PgPersona,
) -> (TlsStream<DuplexStream>, Harness, Arc<RustlsUpgrader>) {
    let up = rustls_upgrader();
    let mut opts = Opts::new(persona);
    opts.tls = Some(up.clone());
    let mut h = start(opts);
    send(&mut h.client, &ssl_request()).await;
    let mut one = [0u8; 1];
    h.client.read_exact(&mut one).await.unwrap();
    assert_eq!(&one, b"S");
    let (client, _) = tokio::io::duplex(1);
    let raw = std::mem::replace(&mut h.client, client);
    let tls = TlsConnector::from(client_tls_config())
        .connect(server_name(), raw)
        .await
        .expect("handshake");
    (tls, h, up)
}

async fn end(
    tls: TlsStream<DuplexStream>,
    h: Harness,
) -> (
    rsh_proto_postgres::PgSummary,
    Vec<rsh_proto_postgres::PgEvent>,
) {
    let Harness { task, log, .. } = h;
    finish_parts(tls, task, log).await
}

#[tokio::test]
async fn scram_plus_with_verified_binding() {
    let up = rustls_upgrader();
    let mut p = alpha();
    p.auth.scram.tls_server_end_point = Some(end_point_hash(&up.cert_der));
    let mut opts = Opts::new(p);
    opts.tls = Some(up.clone());
    let mut h = start(opts);
    send(&mut h.client, &ssl_request()).await;
    let mut one = [0u8; 1];
    h.client.read_exact(&mut one).await.unwrap();
    let (dummy, _) = tokio::io::duplex(1);
    let raw = std::mem::replace(&mut h.client, dummy);
    let mut tls = TlsConnector::from(client_tls_config())
        .connect(server_name(), raw)
        .await
        .unwrap();
    let binding = hex::decode(end_point_hash(&up.cert_der)).unwrap();
    let c = ScramClient::plus("admin", "s3cret", binding.clone());
    let (_, msgs, v) = scram_login_on(
        &mut tls,
        &c,
        "appdb",
        &["SCRAM-SHA-256-PLUS", "SCRAM-SHA-256"],
    )
    .await;
    assert_eq!(
        String::from_utf8_lossy(&msgs[0].body[4..]),
        format!("v={v}")
    );
    assert_eq!(msgs.last().unwrap().tag, b'Z');
    let (s, ev) = end(tls, h).await;
    assert_eq!(s.authenticated_as.as_deref(), Some("admin"));
    let tls_summary = s.tls.expect("tls summary");
    assert_eq!(tls_summary.alpn.as_deref(), Some("postgresql"));
    assert!(ev.iter().any(|e| matches!(
        &e.kind,
        PgEventKind::SaslNegotiation { chosen, binding_data: Some(d), .. }
            if chosen == "SCRAM-SHA-256-PLUS" && *d == binding
    )));
    assert!(ev.iter().any(|e| matches!(
        &e.kind,
        PgEventKind::TlsUpgrade {
            outcome: TlsOutcome::Upgraded { .. }
        }
    )));
}

#[tokio::test]
async fn scram_plus_with_wrong_binding_is_refused() {
    let mut p = alpha();
    p.auth.scram.tls_server_end_point = Some("00".repeat(32));
    let (mut tls, h, up) = tls_session(p).await;
    let c = ScramClient::plus(
        "admin",
        "s3cret",
        hex::decode(end_point_hash(&up.cert_der)).unwrap(),
    );
    let (_, msgs, _) = scram_login_on(
        &mut tls,
        &c,
        "appdb",
        &["SCRAM-SHA-256-PLUS", "SCRAM-SHA-256"],
    )
    .await;
    assert_eq!(msgs[0].tag, b'E');
    let (_, ev) = end(tls, h).await;
    assert!(ev.iter().any(|e| matches!(
        e.kind,
        PgEventKind::Anomaly {
            kind: AnomalyKind::ScramViolation { .. }
        }
    )));
}

#[tokio::test]
async fn unverifiable_binding_policy() {
    // No end-point hash configured: alpha accepts, a variant with `reject` refuses.
    let (mut tls, h, _) = tls_session(alpha()).await;
    let c = ScramClient::plus("admin", "s3cret", vec![1, 2, 3]);
    let (_, msgs, _) = scram_login_on(
        &mut tls,
        &c,
        "appdb",
        &["SCRAM-SHA-256-PLUS", "SCRAM-SHA-256"],
    )
    .await;
    assert_eq!(msgs.last().unwrap().tag, b'Z');
    end(tls, h).await;

    let mut p = alpha();
    p.auth.scram.unverifiable_binding = UnverifiableBinding::Reject;
    let (mut tls, h, _) = tls_session(p).await;
    let (_, msgs, _) = scram_login_on(
        &mut tls,
        &c,
        "appdb",
        &["SCRAM-SHA-256-PLUS", "SCRAM-SHA-256"],
    )
    .await;
    assert_eq!(msgs[0].tag, b'E');
    end(tls, h).await;
}

#[tokio::test]
async fn downgrade_flag_is_refused_when_plus_was_offered() {
    let (mut tls, h, _) = tls_session(alpha()).await;
    let mut c = ScramClient::new("admin", "s3cret");
    c.gs2 = "y,,".into();
    send(
        &mut tls,
        &startup(&[("user", "admin"), ("database", "appdb")]),
    )
    .await;
    let _ = read_msg(&mut tls).await.unwrap();
    send(&mut tls, &c.initial()).await;
    let m = read_msg(&mut tls).await.unwrap();
    assert_eq!(
        m.field(b'M').as_deref(),
        Some("example: channel binding negotiation")
    );
    end(tls, h).await;
}

#[tokio::test]
async fn plain_scram_over_tls_and_tls_only_rule() {
    let (mut tls, h, _) = tls_session(alpha()).await;
    let c = ScramClient::new("admin", "s3cret");
    let (_, msgs, _) = scram_login_on(
        &mut tls,
        &c,
        "appdb",
        &["SCRAM-SHA-256-PLUS", "SCRAM-SHA-256"],
    )
    .await;
    assert_eq!(msgs.last().unwrap().tag, b'Z');
    end(tls, h).await;

    // The plain-only reject rule does not apply over TLS: tlsonly falls through to SCRAM.
    let (mut tls, h, _) = tls_session(alpha()).await;
    let c = ScramClient::new("tlsonly", "x");
    let (_, msgs, _) = scram_login_on(
        &mut tls,
        &c,
        "appdb",
        &["SCRAM-SHA-256-PLUS", "SCRAM-SHA-256"],
    )
    .await;
    assert_eq!(msgs.last().unwrap().tag, b'Z');
    end(tls, h).await;
}

#[tokio::test]
async fn repeated_ssl_request_inside_tls() {
    let (mut tls, h, _) = tls_session(alpha()).await;
    send(&mut tls, &ssl_request()).await;
    let m = read_msg(&mut tls).await.unwrap();
    assert_eq!(
        m.field(b'M').as_deref(),
        Some("example: protocol 1234.5679 not offered (3.0 to 3.0)")
    );
    end(tls, h).await;
}

#[tokio::test]
async fn early_data_rejected() {
    let up = rustls_upgrader();
    let mut opts = Opts::new(alpha());
    opts.tls = Some(up);
    let mut h = start(opts);
    let mut b = ssl_request();
    b.extend(startup(&[("user", "admin")]));
    send(&mut h.client, &b).await;
    let bytes = until_close(&mut h.client).await;
    assert_eq!(bytes[0], b'S');
    assert_eq!(bytes[1], b'E');
    let (s, ev) = finish(h).await;
    assert!(matches!(s.end_reason, EndReason::FatalError { .. }));
    assert!(ev.iter().any(|e| matches!(
        e.kind,
        PgEventKind::Anomaly {
            kind: AnomalyKind::EarlyDataAfterEncryptionRequest { bytes: 20 }
        }
    )));
}

#[tokio::test]
async fn early_data_discarded_then_tls() {
    let up = rustls_upgrader();
    let mut p = alpha();
    p.tls.early_data = serde_yaml_ng::from_str("{ action: discard }").unwrap();
    let mut opts = Opts::new(p);
    opts.tls = Some(up);
    let mut h = start(opts);
    let mut b = ssl_request();
    b.extend_from_slice(b"junk");
    send(&mut h.client, &b).await;
    let mut one = [0u8; 1];
    h.client.read_exact(&mut one).await.unwrap();
    assert_eq!(&one, b"S");
    let (dummy, _) = tokio::io::duplex(1);
    let raw = std::mem::replace(&mut h.client, dummy);
    let mut tls = TlsConnector::from(client_tls_config())
        .connect(server_name(), raw)
        .await
        .unwrap();
    send(
        &mut tls,
        &startup(&[("user", "clearuser"), ("database", "appdb")]),
    )
    .await;
    let m = read_msg(&mut tls).await.unwrap();
    assert_eq!(m.auth_code(), Some(3));
    send(&mut tls, &password("clearpw")).await;
    assert_eq!(until_ready(&mut tls).await.last().unwrap().tag, b'Z');
    end(tls, h).await;
}

#[tokio::test]
async fn early_data_carried_into_the_handshake() {
    // Carried bytes reach the TLS layer: junk there makes the handshake fail, which is
    // recorded.
    let up = rustls_upgrader();
    let mut p = alpha();
    p.tls.early_data = serde_yaml_ng::from_str("{ action: carry }").unwrap();
    let mut opts = Opts::new(p);
    opts.tls = Some(up);
    let mut h = start(opts);
    let mut b = ssl_request();
    b.extend_from_slice(b"not a client hello at all");
    send(&mut h.client, &b).await;
    let _ = until_close(&mut h.client).await;
    let (s, ev) = finish(h).await;
    assert!(matches!(s.end_reason, EndReason::TlsFailed { .. }));
    assert!(ev.iter().any(|e| matches!(
        &e.kind,
        PgEventKind::TlsUpgrade {
            outcome: TlsOutcome::Failed { .. }
        }
    )));
}

#[tokio::test]
async fn direct_tls_with_alpn() {
    let up = rustls_upgrader();
    let mut p = alpha();
    p.tls.direct = true;
    p.tls.direct_alpn = Some("postgresql".into());
    let mut opts = Opts::new(p);
    opts.tls = Some(up);
    let h = start(opts);
    let Harness {
        client, task, log, ..
    } = h;
    let mut tls = TlsConnector::from(client_tls_config())
        .connect(server_name(), client)
        .await
        .unwrap();
    send(
        &mut tls,
        &startup(&[("user", "clearuser"), ("database", "appdb")]),
    )
    .await;
    let m = read_msg(&mut tls).await.unwrap();
    assert_eq!(m.auth_code(), Some(3));
    send(&mut tls, &password("clearpw")).await;
    until_ready(&mut tls).await;
    let (s, ev) = finish_parts(tls, task, log).await;
    assert!(s.tls.is_some());
    assert!(ev.iter().any(|e| matches!(
        &e.kind,
        PgEventKind::EncryptionRequest {
            request: rsh_proto_postgres::EncryptionRequest::DirectTls,
            ..
        }
    )));
}

/// An upgrader that always fails.
struct Broken;

impl TlsUpgrader for Broken {
    fn upgrade<'a>(
        &'a self,
        _io: rsh_base::BoxedIo,
        _conn: &'a rsh_base::ConnInfo,
    ) -> rsh_base::BoxFuture<'a, Result<(rsh_base::BoxedIo, rsh_base::TlsSummary), UpgradeError>>
    {
        Box::pin(async { Err(UpgradeError("no certificate".into())) })
    }
}

#[tokio::test]
async fn failed_upgrade_is_recorded() {
    let mut opts = Opts::new(alpha());
    opts.tls = Some(Arc::new(Broken));
    let mut h = start(opts);
    send(&mut h.client, &ssl_request()).await;
    let bytes = until_close(&mut h.client).await;
    assert_eq!(bytes, b"S");
    let (s, _) = finish(h).await;
    assert_eq!(
        s.end_reason,
        EndReason::TlsFailed {
            error: "no certificate".into()
        }
    );
}
