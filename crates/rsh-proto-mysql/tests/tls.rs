//! In-band TLS upgrade (rustls with a throw-away certificate), clear-text paths over TLS and
//! early data after the SSL request.

mod common;

use std::time::Duration;

use common::*;
use rsh_base::CapturedSecret;
use rsh_proto_mysql::{AnomalyKind, EarlyData, EndReason, MyEventKind, MyPersona, PasswordPath};
use tokio::io::AsyncWriteExt;

const CAPS: u32 = cap::BASE | cap::DEPRECATE_EOF;

/// Reads the greeting, sends the SSL request (with `extra` bytes in the same write), upgrades
/// and returns the TLS raw client and the greeting.
async fn upgrade(
    h: Harness,
    extra: &[u8],
) -> (
    Raw<tokio_rustls::client::TlsStream<tokio::io::DuplexStream>>,
    Greeting,
    tokio::task::JoinHandle<Result<rsh_proto_mysql::MySummary, rsh_proto_mysql::MyError>>,
    rsh_proto_mysql::EventLog,
) {
    let Harness {
        client, task, log, ..
    } = h;
    let mut raw = Raw::new(client);
    let (_, g) = raw.read().await.unwrap();
    let g = parse_greeting(&g);
    assert_ne!(g.caps & cap::SSL, 0, "ssl offered");
    let req = ssl_request(CAPS);
    let mut pkt = (req.len() as u32).to_le_bytes()[..3].to_vec();
    pkt.push(1);
    pkt.extend_from_slice(&req);
    pkt.extend_from_slice(extra);
    raw.s.write_all(&pkt).await.unwrap();
    let tls = client_tls(raw.s).await;
    let mut raw = Raw::new(tls);
    raw.seq = 2;
    (raw, g, task, log)
}

fn tls_opts(p: MyPersona) -> Opts {
    let mut o = Opts::new(p);
    o.tls = Some(rustls_upgrader());
    o
}

#[tokio::test]
async fn clear_password_over_tls() {
    let h = start(tls_opts(alpha()));
    let (mut raw, g, task, log) = upgrade(h, &[]).await;
    let last = answer_auth(
        &mut raw,
        CAPS | cap::SSL,
        &g,
        "clearuser",
        "clearpw",
        None,
        true,
    )
    .await;
    assert_eq!(last[0], 0, "{last:?}");
    let r = raw.query1(CAPS, "SELECT 1").await;
    assert_eq!(r.text_rows(), vec![vec![Some("1".to_owned())]]);
    let (s, ev) = finish_parts(raw.s, task, log).await;
    assert!(s.tls.is_some());
    assert_eq!(s.authenticated_as.as_deref(), Some("clearuser"));
    assert!(
        ev.iter()
            .any(|e| matches!(&e.kind, MyEventKind::TlsUpgrade { .. }))
    );
    assert!(ev.iter().any(|e| matches!(
        &e.kind,
        MyEventKind::Credential {
            path: Some(PasswordPath::Tls),
            ..
        }
    )));
}

#[tokio::test]
async fn caching_sha2_full_auth_over_tls_takes_clear_text() {
    let h = start(tls_opts(beta()));
    let (mut raw, g, task, log) = upgrade(h, &[]).await;
    let last = answer_auth(
        &mut raw,
        CAPS | cap::SSL,
        &g,
        "modern",
        "m0dern",
        None,
        true,
    )
    .await;
    assert_eq!(last[0], 0, "{last:?}");
    let (s, ev) = finish_parts(raw.s, task, log).await;
    assert_eq!(s.authenticated_as.as_deref(), Some("modern"));
    let clear = ev.iter().find_map(|e| match &e.kind {
        MyEventKind::Credential {
            credential,
            path: Some(PasswordPath::Tls),
            ..
        } => Some(credential.secret.clone()),
        _ => None,
    });
    assert_eq!(
        clear,
        Some(CapturedSecret::Plaintext {
            password: "m0dern".into()
        })
    );
    // No public key exchange over TLS.
    assert!(
        !ev.iter()
            .any(|e| matches!(&e.kind, MyEventKind::PublicKeyRequest { .. }))
    );
}

#[tokio::test]
async fn sha256_password_over_tls() {
    let h = start(tls_opts(alpha()));
    let (mut raw, g, task, log) = upgrade(h, &[]).await;
    let last = answer_auth(
        &mut raw,
        CAPS | cap::SSL,
        &g,
        "shauser",
        "sha-pw",
        None,
        true,
    )
    .await;
    assert_eq!(last[0], 0, "{last:?}");
    let (s, _) = finish_parts(raw.s, task, log).await;
    assert_eq!(s.authenticated_as.as_deref(), Some("shauser"));
}

#[tokio::test]
async fn early_plain_bytes_are_rejected_by_alpha() {
    let h = start(tls_opts(alpha()));
    let Harness {
        client, task, log, ..
    } = h;
    let mut raw = Raw::new(client);
    raw.read().await.unwrap();
    let req = ssl_request(CAPS);
    let mut pkt = (req.len() as u32).to_le_bytes()[..3].to_vec();
    pkt.push(1);
    pkt.extend_from_slice(&req);
    pkt.extend_from_slice(b"\x09\x00\x00\x02\x03SELECT 1");
    raw.s.write_all(&pkt).await.unwrap();
    let rest = raw.until_close(Duration::from_secs(5)).await;
    assert!(
        rest.is_empty(),
        "nothing in clear text after the request: {rest:?}"
    );
    let (s, ev) = finish_parts(raw.s, task, log).await;
    assert!(matches!(s.end_reason, EndReason::TlsFailed { .. }));
    assert!(ev.iter().any(|e| matches!(
        &e.kind,
        MyEventKind::Anomaly {
            kind: AnomalyKind::EarlyDataAfterSslRequest { bytes: 13 }
        }
    )));
}

#[tokio::test]
async fn early_plain_bytes_are_discarded_by_beta() {
    let h = start(tls_opts(beta()));
    let Harness {
        client, task, log, ..
    } = h;
    let mut raw = Raw::new(client);
    let (_, g) = raw.read().await.unwrap();
    let g = parse_greeting(&g);
    let req = ssl_request(CAPS);
    let mut pkt = (req.len() as u32).to_le_bytes()[..3].to_vec();
    pkt.push(1);
    pkt.extend_from_slice(&req);
    pkt.extend_from_slice(b"junk");
    raw.s.write_all(&pkt).await.unwrap();
    // Let the engine read and drop the junk before the TLS handshake starts.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let tls = client_tls(raw.s).await;
    let mut raw = Raw::new(tls);
    raw.seq = 2;
    let last = answer_auth(
        &mut raw,
        CAPS | cap::SSL,
        &g,
        "legacy",
        "oldpass",
        None,
        true,
    )
    .await;
    assert_eq!(last[0], 0);
    let (_, ev) = finish_parts(raw.s, task, log).await;
    assert!(ev.iter().any(|e| matches!(
        &e.kind,
        MyEventKind::Anomaly {
            kind: AnomalyKind::EarlyDataAfterSslRequest { bytes: 4 }
        }
    )));
}

#[tokio::test]
async fn early_bytes_with_reject_error_are_answered_in_clear() {
    let mut p = alpha();
    p.tls.early_data = EarlyData::Reject {
        error: Some("handshake_error".into()),
    };
    let h = start(tls_opts(p));
    let Harness {
        client, task, log, ..
    } = h;
    let mut raw = Raw::new(client);
    raw.read().await.unwrap();
    let req = ssl_request(CAPS);
    let mut pkt = (req.len() as u32).to_le_bytes()[..3].to_vec();
    pkt.push(1);
    pkt.extend_from_slice(&req);
    pkt.push(b'Z');
    raw.s.write_all(&pkt).await.unwrap();
    let (seq, e) = raw.read().await.unwrap();
    assert_eq!(seq, 2);
    assert_eq!(
        parse_err(&e).err_message(),
        "Illustrative: unreadable handshake"
    );
    let (s, _) = finish_parts(raw.s, task, log).await;
    assert_eq!(
        s.end_reason,
        EndReason::FatalError {
            error: "handshake_error".into()
        }
    );
}

#[tokio::test]
async fn failed_tls_handshake_is_reported() {
    let h = start(tls_opts(alpha()));
    let Harness {
        client, task, log, ..
    } = h;
    let mut raw = Raw::new(client);
    raw.read().await.unwrap();
    raw.seq = 1;
    raw.write(&ssl_request(CAPS)).await;
    // A TLS record header followed by garbage.
    raw.s
        .write_all(&[0x16, 0x03, 0x01, 0x00, 0x05, 1, 2, 3, 4, 5])
        .await
        .unwrap();
    raw.until_close(Duration::from_secs(5)).await;
    let (s, ev) = finish_parts(raw.s, task, log).await;
    assert!(matches!(s.end_reason, EndReason::TlsFailed { .. }));
    assert!(
        ev.iter()
            .any(|e| matches!(&e.kind, MyEventKind::TlsUpgrade { .. }))
    );
}
