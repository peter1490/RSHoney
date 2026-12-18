//! Byte-exact startup conversations for two differing illustrative personas, and the startup
//! packet variants (encryption requests, cancel, protocol negotiation).

mod common;

use std::sync::Arc;

use common::*;
use md5::{Digest, Md5};
use rsh_base::{TestEnv, random_array};
use rsh_proto_postgres::{EndReason, PgEventKind, PgServices};

fn ps(name: &str, value: &str) -> Vec<u8> {
    let mut b = cstr(name);
    b.extend(cstr(value));
    msg(b'S', &b)
}

fn auth(code: u32, data: &[u8]) -> Vec<u8> {
    let mut b = code.to_be_bytes().to_vec();
    b.extend_from_slice(data);
    msg(b'R', &b)
}

fn key(pid: u32, secret: &[u8]) -> Vec<u8> {
    let mut b = pid.to_be_bytes().to_vec();
    b.extend_from_slice(secret);
    msg(b'K', &b)
}

#[tokio::test]
async fn alpha_cleartext_login_is_byte_exact() {
    let mut h = start(Opts::new(alpha()));
    send(
        &mut h.client,
        &startup(&[
            ("user", "clearuser"),
            ("database", "appdb"),
            ("application_name", "psql"),
            ("client_encoding", "UTF8"),
        ]),
    )
    .await;
    let mut got = Vec::new();
    let first = read_msg(&mut h.client).await.unwrap();
    assert_eq!(first.auth_code(), Some(3));
    send(&mut h.client, &password("clearpw")).await;
    for m in until_ready(&mut h.client).await {
        got.extend(msg(m.tag, &m.body));
    }
    let secret = random_array::<4>(&TestEnv::new(1_767_225_600, 7));
    let mut want = Vec::new();
    want.extend(auth(0, &[]));
    want.extend(ps("application_name", "psql"));
    want.extend(ps("client_encoding", "UTF8"));
    want.extend(ps("DateStyle", "ISO, MDY"));
    want.extend(ps("is_superuser", "on"));
    want.extend(ps("server_encoding", "UTF8"));
    want.extend(ps("server_version", "99.1"));
    want.extend(ps("session_authorization", "clearuser"));
    want.extend(ps("TimeZone", "Etc/UTC"));
    want.extend(key(4242, &secret));
    want.extend(msg(b'Z', b"I"));
    assert_eq!(got, want);
    let (s, ev) = finish(h).await;
    assert_eq!(s.end_reason, EndReason::Terminate);
    assert_eq!(s.authenticated_as.as_deref(), Some("clearuser"));
    assert_eq!(s.application_name.as_deref(), Some("psql"));
    // The startup packet is reported with its options in order.
    let startup_ev = ev
        .iter()
        .find_map(|e| match &e.kind {
            PgEventKind::ClientStartup { params, .. } => Some(params.clone()),
            _ => None,
        })
        .unwrap();
    let names: Vec<&str> = startup_ev.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(
        names,
        ["user", "database", "application_name", "client_encoding"]
    );
}

#[tokio::test]
async fn beta_md5_login_is_byte_exact() {
    let services = PgServices::new(Arc::new(responder()));
    let mut opts = Opts::new(beta());
    opts.services = Some(services);
    let mut h = start(opts);
    send(
        &mut h.client,
        &startup(&[("user", "legacy"), ("database", "main")]),
    )
    .await;
    let env = TestEnv::new(1_767_225_600, 7);
    let salt = random_array::<4>(&env);
    let _pid_draw = random_array::<8>(&env);
    let secret = random_array::<4>(&env);
    let m = read_msg(&mut h.client).await.unwrap();
    assert_eq!(msg(m.tag, &m.body), auth(5, &salt));
    // Independent MD5 computation.
    let inner = hex::encode(Md5::digest(b"oldpasslegacy"));
    let mut outer = inner.into_bytes();
    outer.extend_from_slice(&salt);
    let resp = format!("md5{}", hex::encode(Md5::digest(&outer)));
    send(&mut h.client, &password(&resp)).await;
    let mut got = Vec::new();
    for m in until_ready(&mut h.client).await {
        got.extend(msg(m.tag, &m.body));
    }
    let mut want = Vec::new();
    want.extend(auth(0, &[]));
    want.extend(ps("server_version", "42.7"));
    want.extend(ps("client_encoding", "UTF8"));
    want.extend(ps("application_name", ""));
    want.extend(key(20000, &secret));
    want.extend(msg(b'Z', b"I"));
    assert_eq!(got, want);
    let (s, ev) = finish(h).await;
    assert_eq!(s.authenticated_as.as_deref(), Some("legacy"));
    let cred = ev
        .iter()
        .find_map(|e| match &e.kind {
            PgEventKind::Credential {
                credential,
                verified,
                ..
            } => Some((credential.clone(), *verified)),
            _ => None,
        })
        .unwrap();
    assert_eq!(cred.1, Some(true));
    match cred.0.secret {
        rsh_base::CapturedSecret::ChallengeResponse {
            scheme, crackable, ..
        } => {
            assert_eq!(scheme, "postgres-md5");
            assert_eq!(
                crackable.unwrap(),
                format!("$postgres$legacy*{}*{}", hex::encode(salt), &resp[3..])
            );
        }
        other => panic!("unexpected secret {other:?}"),
    }
}

#[tokio::test]
async fn ssl_request_refused_then_startup() {
    let mut h = start(Opts::new(beta()));
    send(&mut h.client, &ssl_request()).await;
    let mut one = [0u8; 1];
    tokio::io::AsyncReadExt::read_exact(&mut h.client, &mut one)
        .await
        .unwrap();
    assert_eq!(&one, b"N");
    send(
        &mut h.client,
        &startup(&[("user", "legacy"), ("database", "main")]),
    )
    .await;
    let m = read_msg(&mut h.client).await.unwrap();
    assert_eq!(m.auth_code(), Some(5));
    let (_, ev) = finish(h).await;
    assert!(
        ev.iter()
            .any(|e| matches!(e.kind, PgEventKind::EncryptionRequest { answer: b'N', .. }))
    );
}

#[tokio::test]
async fn ssl_request_without_upgrader_is_refused() {
    // Alpha accepts TLS, but no upgrader is configured: the answer must be N.
    let mut h = start(Opts::new(alpha()));
    send(&mut h.client, &ssl_request()).await;
    let mut one = [0u8; 1];
    tokio::io::AsyncReadExt::read_exact(&mut h.client, &mut one)
        .await
        .unwrap();
    assert_eq!(&one, b"N");
    finish(h).await;
}

#[tokio::test]
async fn gssenc_request_refused() {
    let mut h = start(Opts::new(alpha()));
    send(&mut h.client, &[0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x30]).await;
    let mut one = [0u8; 1];
    tokio::io::AsyncReadExt::read_exact(&mut h.client, &mut one)
        .await
        .unwrap();
    assert_eq!(&one, b"N");
    finish(h).await;
}

fn gss_accepting() -> rsh_proto_postgres::PgPersona {
    let mut p = alpha();
    p.tls.gssenc = rsh_proto_postgres::GssEncConfig {
        answer: rsh_proto_postgres::GssEncAnswer::Accept,
        max_token_bytes: 64,
    };
    p
}

#[tokio::test]
async fn gssenc_answer_comes_from_the_persona() {
    let mut h = start(Opts::new(gss_accepting()));
    send(&mut h.client, &[0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x30]).await;
    let mut one = [0u8; 1];
    tokio::io::AsyncReadExt::read_exact(&mut h.client, &mut one)
        .await
        .unwrap();
    assert_eq!(&one, b"G");
    // A token frame: read, then the connection closes (no GSSAPI acceptor).
    let mut token = 8u32.to_be_bytes().to_vec();
    token.extend_from_slice(&[0x60; 8]);
    send(&mut h.client, &token).await;
    assert!(until_close(&mut h.client).await.is_empty());
    let (s, ev) = finish(h).await;
    assert!(matches!(s.end_reason, EndReason::TlsFailed { .. }));
    assert!(
        ev.iter()
            .any(|e| matches!(&e.kind, PgEventKind::EncryptionRequest { answer: b'G', .. }))
    );
}

#[tokio::test]
async fn gssenc_token_length_out_of_bounds_closes() {
    for len in [0u32, 65] {
        let mut h = start(Opts::new(gss_accepting()));
        send(&mut h.client, &[0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x30]).await;
        let mut one = [0u8; 1];
        tokio::io::AsyncReadExt::read_exact(&mut h.client, &mut one)
            .await
            .unwrap();
        assert_eq!(&one, b"G");
        send(&mut h.client, &len.to_be_bytes()).await;
        assert!(until_close(&mut h.client).await.is_empty());
        let (s, ev) = finish(h).await;
        assert_eq!(s.end_reason, EndReason::Oversized);
        assert!(ev.iter().any(|e| matches!(
            &e.kind,
            PgEventKind::Anomaly { kind: rsh_proto_postgres::AnomalyKind::InvalidStartupLength { length } } if *length == len
        )));
    }
}

#[tokio::test]
async fn cancel_request_recorded_and_closed() {
    let mut h = start(Opts::new(alpha()));
    send(
        &mut h.client,
        &[
            0, 0, 0, 16, 0x04, 0xd2, 0x16, 0x2e, 0, 0, 0x10, 0x92, 1, 2, 3, 4,
        ],
    )
    .await;
    let rest = until_close(&mut h.client).await;
    assert!(rest.is_empty());
    let (s, ev) = finish(h).await;
    assert_eq!(s.end_reason, EndReason::CancelRequest);
    assert!(ev.iter().any(|e| matches!(
        &e.kind,
        PgEventKind::CancelRequest { pid: 4242, secret } if secret == &[1, 2, 3, 4]
    )));
}

#[tokio::test]
async fn newer_minor_and_options_are_negotiated() {
    let mut h = start(Opts::new(alpha()));
    send(
        &mut h.client,
        &startup_version(
            3,
            2,
            &[
                ("user", "clearuser"),
                ("_pq_.compression", "on"),
                ("database", "appdb"),
            ],
        ),
    )
    .await;
    let v = read_msg(&mut h.client).await.unwrap();
    let mut want = 0u32.to_be_bytes().to_vec();
    want.extend_from_slice(&1u32.to_be_bytes());
    want.extend(cstr("_pq_.compression"));
    assert_eq!((v.tag, v.body), (b'v', want));
    let r = read_msg(&mut h.client).await.unwrap();
    assert_eq!(r.auth_code(), Some(3));
    let (_, ev) = finish(h).await;
    assert!(ev.iter().any(|e| matches!(
        &e.kind,
        PgEventKind::ProtocolNegotiated {
            requested_minor: 2,
            offered_minor: 0,
            ..
        }
    )));
}

#[tokio::test]
async fn unsupported_protocol_raw_refusal() {
    let mut h = start(Opts::new(beta()));
    send(&mut h.client, &startup_version(2, 0, &[("user", "x")])).await;
    let bytes = until_close(&mut h.client).await;
    assert_eq!(bytes, b"Eexample: v2 refused\n\0");
    let (s, _) = finish(h).await;
    assert_eq!(
        s.end_reason,
        EndReason::FatalError {
            error: "unsupported_protocol".into()
        }
    );
}

#[tokio::test]
async fn unsupported_major_with_fields() {
    let mut h = start(Opts::new(alpha()));
    send(&mut h.client, &startup_version(4, 0, &[("user", "x")])).await;
    let m = read_msg(&mut h.client).await.unwrap();
    assert_eq!(m.tag, b'E');
    assert_eq!(
        m.field(b'M').unwrap(),
        "example: protocol 4.0 not offered (3.0 to 3.0)"
    );
    finish(h).await;
}

#[tokio::test]
async fn identifiers_are_cut_to_persona_length() {
    let mut h = start(Opts::new(beta()));
    send(
        &mut h.client,
        &startup(&[("user", "averyveryverylongrolename"), ("database", "main")]),
    )
    .await;
    let _ = read_msg(&mut h.client).await.unwrap();
    send(
        &mut h.client,
        &password("md5ffffffffffffffffffffffffffffffff"),
    )
    .await;
    let m = read_msg(&mut h.client).await.unwrap();
    assert_eq!(
        m.field(b'M').unwrap(),
        "beta: bad password for averyveryverylon"
    );
    finish(h).await;
}
