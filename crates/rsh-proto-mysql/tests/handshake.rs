//! Greeting layout, handshake response parsing, admission and malformed handshakes.

mod common;

use std::sync::Arc;

use common::*;
use rsh_proto_mysql::{Admission, AnomalyKind, EndReason, MyEventKind, MyServices};

/// Capability bits of the alpha fixture's list (protocol constants written out here).
const ALPHA_CAPS: u32 = 1
    | 2
    | 4
    | 8
    | 16
    | 32
    | 64
    | 128
    | 256
    | 512
    | 1024
    | 2048
    | 4096
    | 8192
    | 16384
    | 32768
    | (1 << 16)
    | (1 << 17)
    | (1 << 18)
    | (1 << 19)
    | (1 << 20)
    | (1 << 21)
    | (1 << 22)
    | (1 << 23)
    | (1 << 24)
    | (1 << 27);

/// Beta's list, without `ssl` (no upgrader in that test).
const BETA_CAPS: u32 = 1
    | 2
    | 4
    | 8
    | 16
    | 64
    | 256
    | 512
    | 1024
    | 4096
    | 8192
    | 32768
    | (1 << 16)
    | (1 << 17)
    | (1 << 18)
    | (1 << 19)
    | (1 << 20)
    | (1 << 21);

fn greeting_event(ev: &[rsh_proto_mysql::MyEvent]) -> (u32, u32, Vec<u8>) {
    ev.iter()
        .find_map(|e| match &e.kind {
            MyEventKind::Greeting {
                connection_id,
                capabilities,
                scramble,
            } => Some((*connection_id, *capabilities, scramble.clone())),
            _ => None,
        })
        .expect("greeting event")
}

#[tokio::test]
async fn alpha_greeting_is_byte_exact() {
    let mut o = Opts::new(alpha());
    o.tls = Some(rustls_upgrader());
    let mut h = start(o);
    let mut raw = Raw::new(&mut h.client);
    let (seq, payload) = raw.read().await.unwrap();
    assert_eq!(seq, 0);
    let (_, ev) = finish(h).await;
    let (id, caps, scramble) = greeting_event(&ev);
    assert_eq!(caps, ALPHA_CAPS);
    assert!((1000..=1999).contains(&id));
    assert_eq!(scramble.len(), 20);
    let mut want = vec![10];
    want.extend_from_slice(b"7.3.0-illustrative-alpha\0");
    want.extend_from_slice(&id.to_le_bytes());
    want.extend_from_slice(&scramble[..8]);
    want.push(0);
    want.extend_from_slice(&((ALPHA_CAPS & 0xffff) as u16).to_le_bytes());
    want.push(255);
    want.extend_from_slice(&2u16.to_le_bytes());
    want.extend_from_slice(&((ALPHA_CAPS >> 16) as u16).to_le_bytes());
    want.push(21);
    want.extend_from_slice(&[0; 10]);
    want.extend_from_slice(&scramble[8..]);
    want.push(0);
    want.extend_from_slice(b"caching_sha2_password\0");
    assert_eq!(payload, want);
    // Scramble rule: 1..=127 without '$' (36).
    assert!(scramble.iter().all(|&b| (1..=127).contains(&b) && b != 36));
}

#[tokio::test]
async fn beta_greeting_is_byte_exact_and_withdraws_ssl_without_upgrader() {
    let mut h = start(Opts::new(beta()));
    let mut raw = Raw::new(&mut h.client);
    let (_, payload) = raw.read().await.unwrap();
    let (_, ev) = finish(h).await;
    let (id, caps, scramble) = greeting_event(&ev);
    assert_eq!(caps, BETA_CAPS, "ssl withdrawn, compress not offered");
    assert!((50..=60).contains(&id));
    let mut want = vec![10];
    want.extend_from_slice(b"5.9.77-fictional-beta\0");
    want.extend_from_slice(&id.to_le_bytes());
    want.extend_from_slice(&scramble[..8]);
    want.push(0);
    want.extend_from_slice(&((BETA_CAPS & 0xffff) as u16).to_le_bytes());
    want.push(8);
    want.extend_from_slice(&2u16.to_le_bytes());
    want.extend_from_slice(&((BETA_CAPS >> 16) as u16).to_le_bytes());
    want.push(21);
    want.extend_from_slice(&[0; 6]);
    want.extend_from_slice(&13u32.to_le_bytes());
    want.extend_from_slice(&scramble[8..]);
    want.push(0);
    want.extend_from_slice(b"mysql_native_password\0");
    assert_eq!(payload, want);
    assert!(scramble.iter().all(|&b| (33..=126).contains(&b)));
}

#[tokio::test]
async fn admission_before_greeting_replaces_it() {
    let mut o = Opts::new(alpha());
    o.services =
        Some(MyServices::new(Arc::new(responder())).with_admission(Admission::TooManyConnections));
    let mut h = start(o);
    let mut raw = Raw::new(&mut h.client);
    let (seq, p) = raw.read().await.unwrap();
    assert_eq!(seq, 0);
    // Alpha: no SQL-state marker before the client's capabilities are known.
    let mut want = vec![0xff];
    want.extend_from_slice(&7003u16.to_le_bytes());
    want.extend_from_slice(b"Illustrative: connection slots exhausted");
    assert_eq!(p, want);
    raw.until_close(std::time::Duration::from_secs(5)).await;
    let (s, ev) = finish(h).await;
    assert_eq!(
        s.end_reason,
        EndReason::FatalError {
            error: "too_many_connections".into()
        }
    );
    assert!(
        !kinds(&ev)
            .iter()
            .any(|k| matches!(k, MyEventKind::Greeting { .. }))
    );
}

#[tokio::test]
async fn admission_after_response_uses_raw_error() {
    let mut o = Opts::new(beta());
    o.services =
        Some(MyServices::new(Arc::new(responder())).with_admission(Admission::TooManyConnections));
    let mut h = start(o);
    let mut raw = Raw::new(&mut h.client);
    let (_, g) = raw.read().await.unwrap();
    let g = parse_greeting(&g);
    let hello = Hello {
        caps: cap::BASE,
        user: "legacy",
        auth: native("oldpass", &g.scramble),
        db: None,
        plugin: Some("mysql_native_password"),
        attrs: vec![],
    };
    raw.write(&handshake_response(&hello)).await;
    let (seq, p) = raw.read().await.unwrap();
    assert_eq!(seq, 2);
    assert_eq!(p, hex::decode("ff4023426574612069732066756c6c").unwrap());
    let (s, _) = finish(h).await;
    assert_eq!(s.connection_id, g.conn_id);
}

#[tokio::test]
async fn client_hello_is_recorded_for_fingerprinting() {
    let mut h = start(Opts::new(alpha()));
    let mut raw = Raw::new(&mut h.client);
    let (_, g) = raw.read().await.unwrap();
    let g = parse_greeting(&g);
    let hello = Hello {
        caps: cap::BASE | cap::LOCAL_FILES | (1 << 30),
        user: "admin",
        auth: sha2_scramble("s3cret", &g.scramble),
        db: Some("app"),
        plugin: Some("caching_sha2_password"),
        attrs: vec![
            ("_client_name", "libtest"),
            ("_client_version", "9.9"),
            ("program_name", "probe"),
        ],
    };
    let sent = handshake_response(&hello);
    raw.write(&sent).await;
    let last = follow_auth(
        &mut raw,
        "caching_sha2_password",
        g.scramble.clone(),
        "s3cret",
        false,
    )
    .await;
    assert_eq!(last[0], 0x00, "{last:?}");
    let (s, ev) = finish(h).await;
    assert_eq!(s.client.as_deref(), Some("libtest 9.9"));
    assert_eq!(s.authenticated_as.as_deref(), Some("admin"));
    assert_eq!(s.database.as_deref(), Some("app"));
    let hello_ev = ev
        .iter()
        .find_map(|e| match &e.kind {
            MyEventKind::ClientHello {
                raw,
                attributes,
                unadvertised,
                capability_names,
                plugin,
                driver,
                ..
            } => Some((
                raw.clone(),
                attributes.clone(),
                *unadvertised,
                capability_names.clone(),
                plugin.clone(),
                driver.clone(),
            )),
            _ => None,
        })
        .unwrap();
    assert_eq!(hello_ev.0, sent);
    assert_eq!(hello_ev.1.len(), 3);
    assert_eq!(hello_ev.1[2].name, "program_name");
    assert_eq!(
        hello_ev.2,
        1 << 30,
        "ssl_verify_server_cert was not advertised"
    );
    assert!(hello_ev.3.contains(&"local_files".to_owned()));
    assert_eq!(hello_ev.4.as_deref(), Some("caching_sha2_password"));
    assert_eq!(hello_ev.5.as_deref(), Some("libtest 9.9"));
}

#[tokio::test]
async fn malformed_handshake_response_gets_handshake_error() {
    let mut h = start(Opts::new(alpha()));
    let mut raw = Raw::new(&mut h.client);
    raw.read().await.unwrap();
    // 4.1 capabilities, then truncated.
    raw.write(&cap::BASE.to_le_bytes()).await;
    let p = raw.read_payload().await;
    assert_eq!(
        parse_err(&p),
        Reply::Err {
            code: 7004,
            state: "08S01".into(),
            message: "Illustrative: unreadable handshake".into()
        }
    );
    raw.until_close(std::time::Duration::from_secs(5)).await;
    let (s, ev) = finish(h).await;
    assert_eq!(
        s.end_reason,
        EndReason::FatalError {
            error: "handshake_error".into()
        }
    );
    assert!(ev.iter().any(|e| matches!(
        &e.kind,
        MyEventKind::Anomaly {
            kind: AnomalyKind::Malformed { .. }
        }
    )));
}

#[tokio::test]
async fn ssl_request_without_offer_is_refused() {
    let mut h = start(Opts::new(alpha()));
    let mut raw = Raw::new(&mut h.client);
    raw.read().await.unwrap();
    raw.write(&ssl_request(cap::BASE)).await;
    let p = raw.read_payload().await;
    assert_eq!(p[0], 0xff);
    let (_, ev) = finish(h).await;
    assert!(ev.iter().any(|e| matches!(
        &e.kind,
        MyEventKind::Anomaly {
            kind: AnomalyKind::SslNotOffered
        }
    )));
}

#[tokio::test]
async fn sequence_mismatch_is_recorded() {
    let mut h = start(Opts::new(alpha()));
    let mut raw = Raw::new(&mut h.client);
    let (_, g) = raw.read().await.unwrap();
    let g = parse_greeting(&g);
    raw.seq = 5;
    let hello = Hello {
        caps: cap::BASE,
        user: "admin",
        auth: sha2_scramble("s3cret", &g.scramble),
        db: None,
        plugin: Some("caching_sha2_password"),
        attrs: vec![],
    };
    raw.write(&handshake_response(&hello)).await;
    let last = follow_auth(
        &mut raw,
        "caching_sha2_password",
        g.scramble,
        "s3cret",
        false,
    )
    .await;
    assert_eq!(last[0], 0);
    let (_, ev) = finish(h).await;
    assert!(ev.iter().any(|e| matches!(
        &e.kind,
        MyEventKind::Anomaly {
            kind: AnomalyKind::SequenceMismatch {
                expected: 1,
                got: 5
            }
        }
    )));
}

#[tokio::test]
async fn old_protocol_client_gets_error_without_sql_state() {
    let mut h = start(Opts::new(alpha()));
    let mut raw = Raw::new(&mut h.client);
    raw.read().await.unwrap();
    // HandshakeResponse320: 2-byte caps (no PROTOCOL_41), 3-byte max packet, user, auth.
    let mut p = vec![];
    p.extend_from_slice(&(1u16 | 4).to_le_bytes());
    p.extend_from_slice(&[0, 0, 1]);
    p.extend_from_slice(b"olduser\0");
    p.extend_from_slice(b"12345678");
    raw.write(&p).await;
    let e = raw.read_payload().await;
    assert_eq!(e[0], 0xff);
    assert_ne!(e[3], b'#', "no SQL state for a pre-4.1 client");
    let (s, ev) = finish(h).await;
    assert_eq!(s.end_reason, EndReason::AuthFailed);
    assert!(
        ev.iter()
            .any(|e| matches!(&e.kind, MyEventKind::Credential { .. }))
    );
}
