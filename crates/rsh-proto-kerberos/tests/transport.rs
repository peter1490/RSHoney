//! Stream and datagram transports: framing, limits, timeouts, shutdown, size bounds and rate
//! budgets.

mod common;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use common::*;
use rsh_base::{ConnInfo, Env};
use rsh_proto_kerberos::crypto::Etype;
use rsh_proto_kerberos::events::{AnomalyKind, EndReason, KdcEventKind};
use rsh_proto_kerberos::{KdcHandler, serve_connection, serve_kpasswd_connection};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

fn frame(b: &[u8]) -> Vec<u8> {
    let mut v = (b.len() as u32).to_be_bytes().to_vec();
    v.extend_from_slice(b);
    v
}

async fn read_record(c: &mut DuplexStream) -> Option<Vec<u8>> {
    let mut len = [0u8; 4];
    c.read_exact(&mut len).await.ok()?;
    let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
    c.read_exact(&mut body).await.ok()?;
    Some(body)
}

fn spawn(
    d: &Decoy,
    kpasswd: bool,
) -> (
    DuplexStream,
    tokio::task::JoinHandle<rsh_proto_kerberos::SessionSummary>,
) {
    let (client, server) = tokio::io::duplex(1 << 16);
    let env: Arc<dyn Env> = d.env.clone();
    let p = d.persona.clone();
    let h: Arc<dyn KdcHandler> = d.handler.clone();
    let task = tokio::spawn(async move {
        let r = if kpasswd {
            serve_kpasswd_connection(server, ConnInfo::for_test(), p, h, env).await
        } else {
            serve_connection(server, ConnInfo::for_test(), p, h, env).await
        };
        r.unwrap_or_else(|e| panic!("{e}"))
    });
    (client, task)
}

#[tokio::test]
async fn stream_as_then_tgs_on_one_connection() {
    let d = Decoy::new(persona_a());
    let (mut c, task) = spawn(&d, false);
    let key = user_key(Etype::Aes256Sha1, HONEY_PW, &salt_of(HONEY_USER));
    let mut req = Req::as_req(HONEY_USER, &[18], d.now());
    req.padata.push(enc_ts(&key, d.now(), d.env.as_ref()));
    c.write_all(&frame(&req.encode()))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let rep = parse(&read_record(&mut c).await.unwrap_or_default()).rep();
    let part = decrypt_part(&rep, &key, 3).unwrap_or_else(|| panic!("enc-part"));
    let tgt = Creds::from_rep(&rep, &part);
    let req = tgs_req(
        &tgt,
        spn(),
        &[23],
        d.now(),
        d.env.as_ref(),
        TgsOpts::default(),
    );
    c.write_all(&frame(&req.encode()))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(matches!(
        parse(&read_record(&mut c).await.unwrap_or_default()),
        Reply::Rep(_)
    ));
    // An empty record is answered as malformed; the stream stays usable.
    c.write_all(&[0, 0, 0, 0])
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        parse(&read_record(&mut c).await.unwrap_or_default()).error_code(),
        Some(60)
    );
    drop(c);
    let s = task.await.unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(s.reason, EndReason::ClientClosed);
    assert_eq!((s.requests, s.tickets_issued, s.errors), (3, 2, 1));
    assert!(s.credentials >= 1);
    let kinds = d.kinds();
    assert!(matches!(
        kinds.first(),
        Some(KdcEventKind::SessionStart { .. })
    ));
    assert!(matches!(kinds.last(), Some(KdcEventKind::SessionEnd(_))));
}

#[tokio::test]
async fn stream_truncated_record_is_reported() {
    let d = Decoy::new(persona_a());
    let (mut c, task) = spawn(&d, false);
    c.write_all(&[0, 0, 1, 0, 0x6a, 0x82])
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    drop(c);
    let s = task.await.unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(s.reason, EndReason::ClientClosed);
    assert!(
        d.kinds().iter().any(
            |k| matches!(k, KdcEventKind::Anomaly(a) if a.kind == AnomalyKind::TruncatedRecord)
        )
    );
}

#[tokio::test(start_paused = true)]
async fn stream_idle_timeout_and_session_limit() {
    let d = Decoy::new(persona_a());
    let (_c, task) = spawn(&d, false);
    let s = task.await.unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(s.reason, EndReason::IdleTimeout);

    // A client that trickles one octet before every idle timeout hits the session limit.
    let d = Decoy::new(persona_b());
    let (mut c, task) = spawn(&d, false);
    let feeder = tokio::spawn(async move {
        for _ in 0..100 {
            tokio::time::sleep(Duration::from_millis(9_000)).await;
            if c.write_all(&[0]).await.is_err() {
                break;
            }
        }
    });
    let s = task.await.unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(s.reason, EndReason::SessionLimit);
    feeder.abort();
}

#[tokio::test]
async fn stream_request_limit_and_shutdown() {
    let d = Decoy::new(persona_b()); // max_requests 8
    let (mut c, task) = spawn(&d, false);
    for _ in 0..8 {
        c.write_all(&frame(&Req::as_req("j.smith", &[18], d.now()).encode()))
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(read_record(&mut c).await.is_some());
    }
    let s = task.await.unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(s.reason, EndReason::RequestLimit);

    let d = Decoy::new(persona_a());
    let (_c, task) = spawn(&d, false);
    tokio::task::yield_now().await;
    d.services.shutdown();
    let s = task.await.unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(s.reason, EndReason::Shutdown);
}

#[tokio::test]
async fn stream_close_after_reply() {
    let mut p = persona_a();
    p.transport.stream.close_after_reply = true;
    let d = Decoy::new(p);
    let (mut c, task) = spawn(&d, false);
    c.write_all(&frame(&Req::as_req("j.smith", &[18], d.now()).encode()))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(read_record(&mut c).await.is_some());
    let s = task.await.unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(s.reason, EndReason::ClosedAfterReply);
}

#[tokio::test]
async fn kpasswd_is_recorded_and_refused() {
    // This directory has the password-change principal.
    let d = Decoy::over(
        store_of(&directory_descriptor()),
        persona_a(),
        Arc::new(TestPolicy::default()),
        1,
    );
    let (mut c, task) = spawn(&d, true);
    // A framed request with an AP-REQ carrying a password-change ticket issued by this
    // decoy, got from the authentication service as clients do (RFC 3244 §2).
    let key = user_key(Etype::Aes256Sha1, HONEY_PW, &salt_of(HONEY_USER));
    let mut req = Req::as_req(HONEY_USER, &[18], d.now());
    req.sname = Some(name(2, &["kadmin", "changepw"]));
    req.padata.push(enc_ts(&key, d.now(), d.env.as_ref()));
    let rep = d.udp(&req.encode()).await.unwrap_or_default();
    let rep = parse(&rep).rep();
    let part = decrypt_part(&rep, &key, 3).unwrap_or_else(|| panic!("enc-part"));
    let changepw = Creds::from_rep(&rep, &part);
    let ap = rsh_proto_kerberos::msg::ApReq {
        pvno: 5,
        msg_type: 14,
        ap_options: rsh_proto_kerberos::msg::KerberosFlags::from_u32(0),
        ticket: changepw.ticket.clone(),
        authenticator: rsh_proto_kerberos::msg::EncryptedData {
            etype: 18,
            kvno: None,
            cipher: vec![0; 64],
            extra: Vec::new(),
        },
        extra: Vec::new(),
    };
    let msg = rsh_proto_kerberos::msg::kpasswd::frame_request(1, &ap.encode(), &[0x75, 0x00])
        .unwrap_or_default();
    c.write_all(&frame(&msg))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let reply = read_record(&mut c).await.unwrap_or_default();
    let f = rsh_proto_kerberos::msg::kpasswd::parse(&reply).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!((f.version, f.ap_req.len()), (1, 0));
    let err = parse(&f.body).err();
    assert_eq!(err.error_code, 60);
    assert_eq!(
        err.e_data.as_deref().and_then(|e| e.get(..2)),
        Some(&[0u8, 3][..])
    );
    // Garbage gets the malformed result.
    c.write_all(&frame(&[1, 2, 3]))
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let reply = read_record(&mut c).await.unwrap_or_default();
    let f = rsh_proto_kerberos::msg::kpasswd::parse(&reply).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        parse(&f.body)
            .err()
            .e_data
            .as_deref()
            .and_then(|e| e.get(..2)),
        Some(&[0u8, 1][..])
    );
    drop(c);
    let _ = task.await;
    let k = d.kinds().into_iter().find_map(|k| match k {
        KdcEventKind::Kpasswd(k) => Some(k),
        _ => None,
    });
    let k = k.unwrap_or_else(|| panic!("kpasswd event"));
    assert!(k.verified, "a ticket issued by this decoy verifies");
    assert_eq!(k.result_code, 3);
}

#[tokio::test]
async fn datagram_bounds() {
    // Oversize datagrams are dropped silently.
    let d = Decoy::new(persona_b());
    assert!(d.udp(&vec![0x6a; 5000]).await.is_none());
    assert!(
        d.kinds()
            .iter()
            .any(|k| matches!(k, KdcEventKind::Anomaly(a) if a.kind == AnomalyKind::Oversize))
    );
    // A tiny request cannot draw a larger error (amplification bound 300 %): silence.
    assert!(d.udp(&[0x6a, 0x03, 0x30, 0x01, 0x00]).await.is_none());
    assert!(
        d.kinds()
            .iter()
            .any(|k| matches!(k, KdcEventKind::Reply(r) if r.dropped_amplification))
    );
    // Every reply respects the bound.
    for user in [HONEY_USER, ROAST_USER, "nobody", "j.smith", "old.admin"] {
        for etypes in [vec![23], vec![18, 17], vec![20, 19, 18, 17, 23, 3, 1]] {
            let raw = Req::as_req(user, &etypes, d.now()).encode();
            if let Some(r) = d.udp(&raw).await {
                assert!(
                    r.len() * 100 <= raw.len() * 300 && r.len() <= 1400,
                    "{user} {etypes:?}"
                );
            }
        }
    }
}

#[tokio::test]
async fn rate_budgets_hold_under_spoofed_flood() {
    // Persona A: per source burst 20 (10/s), global burst 500 (200/s), silence when over.
    let d = Decoy::new(persona_a());
    let raw = Req::as_req("nobody", &[18], d.now()).encode();
    let t0 = d.env.monotonic();
    // One source, 100 datagrams at the same instant: at most the burst is answered.
    let mut answered = 0;
    for _ in 0..100 {
        answered += d.udp.handle_datagram(t0, peer(), local(), &raw).await.len();
    }
    assert_eq!(answered, 20);
    // 10 000 spoofed sources at the same instant: the global budget caps the work.
    let mut answered = 0;
    for i in 0..10_000u32 {
        let ip = IpAddr::V4(Ipv4Addr::from(0x0a00_0000u32 + i));
        answered += d
            .udp
            .handle_datagram(t0, SocketAddr::new(ip, 1024), local(), &raw)
            .await
            .len();
    }
    assert_eq!(answered, 500 - 20);
    // Requests answered generate request events; dropped ones only a rate event.
    let requests = d
        .kinds()
        .iter()
        .filter(|k| matches!(k, KdcEventKind::Request(_)))
        .count();
    assert_eq!(requests, 500);
    // One second later the global bucket has refilled by 200.
    let t1 = t0 + Duration::from_secs(1);
    let mut answered = 0;
    for i in 0..1_000u32 {
        let ip = IpAddr::V4(Ipv4Addr::from(0x0b00_0000u32 + i));
        answered += d
            .udp
            .handle_datagram(t1, SocketAddr::new(ip, 1024), local(), &raw)
            .await
            .len();
    }
    assert_eq!(answered, 200);
}

#[tokio::test]
async fn pacing_delays_come_from_the_persona() {
    let d = Decoy::new(persona_b());
    let raw = Req::as_req("j.smith", &[18], d.now()).encode();
    let acts = d
        .udp
        .handle_datagram(d.env.monotonic(), peer(), local(), &raw)
        .await;
    let rsh_proto_kerberos::DatagramAction::Send { delay, .. } =
        acts.first().cloned().unwrap_or_else(|| panic!("reply"));
    assert!((5..=20).contains(&delay.as_millis()), "{delay:?}");
}
