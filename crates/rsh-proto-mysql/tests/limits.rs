//! Limits, timeouts under paused time, multi-packet payloads and the compressed protocol.

mod common;

use std::io::{Read, Write};
use std::time::Duration;

use common::*;
use rsh_proto_mysql::{
    AnomalyKind, EndReason, MyEventKind, MyPersona, PRE_AUTH_ALLOWANCE, PreAuthBudget,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

const CAPS: u32 = cap::BASE | cap::DEPRECATE_EOF | cap::MULTI_STATEMENTS;

async fn logged_in(
    p: MyPersona,
    caps: u32,
    user: &str,
    pw: &str,
) -> (
    Raw<DuplexStream>,
    tokio::task::JoinHandle<Result<rsh_proto_mysql::MySummary, rsh_proto_mysql::MyError>>,
    rsh_proto_mysql::EventLog,
) {
    let Harness {
        client, task, log, ..
    } = start(Opts::new(p));
    let mut raw = Raw::new(client);
    let (_, last) = login(&mut raw, caps, user, pw, None).await;
    assert_eq!(last[0], 0, "{last:?}");
    (raw, task, log)
}

#[tokio::test(start_paused = true)]
async fn connect_timeout_sends_persona_error() {
    let Harness {
        client, task, log, ..
    } = start(Opts::new(beta()));
    let mut raw = Raw::new(client);
    raw.read().await.unwrap();
    let t0 = tokio::time::Instant::now();
    let (seq, e) = raw.read().await.unwrap();
    assert!(t0.elapsed() >= Duration::from_millis(5000));
    assert_eq!(seq, 1);
    assert_eq!(parse_err(&e).err_message(), "Beta: handshake timeout");
    let (s, ev) = finish_parts(raw.s, task, log).await;
    assert_eq!(
        s.end_reason,
        EndReason::Timeout {
            state: "connect".into()
        }
    );
    assert!(
        ev.iter()
            .any(|e| matches!(&e.kind, MyEventKind::Timeout { state } if state == "connect"))
    );
}

#[tokio::test(start_paused = true)]
async fn wait_timeout_after_login() {
    let (mut raw, task, log) = logged_in(alpha(), CAPS, "admin", "s3cret").await;
    let t0 = tokio::time::Instant::now();
    let (seq, e) = raw.read_within(Duration::from_secs(600)).await.unwrap();
    assert!(t0.elapsed() >= Duration::from_secs(60));
    assert_eq!(seq, 0, "unsolicited error starts a new sequence");
    assert_eq!(
        parse_err(&e).err_message(),
        "Illustrative: idle for too long"
    );
    let (s, _) = finish_parts(raw.s, task, log).await;
    assert_eq!(
        s.end_reason,
        EndReason::Timeout {
            state: "wait".into()
        }
    );
}

#[tokio::test(start_paused = true)]
async fn interactive_clients_get_the_interactive_timeout() {
    let (mut raw, task, log) = logged_in(alpha(), CAPS | cap::INTERACTIVE, "admin", "s3cret").await;
    let t0 = tokio::time::Instant::now();
    let rest = raw.until_close(Duration::from_secs(600)).await;
    assert!(t0.elapsed() >= Duration::from_secs(120));
    assert!(
        rest.is_empty(),
        "no error configured for the interactive timeout"
    );
    let (s, _) = finish_parts(raw.s, task, log).await;
    assert_eq!(
        s.end_reason,
        EndReason::Timeout {
            state: "interactive".into()
        }
    );
}

#[tokio::test(start_paused = true)]
async fn session_timeout_bounds_a_busy_session() {
    let mut p = alpha();
    p.timeouts.session_ms = 1_000;
    let (mut raw, task, log) = logged_in(p, CAPS, "admin", "s3cret").await;
    let mut closed = false;
    for _ in 0..10 {
        tokio::time::sleep(Duration::from_millis(300)).await;
        raw.seq = 0;
        let mut v = 1u32.to_le_bytes()[..3].to_vec();
        v.push(0);
        v.push(0x0e);
        if raw.s.write_all(&v).await.is_err() {
            closed = true;
            break;
        }
        let mut b = [0u8; 64];
        match raw.s.read(&mut b).await {
            Ok(0) | Err(_) => {
                closed = true;
                break;
            }
            Ok(_) => {}
        }
    }
    assert!(closed);
    let (s, _) = finish_parts(raw.s, task, log).await;
    assert_eq!(
        s.end_reason,
        EndReason::Timeout {
            state: "session".into()
        }
    );
}

#[tokio::test]
async fn oversized_packet_error_or_close() {
    let (mut raw, task, log) = logged_in(alpha(), CAPS, "admin", "s3cret").await;
    let mut hdr = (2u32 << 20).to_le_bytes()[..3].to_vec();
    hdr.push(0);
    raw.s.write_all(&hdr).await.unwrap();
    let (_, e) = raw.read().await.unwrap();
    assert_eq!(
        parse_err(&e).err_message(),
        "Illustrative: packet above 1048576 bytes"
    );
    let (s, ev) = finish_parts(raw.s, task, log).await;
    assert_eq!(s.end_reason, EndReason::Oversized);
    assert!(ev.iter().any(|e| matches!(
        &e.kind,
        MyEventKind::Anomaly {
            kind: AnomalyKind::Oversized { .. }
        }
    )));

    let (mut raw, task, log) = logged_in(beta(), cap::BASE, "legacy", "oldpass").await;
    let mut hdr = (70_000u32).to_le_bytes()[..3].to_vec();
    hdr.push(0);
    raw.s.write_all(&hdr).await.unwrap();
    let rest = raw.until_close(Duration::from_secs(5)).await;
    assert!(rest.is_empty(), "beta closes silently");
    let (s, _) = finish_parts(raw.s, task, log).await;
    assert_eq!(s.end_reason, EndReason::Oversized);
}

#[tokio::test]
async fn payload_split_across_maximum_size_packets() {
    let mut p = alpha();
    p.limits.max_payload = 20 << 20;
    p.limits.max_input_bytes = 64 << 20;
    let (mut raw, task, log) = logged_in(p, CAPS, "admin", "s3cret").await;
    let mut q = vec![0x03];
    q.extend_from_slice(b"select version() /*");
    q.resize(0xff_ffff + 10, b'x');
    q.extend_from_slice(b"*/");
    raw.seq = 0;
    raw.write(&q[..0xff_ffff]).await;
    raw.write(&q[0xff_ffff..]).await;
    let r = raw.reply(CAPS, false).await;
    assert_eq!(
        r.text_rows(),
        vec![vec![Some("7.3.0-illustrative-alpha".to_owned())]]
    );
    let (s, _) = finish_parts(raw.s, task, log).await;
    assert!(s.bytes_in > 0xff_ffff);
}

/// A header that declares `len` bytes as the first packet after the greeting.
async fn declare(h: &mut Harness, len: u32) {
    let mut raw = Raw::new(&mut h.client);
    raw.read().await.expect("greeting");
    let mut hdr = len.to_le_bytes()[..3].to_vec();
    hdr.push(1);
    h.client.write_all(&hdr).await.unwrap();
}

/// Lets the engines run until `done`.
async fn until(done: impl Fn() -> bool) {
    for _ in 0..1000 {
        if done() {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("condition not reached");
}

#[tokio::test]
async fn connections_not_logged_in_share_a_memory_budget() {
    let budget = PreAuthBudget::new(4 << 20);
    let listener = |budget: &std::sync::Arc<PreAuthBudget>| {
        let mut p = alpha();
        p.limits.max_payload = 8 << 20;
        let mut o = Opts::new(p);
        o.services = Some(services(None).with_pre_auth_budget(budget.clone()));
        start(o)
    };
    // One large declaration fits, and its bytes are counted before they arrive.
    let mut a = listener(&budget);
    declare(&mut a, 3 << 20).await;
    until(|| budget.used() == (3 << 20) - PRE_AUTH_ALLOWANCE).await;
    // A second one does not: refused as an oversized packet is, and recorded.
    let mut b = listener(&budget);
    declare(&mut b, 3 << 20).await;
    let (_, e) = Raw::new(&mut b.client).read().await.expect("refusal");
    assert!(parse_err(&e).err_message().contains("packet above"));
    let (summary, events) = finish(b).await;
    assert_eq!(summary.end_reason, EndReason::Oversized);
    assert!(events.iter().any(|e| matches!(
        e.kind,
        MyEventKind::Anomaly {
            kind: AnomalyKind::PreAuthBudget {
                length: 3_145_728,
                limit: 4_194_304
            }
        }
    )));
    // An ordinary login needs nothing from the budget.
    let c = listener(&budget);
    let mut raw = Raw::new(c.client);
    let (_, last) = login(&mut raw, CAPS, "admin", "s3cret", None).await;
    assert_eq!(last[0], 0, "{:?}", parse_err(&last));
    assert_eq!(budget.used(), (3 << 20) - PRE_AUTH_ALLOWANCE);
    // The share comes back when the connection ends.
    drop(a.client);
    a.task.await.unwrap().unwrap();
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn statement_count_limit() {
    let (mut raw, task, log) = logged_in(alpha(), CAPS, "admin", "s3cret").await;
    let q = "SELECT 1;".repeat(20);
    let rs = raw.query(CAPS, &q).await;
    assert_eq!(rs.len(), 16);
    let (_, ev) = finish_parts(raw.s, task, log).await;
    assert!(ev.iter().any(|e| matches!(
        &e.kind,
        MyEventKind::Anomaly {
            kind: AnomalyKind::TooManyStatements { count: 20 }
        }
    )));
}

#[tokio::test]
async fn input_byte_limit() {
    let mut p = alpha();
    p.limits.max_input_bytes = 4096;
    let (mut raw, task, log) = logged_in(p, CAPS, "admin", "s3cret").await;
    let q = format!("SELECT 1 -- {}", "y".repeat(3000));
    raw.query(CAPS, &q).await;
    raw.seq = 0;
    let mut pkt = ((q.len() + 1) as u32).to_le_bytes()[..3].to_vec();
    pkt.push(0);
    pkt.push(0x03);
    pkt.extend_from_slice(q.as_bytes());
    let _ = raw.s.write_all(&pkt).await;
    raw.until_close(Duration::from_secs(5)).await;
    let (s, _) = finish_parts(raw.s, task, log).await;
    assert_eq!(s.end_reason, EndReason::InputLimit);
}

// ------------------------------------------------------------------------------------------
// Compressed protocol (independent framing in the test)
// ------------------------------------------------------------------------------------------

fn zlib(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn inflate(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    flate2::read::ZlibDecoder::new(data)
        .read_to_end(&mut out)
        .unwrap();
    out
}

/// One compressed frame around `inner` (compressed when `compress`).
fn frame(cseq: u8, inner: &[u8], compress: bool) -> Vec<u8> {
    let (body, ulen) = if compress {
        (zlib(inner), inner.len())
    } else {
        (inner.to_vec(), 0)
    };
    let mut v = (body.len() as u32).to_le_bytes()[..3].to_vec();
    v.push(cseq);
    v.extend_from_slice(&(ulen as u32).to_le_bytes()[..3]);
    v.extend_from_slice(&body);
    v
}

/// Reads compressed frames until `want` inner bytes are available; returns (frames, inner).
async fn read_frames(s: &mut DuplexStream, min_inner: usize) -> (Vec<(u8, usize)>, Vec<u8>) {
    let mut inner = Vec::new();
    let mut frames = Vec::new();
    while inner.len() < min_inner {
        let mut h = [0u8; 7];
        tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut h))
            .await
            .unwrap()
            .unwrap();
        let clen = u32::from_le_bytes([h[0], h[1], h[2], 0]) as usize;
        let ulen = u32::from_le_bytes([h[4], h[5], h[6], 0]) as usize;
        let mut body = vec![0u8; clen];
        s.read_exact(&mut body).await.unwrap();
        frames.push((h[3], ulen));
        if ulen == 0 {
            inner.extend(body);
        } else {
            let d = inflate(&body);
            assert_eq!(d.len(), ulen);
            inner.extend(d);
        }
    }
    (frames, inner)
}

fn inner_packets(mut b: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    while b.len() >= 4 {
        let len = u32::from_le_bytes([b[0], b[1], b[2], 0]) as usize;
        out.push((b[3], b[4..4 + len].to_vec()));
        b = &b[4 + len..];
    }
    out
}

#[tokio::test]
async fn compressed_protocol_round_trip() {
    let caps = CAPS | cap::COMPRESS;
    let (mut raw, task, log) = logged_in(alpha(), caps, "admin", "s3cret").await;
    // Small query, uncompressed frame.
    let mut inner = 9u32.to_le_bytes()[..3].to_vec();
    inner.push(0);
    inner.push(0x03);
    inner.extend_from_slice(b"SELECT 1");
    raw.s.write_all(&frame(0, &inner, false)).await.unwrap();
    let (frames, data) = read_frames(&mut raw.s, 1).await;
    assert_eq!(frames[0].0, 1, "compressed sequence follows the client's");
    let pk = inner_packets(&data);
    assert_eq!(pk[0], (1, vec![1]), "column count, inner sequence 1");
    assert_eq!(pk.last().unwrap().1[0], 0xfe);
    // Longer query, compressed frame; the answer is long enough to be compressed.
    let q = format!("SHOW DATABASES /* {} */", "p".repeat(200));
    let mut inner = ((q.len() + 1) as u32).to_le_bytes()[..3].to_vec();
    inner.push(0);
    inner.push(0x03);
    inner.extend_from_slice(q.as_bytes());
    raw.s.write_all(&frame(0, &inner, true)).await.unwrap();
    let (frames, data) = read_frames(&mut raw.s, 1).await;
    assert!(frames[0].1 > 0, "server compressed its answer (≥ 50 bytes)");
    let pk = inner_packets(&data);
    let names: Vec<String> = pk[2..pk.len() - 1]
        .iter()
        .map(|(_, p)| {
            let mut i = 0;
            String::from_utf8(read_lenenc_str(p, &mut i).unwrap()).unwrap()
        })
        .collect();
    assert_eq!(names, vec!["app", "information_schema", "shop"]);
    let (s, ev) = finish_parts(raw.s, task, log).await;
    assert!(s.compression);
    assert!(ev.iter().any(|e| matches!(
        &e.kind,
        MyEventKind::LoginComplete {
            compression: true,
            ..
        }
    )));
}

#[tokio::test]
async fn corrupt_compressed_frame_is_an_anomaly() {
    let caps = CAPS | cap::COMPRESS;
    let (mut raw, task, log) = logged_in(alpha(), caps, "admin", "s3cret").await;
    let mut v = 5u32.to_le_bytes()[..3].to_vec();
    v.push(0);
    v.extend_from_slice(&40u32.to_le_bytes()[..3]);
    v.extend_from_slice(b"hello");
    raw.s.write_all(&v).await.unwrap();
    let _ = raw.until_close(Duration::from_secs(5)).await;
    let (s, ev) = finish_parts(raw.s, task, log).await;
    assert!(matches!(s.end_reason, EndReason::FatalError { .. }));
    assert!(ev.iter().any(|e| matches!(
        &e.kind,
        MyEventKind::Anomaly {
            kind: AnomalyKind::BadCompressedFrame
        }
    )));
}
