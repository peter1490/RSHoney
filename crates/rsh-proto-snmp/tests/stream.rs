//! SNMP over TCP (RFC 3430): framing by BER length, the bounds of `safety.stream`, and
//! hostile bytes.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use proptest::prelude::*;
use rsh_base::{ConnInfo, Env};
use rsh_proto_snmp::persona::{DelayDesc, SnmpPersona};
use rsh_proto_snmp::stream::{StreamEnd, StreamSummary, frame_len, serve_connection};
use rsh_proto_snmp::{AgentConfig, CollectingObserver, ObjectStore, SnmpAgent};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::task::JoinHandle;

const SYS_DESCR: &str = "1.3.6.1.2.1.1.1.0";

/// A clock that follows tokio's, so that paused tests advance it.
struct TokioClock(tokio::time::Instant);

impl Env for TokioClock {
    fn now(&self) -> std::time::SystemTime {
        std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000) + self.monotonic()
    }
    fn monotonic(&self) -> Duration {
        self.0.elapsed()
    }
    fn fill_random(&self, buf: &mut [u8]) {
        buf.fill(0x5a);
    }
}

fn start(mut persona: SnmpPersona, buffer: usize) -> (DuplexStream, JoinHandle<StreamSummary>) {
    // Framing does not depend on the version; deriving the v3 keys for every agent is slow.
    persona.versions.v3 = false;
    persona.v3 = None;
    let env: Arc<dyn Env> = Arc::new(TokioClock(tokio::time::Instant::now()));
    let (store, _) =
        ObjectStore::from_descriptor(&tree(), &persona.encoding.values).expect("store");
    let agent = SnmpAgent::new(AgentConfig {
        persona: Arc::new(persona),
        store: Arc::new(store),
        env: env.clone(),
        observer: Arc::new(CollectingObserver::new()),
        auth_policy: None,
        decoy_id: "dcy_stream".into(),
    })
    .expect("agent");
    let (client, server) = tokio::io::duplex(buffer);
    let conn = ConnInfo::for_test();
    let task = tokio::spawn(async move {
        serve_connection(server, conn, Arc::new(Mutex::new(agent)), env)
            .await
            .expect("no i/o error")
    });
    (client, task)
}

async fn read_message(c: &mut DuplexStream) -> Vec<u8> {
    let mut buf = Vec::new();
    loop {
        if let Some(n) = frame_len(&buf, 1 << 20).expect("framed answer") {
            assert_eq!(n, buf.len());
            return buf;
        }
        let mut b = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(3600), c.read(&mut b))
            .await
            .expect("in time")
            .expect("read");
        assert_eq!(n, 1, "closed after {buf:?}");
        buf.push(b[0]);
    }
}

async fn finish(client: DuplexStream, task: JoinHandle<StreamSummary>) -> StreamSummary {
    drop(client);
    tokio::time::timeout(Duration::from_secs(86_400), task)
        .await
        .expect("ends")
        .expect("joins")
}

#[test]
fn frames_are_delimited_by_their_ber_length() {
    assert_eq!(frame_len(b"", 100), Ok(None));
    assert_eq!(frame_len(&[0x30], 100), Ok(None));
    assert_eq!(frame_len(&[0x30, 2, 5], 100), Ok(None));
    assert_eq!(frame_len(&[0x30, 2, 5, 0, 0x30], 100), Ok(Some(4)));
    assert_eq!(frame_len(&[0x30, 0x81], 100), Ok(None));
    assert_eq!(frame_len(&[0x30, 0x82, 0, 1, 9], 100), Ok(Some(5)));
    assert_eq!(frame_len(&[0x31, 0], 100), Err(StreamEnd::Unframeable));
    assert_eq!(frame_len(&[0x30, 0x80], 100), Err(StreamEnd::Unframeable));
    assert_eq!(frame_len(&[0x30, 0x85], 100), Err(StreamEnd::Unframeable));
    assert_eq!(frame_len(&[0x30, 99], 100), Err(StreamEnd::Oversized));
    assert_eq!(
        frame_len(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff], 100),
        Err(StreamEnd::Oversized)
    );
}

#[tokio::test(start_paused = true)]
async fn requests_are_answered_however_they_are_cut() {
    let (mut c, task) = start(persona("edge-router"), 1 << 16);
    // Two messages in one write.
    let mut both = get(1, "public", 1, &[SYS_DESCR]);
    both.extend(get(1, "public", 2, &[SYS_DESCR]));
    c.write_all(&both).await.expect("write");
    assert_eq!(response_pdu(&read_message(&mut c).await).request_id, 1);
    assert_eq!(response_pdu(&read_message(&mut c).await).request_id, 2);
    // One message byte by byte.
    for b in get(1, "public", 3, &[SYS_DESCR]) {
        c.write_all(&[b]).await.expect("write");
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(response_pdu(&read_message(&mut c).await).request_id, 3);
    // A message the agent does not answer leaves the connection usable.
    c.write_all(&get(1, "wrong", 4, &[SYS_DESCR]))
        .await
        .expect("write");
    c.write_all(&get(1, "public", 5, &[SYS_DESCR]))
        .await
        .expect("write");
    assert_eq!(response_pdu(&read_message(&mut c).await).request_id, 5);
    let s = finish(c, task).await;
    assert_eq!((s.messages, s.responses), (5, 4));
    assert_eq!(s.end, StreamEnd::ClientClosed);
    assert!(s.unframed.is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_stream_answer_is_not_cut_to_the_reflection_cap() {
    let p = persona("edge-router");
    let bulk = get_bulk("public", 1, 0, 40, &["1.3.6.1.2.1"]);
    let udp = Harness::with(p.clone(), &tree())
        .ask(&bulk)
        .expect("answer");
    let (mut c, task) = start(p, 1 << 16);
    c.write_all(&bulk).await.expect("write");
    let tcp = read_message(&mut c).await;
    assert!(tcp.len() > udp.len(), "{} {}", tcp.len(), udp.len());
    finish(c, task).await;
}

#[tokio::test(start_paused = true)]
async fn bytes_that_cannot_be_framed_end_the_connection() {
    for (bytes, end) in [
        (b"GET / HTTP/1.0\r\n\r\n".to_vec(), StreamEnd::Unframeable),
        (vec![0x30, 0x80, 1, 2], StreamEnd::Unframeable),
        (vec![0x30, 0x84, 0x7f, 0, 0, 0], StreamEnd::Oversized),
    ] {
        let (mut c, task) = start(persona("edge-router"), 1 << 16);
        c.write_all(&bytes).await.expect("write");
        let mut rest = Vec::new();
        c.read_to_end(&mut rest).await.expect("closed");
        assert!(rest.is_empty());
        let s = finish(c, task).await;
        assert_eq!(s.end, end);
        assert_eq!(s.unframed, bytes);
    }
}

#[tokio::test(start_paused = true)]
async fn message_count_idle_time_and_lifetime_are_bounded() {
    let mut p = persona("edge-router");
    p.safety.stream.max_messages = 2;
    let (mut c, task) = start(p.clone(), 1 << 16);
    let req = get(1, "public", 1, &[SYS_DESCR]);
    c.write_all(&req.repeat(3)).await.expect("write");
    read_message(&mut c).await;
    read_message(&mut c).await;
    let s = finish(c, task).await;
    assert_eq!((s.messages, s.end), (2, StreamEnd::MessageLimit));

    p.safety.stream.max_messages = 1000;
    p.safety.stream.idle_secs = 10;
    p.safety.stream.max_connection_secs = 25;
    let (c, task) = start(p.clone(), 1 << 16);
    let t0 = tokio::time::Instant::now();
    let s = task.await.expect("joins");
    assert_eq!(s.end, StreamEnd::Idle);
    assert_eq!(t0.elapsed().as_secs(), 10);
    drop(c);

    // A client that keeps talking, one byte at a time, is cut off by the lifetime.
    let (mut c, task) = start(p, 1 << 16);
    let t0 = tokio::time::Instant::now();
    c.write_all(&[0x30, 0x7f]).await.expect("write");
    while !task.is_finished() {
        tokio::time::sleep(Duration::from_secs(4)).await;
        if c.write_all(&[0]).await.is_err() {
            break;
        }
    }
    let s = task.await.expect("joins");
    assert_eq!(s.end, StreamEnd::Lifetime);
    assert!(t0.elapsed().as_secs() <= 29, "{:?}", t0.elapsed());
}

#[tokio::test(start_paused = true)]
async fn a_client_that_does_not_read_is_dropped() {
    let mut p = persona("edge-router");
    p.safety.stream.idle_secs = 10;
    p.safety.stream.max_connection_secs = 60;
    // The answers do not fit in the pipe, and nobody takes them out of it.
    let (mut c, task) = start(p, 64);
    let req = get(1, "public", 1, &[SYS_DESCR]).repeat(8);
    let writer = tokio::spawn(async move {
        let _ = c.write_all(&req).await;
        tokio::time::sleep(Duration::from_secs(86_400)).await;
        drop(c);
    });
    let s = tokio::time::timeout(Duration::from_secs(3600), task)
        .await
        .expect("the connection ends although the client never reads")
        .expect("joins");
    assert_eq!(s.end, StreamEnd::WriteStalled);
    writer.abort();
}

#[tokio::test(start_paused = true)]
async fn response_delays_are_applied_and_capped() {
    let mut p = persona("edge-router");
    p.timing.response = DelayDesc::Fixed { us: 3_000_000 };
    p.safety.stream.max_delay_ms = 5_000;
    let (mut c, task) = start(p.clone(), 1 << 16);
    let t0 = tokio::time::Instant::now();
    c.write_all(&get(1, "public", 1, &[SYS_DESCR]))
        .await
        .expect("write");
    read_message(&mut c).await;
    assert_eq!(t0.elapsed().as_secs(), 3);
    finish(c, task).await;

    p.safety.stream.max_delay_ms = 1_000;
    let (mut c, task) = start(p, 1 << 16);
    let t0 = tokio::time::Instant::now();
    c.write_all(&get(1, "public", 1, &[SYS_DESCR]))
        .await
        .expect("write");
    read_message(&mut c).await;
    assert_eq!(t0.elapsed().as_secs(), 1);
    finish(c, task).await;
}

fn pieces() -> impl Strategy<Value = Vec<Vec<u8>>> {
    let piece = prop_oneof![
        prop::collection::vec(any::<u8>(), 0..300),
        Just(get(1, "public", 1, &[SYS_DESCR])),
        Just(vec![0x30]),
        (any::<u8>(), prop::collection::vec(any::<u8>(), 0..60)).prop_map(|(n, mut body)| {
            let mut v = vec![0x30, n & 0x7f];
            v.append(&mut body);
            v
        }),
    ];
    prop::collection::vec(piece, 0..8)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 128, ..ProptestConfig::default() })]

    #[test]
    fn framing_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..64), max in 0usize..5000) {
        if let Ok(Some(n)) = frame_len(&bytes, max) {
            prop_assert!(n <= bytes.len() && n <= max && n >= 2);
        }
    }

    #[test]
    fn arbitrary_streams_end(chunks in pieces()) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .expect("runtime");
        rt.block_on(async move {
            let (client, task) = start(persona("edge-router"), 1 << 16);
            let (mut rd, mut wr) = tokio::io::split(client);
            let reader = tokio::spawn(async move {
                let mut sink = Vec::new();
                let _ = rd.read_to_end(&mut sink).await;
                sink.len()
            });
            let total: usize = chunks.iter().map(Vec::len).sum();
            for c in chunks {
                if wr.write_all(&c).await.is_err() {
                    break;
                }
            }
            let _ = wr.shutdown().await;
            drop(wr);
            let s = tokio::time::timeout(Duration::from_secs(86_400), task)
                .await
                .expect("ends")
                .expect("joins");
            let got = reader.await.expect("joins");
            prop_assert!(s.bytes_in as usize <= total);
            prop_assert_eq!(s.bytes_out as usize, got);
            prop_assert!(s.responses <= s.messages);
            prop_assert!(s.unframed.len() <= 64);
            Ok(())
        })?;
    }
}
