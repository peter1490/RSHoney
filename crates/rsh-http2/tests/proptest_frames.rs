//! Hostile input: arbitrary bytes and arbitrary frame sequences never panic, buffering stays
//! within the persona's limits, and every connection terminates (virtual time).

mod common;

use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use common::*;
use proptest::prelude::*;
use rsh_base::ConnInfo;
use rsh_http2::frame::{self, FrameHeader, PREFACE};
use rsh_http2::hpack::{Decoder, huffman};
use rsh_http2::{
    H2Persona, H2Summary, PriorityMode, PriorityShare, PushPlacement, PushPolicy, PushPromiseSpec,
    PushRule, serve_connection,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Runs one connection fed with `input`. With `close`, the client half-closes after writing;
/// otherwise it stays silent and the server must end the connection itself.
fn run_case(persona: H2Persona, input: Vec<u8>, close: bool) -> (H2Summary, usize) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("runtime");
    rt.block_on(async move {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(serve_connection(
            server,
            conn_for(&persona),
            Arc::new(persona),
            TestHandler::hello(),
            test_env(),
        ));
        let (mut rd, mut wr) = tokio::io::split(client);
        let writer = async move {
            let _ = wr.write_all(&input).await;
            if close {
                let _ = wr.shutdown().await;
            }
            wr
        };
        let reader = async move {
            let mut total = 0usize;
            let mut buf = [0u8; 8192];
            while let Ok(n) = rd.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                total += n;
            }
            total
        };
        let both = async { tokio::join!(writer, reader) };
        let (_wr, sent) = tokio::time::timeout(Duration::from_secs(24 * 3600), both)
            .await
            .expect("connection terminates");
        let summary = tokio::time::timeout(Duration::from_secs(3600), task)
            .await
            .expect("engine task ends")
            .expect("no panic")
            .expect("valid persona");
        (summary, sent)
    })
}

/// The connection a persona is for: one without prior knowledge is served over TLS only.
fn conn_for(persona: &H2Persona) -> ConnInfo {
    let mut conn = ConnInfo::for_test();
    if !persona.cleartext.prior_knowledge {
        conn.tls = Some(rsh_base::TlsSummary {
            version: "TLSv1.3".into(),
            cipher_suite: "TLS13_AES_128_GCM_SHA256".into(),
            sni: None,
            alpn: Some("h2".into()),
        });
    }
    conn
}

/// A persona compiled from a capture: they turn on most of the engine's options.
fn captured(profile: &str) -> H2Persona {
    let path = format!(
        "{}/../../profiles/h2/{profile}/persona.yaml",
        env!("CARGO_MANIFEST_DIR")
    );
    let yaml = std::fs::read_to_string(path).expect("captured persona");
    serde_yaml_ng::from_str(&yaml).expect("captured persona parses")
}

/// Upper bound on attacker-driven buffering for a persona.
fn buffer_bound(p: &H2Persona) -> u64 {
    let l = &p.limits;
    let frame = u64::from(p.local_settings().max_frame_size) + 9 + 16 * 1024;
    frame
        + u64::from(l.max_header_block_bytes)
        + u64::from(l.max_concurrent_streams) * u64::from(l.max_request_body_bytes)
        + (1 << 20)
}

fn handshake() -> Vec<u8> {
    let mut b = BytesMut::from(&PREFACE[..]);
    frame::encode_settings(&mut b, false, &[]);
    b.to_vec()
}

fn raw_frame(kind: u8, flags: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
    let mut b = BytesMut::new();
    FrameHeader {
        length: payload.len() as u32,
        kind,
        flags,
        stream_id: sid,
        reserved: false,
    }
    .encode(&mut b);
    b.extend_from_slice(payload);
    b.to_vec()
}

fn valid_get(sid: u32) -> Vec<u8> {
    // Static table and one literal without indexing: GET http / from authority "a", so a
    // persona that pushes has what a promise needs.
    raw_frame(1, 0x5, sid, &[0x82, 0x86, 0x84, 0x01, 0x01, b'a'])
}

fn frame_strategy() -> impl Strategy<Value = Vec<u8>> {
    let sid = prop_oneof![
        Just(0u32),
        Just(1),
        Just(2),
        Just(3),
        0u32..16,
        any::<u32>()
    ];
    let arbitrary = (
        0u8..=12,
        any::<u8>(),
        sid,
        proptest::collection::vec(any::<u8>(), 0..48),
    )
        .prop_map(|(k, f, s, p)| raw_frame(k, f, s, &p));
    prop_oneof![
        4 => arbitrary,
        1 => (0u32..8).prop_map(|n| valid_get(2 * n + 1)),
        // PRIORITY_UPDATE and PRIORITY between a few streams: the early buffer and the tree.
        2 => (0u32..12, proptest::collection::vec(any::<u8>(), 0..16)).prop_map(|(id, value)| {
            let mut p = id.to_be_bytes().to_vec();
            p.extend(value);
            raw_frame(0x10, 0, 0, &p)
        }),
        2 => (1u32..12, any::<bool>(), 0u32..12, any::<u8>()).prop_map(|(s, exclusive, on, w)| {
            let id = (on | if exclusive { 0x8000_0000 } else { 0 }).to_be_bytes();
            raw_frame(2, 0, s, &[id[0], id[1], id[2], id[3], w])
        }),
        1 => (0u32..8, any::<u32>()).prop_map(|(n, inc)| {
            let mut b = BytesMut::new();
            frame::encode_window_update(&mut b, n, inc);
            b.to_vec()
        }),
    ]
}

/// Alpha with proportional sharing and a rule that pushes on every request.
fn sharing(priority: PriorityMode) -> H2Persona {
    let mut p = alpha();
    p.data.priority = priority;
    p.data.priority_share = PriorityShare::Proportional;
    p.push = Some(PushPolicy {
        placement: PushPlacement::AfterHeaders,
        pseudo_order: [":method", ":scheme", ":authority", ":path"]
            .map(String::from)
            .to_vec(),
        copy_headers: vec![],
        max_per_response: 2,
        max_per_connection: 8,
        urgency: 2,
        incremental: true,
        rules: vec![PushRule {
            path: "/*".into(),
            method: "GET".into(),
            statuses: vec![],
            promises: vec![PushPromiseSpec::get("/a"), PushPromiseSpec::get("/b")],
        }],
    });
    p
}

fn personas() -> impl Strategy<Value = H2Persona> {
    prop_oneof![
        1 => Just(alpha()),
        1 => Just(beta()),
        1 => Just(sharing(PriorityMode::Rfc7540)),
        1 => Just(sharing(PriorityMode::Rfc9218)),
        2 => Just(captured("nginx/1.30.9")),
        2 => Just(captured("apache-httpd/2.4.72")),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn arbitrary_bytes_from_the_start(p in personas(), input in proptest::collection::vec(any::<u8>(), 0..1024), close in any::<bool>()) {
        let bound = buffer_bound(&p);
        let (s, _) = run_case(p, input, close);
        prop_assert!(s.peak_buffered_bytes <= bound);
    }

    #[test]
    fn arbitrary_bytes_after_handshake(p in personas(), tail in proptest::collection::vec(any::<u8>(), 0..2048), close in any::<bool>()) {
        let bound = buffer_bound(&p);
        let mut input = handshake();
        input.extend(tail);
        let (s, _) = run_case(p, input, close);
        prop_assert!(s.peak_buffered_bytes <= bound);
    }

    #[test]
    fn arbitrary_frame_sequences(p in personas(), frames in proptest::collection::vec(frame_strategy(), 0..40), close in any::<bool>()) {
        let bound = buffer_bound(&p);
        let max_streams = p.limits.max_concurrent_streams;
        let mut input = handshake();
        for f in frames {
            input.extend(f);
        }
        let in_len = input.len();
        let (s, sent) = run_case(p, input, close);
        prop_assert!(s.peak_buffered_bytes <= bound);
        prop_assert!(s.requests <= s.streams_opened);
        prop_assert!(s.streams_opened <= 40 + max_streams);
        // Output stays proportional to input (no amplification loop).
        prop_assert!(sent <= 4096 + 64 * in_len);
    }

    #[test]
    fn frame_decoding_never_panics(header in proptest::collection::vec(any::<u8>(), 9..=9), payload in proptest::collection::vec(any::<u8>(), 0..128)) {
        if let Some(mut h) = FrameHeader::parse(&header) {
            h.length = payload.len() as u32;
            let _ = frame::decode_payload(&h, Bytes::from(payload));
        }
    }

    #[test]
    fn hpack_decoding_is_bounded(block in proptest::collection::vec(any::<u8>(), 0..512), limit in 0u64..2048, long_padding in any::<bool>(), late_update in any::<bool>()) {
        let mut d = Decoder::for_connection(4096);
        d.set_leniency(long_padding, late_update);
        if let Ok(b) = d.decode(&block, limit) {
            let kept: u64 = b.fields.iter().map(|f| (f.name.len() + f.value.len() + 32) as u64).sum();
            prop_assert!(kept <= limit);
            prop_assert!(d.table().size() <= 4096);
        }
        let mut out = Vec::new();
        let _ = huffman::decode(&block, &mut out, 100);
        prop_assert!(out.len() <= 100);
        out.clear();
        let _ = huffman::decode_with(&block, &mut out, 100, long_padding);
        prop_assert!(out.len() <= 100);
    }
}

#[test]
fn harness_drives_the_engine() {
    // A request then DATA on stream 0: one response, then GOAWAY, then termination.
    let mut input = handshake();
    input.extend(valid_get(1));
    input.extend(raw_frame(0, 0, 0, b"x"));
    let (s, sent) = run_case(alpha(), input.clone(), false);
    assert_eq!(s.requests, 1);
    assert_eq!(s.violations, vec![rsh_http2::Violation::StreamIdRequired]);
    assert!(s.goaway_sent.is_some());
    assert!(sent > 0);
    // A silent client that never closes is ended by the idle timeout.
    let (s, _) = run_case(beta(), handshake(), false);
    assert_eq!(
        s.close,
        rsh_http2::CloseReason::Violation {
            violation: rsh_http2::Violation::IdleTimeout
        }
    );
}
