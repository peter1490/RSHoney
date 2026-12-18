//! Hostile input: arbitrary bytes, Telnet noise, byte limits. The engine must never panic,
//! must end, and must keep its event output bounded.

mod common;

use common::*;
use proptest::prelude::*;
use rsh_proto_telnet::{AnomalyKind, EndReason, TelnetEvent, TelnetPersona, TelnetSummary};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Sends `chunks` (with a short pause between them) while draining output, then closes.
fn run_case(
    persona: TelnetPersona,
    prefix: &[u8],
    chunks: Vec<Vec<u8>>,
) -> (TelnetSummary, Vec<TelnetEvent>) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("runtime");
    let prefix = prefix.to_vec();
    rt.block_on(async move {
        let h = start(persona);
        let (mut rd, mut wr) = tokio::io::split(h.client.io);
        let reader = tokio::spawn(async move {
            let mut sink = Vec::new();
            let _ = rd.read_to_end(&mut sink).await;
            sink.len()
        });
        let _ = wr.write_all(&prefix).await;
        for c in chunks {
            if wr.write_all(&c).await.is_err() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(3)).await;
        }
        let _ = wr.shutdown().await;
        drop(wr);
        let summary = tokio::time::timeout(std::time::Duration::from_secs(7200), h.task)
            .await
            .expect("engine ends")
            .expect("joins")
            .expect("ok");
        let _ = reader.await;
        (summary, h.log.events())
    })
}

fn check_bounds(p: &TelnetPersona, s: &TelnetSummary, events: &[TelnetEvent]) {
    let anomaly_events = events
        .iter()
        .filter(|e| matches!(e.kind, rsh_proto_telnet::TelnetEventKind::Anomaly { .. }))
        .count();
    assert!(anomaly_events as u32 <= p.limits.max_anomaly_events);
    assert!(s.fingerprint.negotiation.len() <= rsh_proto_telnet::FP_MAX_NEGOTIATIONS);
    assert!(s.fingerprint.terminal_types.len() <= rsh_proto_telnet::FP_MAX_TTYPES);
    assert!(s.fingerprint.environment.len() <= rsh_proto_telnet::FP_MAX_ENV);
    let ends = events
        .iter()
        .filter(|e| matches!(e.kind, rsh_proto_telnet::TelnetEventKind::SessionEnd { .. }))
        .count();
    assert_eq!(ends, 1);
}

/// Telnet-shaped noise: commands, negotiations, subnegotiations and data.
fn noise() -> impl Strategy<Value = Vec<u8>> {
    let piece = prop_oneof![
        prop::collection::vec(any::<u8>(), 0..40),
        (236u8..=255).prop_map(|c| vec![IAC, c]),
        (251u8..=254, any::<u8>()).prop_map(|(v, o)| vec![IAC, v, o]),
        (
            any::<u8>(),
            prop::collection::vec(any::<u8>(), 0..80),
            any::<bool>()
        )
            .prop_map(|(o, mut d, end)| {
                let mut v = vec![IAC, SB, o];
                v.append(&mut d);
                if end {
                    v.extend_from_slice(&[IAC, SE]);
                }
                v
            }),
        Just(b"\r\n".to_vec()),
        Just(b"\r\0".to_vec()),
        Just(vec![0x08, 0x7f, 0x15]),
    ];
    prop::collection::vec(piece, 0..30).prop_map(|v| v.concat())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 96, ..ProptestConfig::default() })]

    #[test]
    fn arbitrary_bytes_never_panic(chunks in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..400), 0..8), wren_p in any::<bool>()) {
        let p = if wren_p { wren() } else { heron() };
        let total: usize = chunks.iter().map(Vec::len).sum();
        let (s, events) = run_case(p.clone(), b"", chunks);
        prop_assert!(s.bytes_in as usize <= total);
        check_bounds(&p, &s, &events);
    }

    #[test]
    fn telnet_noise_never_panics(chunks in prop::collection::vec(noise(), 0..6), wren_p in any::<bool>()) {
        let p = if wren_p { wren() } else { quick_heron() };
        let (s, events) = run_case(p.clone(), b"", chunks);
        check_bounds(&p, &s, &events);
    }

    #[test]
    fn noise_after_login_never_panics(chunks in prop::collection::vec(noise(), 0..6), raw in any::<bool>()) {
        let mut p = quick_heron();
        if raw {
            p.session.input_mode = rsh_proto_telnet::InputMode::Raw;
        }
        let (s, events) = run_case(p.clone(), b"admin\rhunter2\r", chunks);
        prop_assert_eq!(s.principal.as_deref(), Some("admin"));
        check_bounds(&p, &s, &events);
    }
}

#[test]
fn input_limit_ends_the_connection() {
    let mut p = quick_heron();
    p.limits.max_input_bytes = 5000;
    let flood = [IAC, 241].repeat(3000);
    let (s, events) = run_case(p, b"", vec![flood]);
    assert_eq!(s.end_reason, EndReason::InputLimit);
    let kinds = anomalies(&events);
    assert_eq!(
        kinds,
        [AnomalyKind::NegotiationLoop, AnomalyKind::InputLimit]
    );
    assert_eq!(s.commands, 512);
}

#[test]
fn held_input_is_bounded_during_the_opening() {
    // Heron waits for replies during the opening; 20 KB of typed-ahead data overflows the
    // 8 KiB hold.
    let chunks = vec![vec![b'x'; 4000]; 5];
    let (s, events) = run_case(heron(), b"", chunks);
    assert!(anomalies(&events).contains(&AnomalyKind::InputLimit));
    assert_eq!(s.end_reason, EndReason::ClientClosed);
    assert!(s.fingerprint.data_before_negotiation);
}

#[test]
fn hostile_sequences() {
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("lone IAC at end", vec![b'a', IAC]),
        ("IAC SB at end", vec![IAC, SB]),
        (
            "SB IAC IAC payload",
            vec![IAC, SB, 24, 0, IAC, IAC, IAC, IAC, IAC, SE],
        ),
        (
            "nested SB",
            vec![IAC, SB, 24, IAC, SB, 31, 0, 1, 0, 1, IAC, SE],
        ),
        ("SE outside SB", vec![IAC, SE, IAC, SE]),
        ("NAWS short", vec![IAC, WILL, 31, IAC, SB, 31, 0, IAC, SE]),
        (
            "env garbage",
            vec![IAC, WILL, 39, IAC, SB, 39, 0, 2, 2, 2, 1, 1, 3, IAC, SE],
        ),
        ("only CR", vec![b'\r'; 300]),
        ("NUL flood", vec![0; 3000]),
        ("all bytes", (0..=255u8).collect()),
    ];
    for (name, input) in cases {
        for p in [quick_heron(), wren()] {
            let (s, events) = run_case(p.clone(), b"", vec![input.clone()]);
            check_bounds(&p, &s, &events);
            assert!(
                !matches!(s.end_reason, EndReason::IoError { .. }),
                "case {name}: {:?}",
                s.end_reason
            );
        }
    }
}
