//! Hostile input for what the captured xrdp persona switched on: the scanning Connection
//! Request parser, framing by first byte, lenient GCC and input decoding, and the held session.
//! Nothing panics, and every connection ends within the persona's session limit.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{Recorder, mutate, persona};
use proptest::prelude::*;
use rsh_base::{ConnInfo, TestEnv};
use rsh_proto_rdp::codec::{activation, gcc, mcs, rdp, x224};
use rsh_proto_rdp::{RdpEvent, RdpExtensionEvent, RdpPersona, serve_connection};
use serde_json::Value;
use tokio::io::AsyncWriteExt;

const PERSONAS: [&str; 4] = ["persona", "persona-tls", "persona-tls-nokey", "persona-rdp"];

fn captured(name: &str) -> RdpPersona {
    persona(&format!("captured-xrdp-0.10.1/{name}"))
}

/// The client bytes of every captured conversation; a stand-in byte where TLS began.
fn client_streams() -> Vec<(String, Vec<u8>)> {
    let path = format!(
        "{}/tests/fixtures/captured-xrdp-0.10.1/transcripts.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    doc["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            let mut stream = Vec::new();
            for e in s["log"].as_array().unwrap() {
                if let Some(c) = e.get("c") {
                    stream.extend(hex::decode(c.as_str().unwrap()).unwrap());
                } else if e.get("tls").is_some() {
                    // What `StandInTls` reads in place of the handshake.
                    stream.push(0x16);
                }
            }
            (s["id"].as_str().unwrap().to_owned(), stream)
        })
        .collect()
}

/// A captured client that went through the finalisation and typed at the login window,
/// without the disconnect it ended with.
fn held_session() -> Vec<u8> {
    let (_, mut stream) = client_streams()
        .into_iter()
        .find(|(id, _)| id == "act-typing")
        .unwrap();
    let goodbye = hex::decode("0300000902f0802180").unwrap();
    while stream.ends_with(&goodbye) {
        stream.truncate(stream.len() - goodbye.len());
    }
    stream
}

/// Feeds `input` to a persona, closes the sending side and waits for the engine.
fn drive(persona: RdpPersona, input: Vec<u8>) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    let limit =
        Duration::from_millis(persona.timeouts.session_total_ms + persona.timeouts.shutdown_ms + 1);
    rt.block_on(async move {
        let rec = Recorder::replaying();
        let (client, server) = tokio::io::duplex(1 << 20);
        let task = tokio::spawn(serve_connection(
            server,
            ConnInfo::for_test(),
            Arc::new(persona),
            rec.clone(),
            Arc::new(TestEnv::default()),
        ));
        let began = tokio::time::Instant::now();
        let (mut read, mut write) = tokio::io::split(client);
        let drain = tokio::spawn(async move {
            let _ = tokio::io::copy(&mut read, &mut tokio::io::sink()).await;
        });
        let _ = write.write_all(&input).await;
        let _ = write.shutdown().await;
        task.await.expect("engine panicked").expect("engine error");
        assert!(began.elapsed() <= limit, "took {:?}", began.elapsed());
        drop(write);
        drain.abort();
        let events = rec.events();
        for e in &events {
            if let RdpEvent::Anomaly { excerpt, .. } = e {
                assert!(excerpt.len() <= 64);
            }
        }
        assert!(matches!(events.last(), Some(RdpEvent::Disconnect { .. })));
    });
}

fn bytes(max: usize) -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(any::<u8>(), 0..max)
}

fn edits() -> impl Strategy<Value = Vec<(usize, u8)>> {
    prop::collection::vec((any::<usize>(), any::<u8>()), 1..8)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, .. ProptestConfig::default() })]

    #[test]
    fn scanned_connection_request_never_panics(
        input in bytes(600),
        flags in bytes(4),
        max in any::<i32>(),
    ) {
        let rules = x224::ScanRules {
            negotiation_flags: flags,
            max_requested_protocols: max,
        };
        let _ = x224::parse_connection_request_scanned(&input, &rules);
        // The same bytes behind a consistent length indicator and code reach the loop.
        let mut tpdu = vec![0, 0xe0, 0, 0, 0, 0, 0];
        tpdu.extend(input.iter().take(240));
        tpdu[0] = u8::try_from(tpdu.len() - 1).unwrap();
        let _ = x224::parse_connection_request_scanned(&tpdu, &rules);
    }

    #[test]
    fn lenient_parsers_never_panic(input in bytes(700), count in any::<u8>()) {
        let _ = gcc::parse_client_data_lenient(&input);
        let _ = mcs::parse_connect_initial_unbounded(&input);
        let _ = mcs::parse_connect_initial_skipping(&input);
        // Behind the Connect-Initial tag, so that the fields are reached.
        let mut wrapped = vec![0x7f, 0x65, 0x82, 0x01, 0x00, 0x04, 0x01, 0x01];
        wrapped.extend(&input);
        let _ = mcs::parse_connect_initial_skipping(&wrapped);
        let reading = mcs::DomainReading {
            opaque_erect_domain: true,
            ignore_send_data_length: true,
        };
        let _ = mcs::parse_domain_pdu_with(&input, reading);
        let _ = rdp::parse_client_info_strings(&input);
        let _ = x224::parse_data_any_eot(&input);
        let _ = activation::parse_slow_input(&input);
        let _ = activation::parse_fast_path_input(&input, count);
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 48, .. ProptestConfig::default() })]

    #[test]
    fn arbitrary_bytes_from_the_first(p in 0usize..4, input in bytes(2048)) {
        drive(captured(PERSONAS[p]), input);
    }

    #[test]
    fn mutated_captured_conversations(
        p in 0usize..4,
        which in any::<prop::sample::Index>(),
        e in edits(),
        cut in any::<Option<usize>>(),
    ) {
        let streams = client_streams();
        let (_, stream) = which.get(&streams);
        drive(captured(PERSONAS[p]), mutate(stream, &e, cut));
    }

    #[test]
    fn arbitrary_bytes_in_a_held_session(input in bytes(2048)) {
        let mut all = held_session();
        all.extend(&input);
        drive(captured("persona"), all);
    }
}

/// The fuzz above starts from a session that is really held.
#[tokio::test(start_paused = true)]
async fn the_held_session_fuzz_starts_past_the_finalisation() {
    let rec = Recorder::replaying();
    let (mut c, server) = common::start(captured("persona"), rec.clone());
    c.send(&held_session()).await;
    c.io.shutdown().await.unwrap();
    server.await.unwrap().unwrap();
    assert!(
        rec.extensions()
            .iter()
            .any(|e| matches!(e, RdpExtensionEvent::ActivationComplete { .. })),
        "{:?}",
        rec.events()
    );
}
