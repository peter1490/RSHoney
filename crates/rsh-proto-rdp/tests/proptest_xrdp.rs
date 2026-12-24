//! Hostile input for what the captured xrdp persona switched on: the scanning Connection
//! Request parser, framing by first byte, lenient GCC and input decoding, and the held session.
//! Nothing panics, and every connection ends within the persona's session limit.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{Recorder, mutate, persona, send_data_request};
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

/// The client bytes of a captured conversation up to the first entry `stop` is true of.
fn stream_until(id: &str, stop: impl Fn(&str) -> bool) -> Vec<u8> {
    let path = format!(
        "{}/tests/fixtures/captured-xrdp-0.10.1/transcripts.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let scenario = doc["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == id)
        .unwrap();
    let mut stream = Vec::new();
    for e in scenario["log"].as_array().unwrap() {
        if let Some(c) = e.get("c").and_then(Value::as_str) {
            if stop(c) {
                break;
            }
            stream.extend(hex::decode(c).unwrap());
        } else if e.get("tls").is_some() {
            stream.push(0x16);
        }
    }
    stream
}

/// A TLS client up to the place of its Client Info PDU: the joins are done.
fn before_client_info() -> Vec<u8> {
    // The first Send Data Request.
    stream_until("ci-tls-on-static-channel", |c| c.get(14..16) == Some("64"))
}

/// A TLS client whose session is held and whose dynamic channel has been opened.
fn dynamic_session() -> Vec<u8> {
    stream_until("dvc-tls-create-ok", |c| c == "0300000902f0802180")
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

    #[test]
    fn arbitrary_pdus_before_client_info(
        fast in prop::collection::vec((any::<u8>(), bytes(64)), 0..3),
        pdus in prop::collection::vec(
            (prop::sample::select(vec![0u16, 1001, 1003, 1005, 1007, 4000]), any::<u8>(), bytes(96)),
            0..12,
        ),
    ) {
        let mut all = before_client_info();
        // Fast-path input may come first: the header octet, the length, the events.
        for (header, events) in fast {
            all.push(header & !0x03);
            all.push(u8::try_from(events.len() + 2).unwrap());
            all.extend(events);
        }
        for (channel, flags, mut data) in pdus {
            // A security header with any flags, so that every branch is reached.
            let mut pdu = vec![flags, 0, 0, 0];
            pdu.append(&mut data);
            all.extend(send_data_request(1007, channel, &pdu));
        }
        drive(captured("persona"), all);
    }

    #[test]
    fn arbitrary_dynamic_channel_data(
        pdus in prop::collection::vec((any::<u8>(), bytes(48)), 0..16),
    ) {
        let mut all = dynamic_session();
        for (first, rest) in pdus {
            let mut body = vec![first];
            body.extend(rest);
            let mut pdu = u32::try_from(body.len()).unwrap().to_le_bytes().to_vec();
            pdu.extend(3u32.to_le_bytes());
            pdu.extend(body);
            all.extend(send_data_request(1007, 1005, &pdu));
        }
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

/// The fuzzes before Client Info and on the dynamic channel start where they say.
#[tokio::test(start_paused = true)]
async fn the_new_fuzzes_start_where_they_say() {
    let rec = Recorder::replaying();
    let (mut c, server) = common::start(captured("persona"), rec.clone());
    let mut all = before_client_info();
    let mut info = vec![0x40, 0, 0, 0];
    info.extend([0u8; 4]);
    info.extend(0x0010u32.to_le_bytes());
    info.extend([0u8; 10]);
    for _ in 0..5 {
        info.extend([0u8; 2]);
    }
    all.extend(send_data_request(1007, 1005, &info));
    c.send(&all).await;
    c.io.shutdown().await.unwrap();
    server.await.unwrap().unwrap();
    assert!(
        rec.events()
            .iter()
            .any(|e| matches!(e, RdpEvent::ClientInfo { .. })),
        "{:?}",
        rec.events()
    );

    let rec = Recorder::replaying();
    let (mut c, server) = common::start(captured("persona"), rec.clone());
    c.send(&dynamic_session()).await;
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
