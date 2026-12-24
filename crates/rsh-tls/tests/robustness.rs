//! Hostile input: arbitrary and mutated bytes never panic, and every limit ends the
//! connection in bounded time and memory.

mod common;

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use common::{chain_template, persona};
use proptest::prelude::*;
use rsh_base::TestEnv;
use rsh_tls::describe::describe_server_bytes;
use rsh_tls::error::TlsErrorKind;
use rsh_tls::hello::ClientHelloInfo;
use rsh_tls::probe::{build_client_hello, jarm_style_probes};
use rsh_tls::{ServerIdentity, TlsError, TlsPersona, cert};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const T0: u64 = 1_767_225_600;

fn identity() -> Arc<ServerIdentity> {
    static ID: OnceLock<Arc<ServerIdentity>> = OnceLock::new();
    ID.get_or_init(|| {
        let env = TestEnv::new(T0, 5);
        let mut keys = Vec::new();
        for f in [
            "illustrative-chain-ecdsa.yaml",
            "illustrative-chain-rsa.yaml",
        ] {
            match cert::generate(&chain_template(f), &env) {
                Ok(c) => keys.extend(c.certified_key()),
                Err(e) => panic!("{f}: {e}"),
            }
        }
        Arc::new(ServerIdentity::multi(keys))
    })
    .clone()
}

/// The interop persona with short limits so hostile cases end quickly.
fn hostile_persona() -> TlsPersona {
    let mut p = persona("illustrative-interop.yaml");
    p.limits.handshake_timeout_ms = 2_000;
    p.limits.max_hang_ms = 500;
    p
}

fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        match tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
        {
            Ok(r) => r,
            Err(e) => panic!("runtime: {e}"),
        }
    })
}

/// Feeds `input` (then EOF) to `accept` and returns the server's output and error.
async fn feed(p: &TlsPersona, input: &[u8], close: bool) -> (Vec<u8>, Option<TlsError>) {
    let (mut client, server_io) = tokio::io::duplex(1 << 16);
    let p = p.clone();
    let id = identity();
    let server = tokio::spawn(async move {
        let env = TestEnv::new(T0, 3);
        rsh_tls::accept(server_io, &p, &id, &env).await.err()
    });
    let input = input.to_vec();
    let writer = async {
        // The server may stop reading early; ignore write errors.
        let _ = client.write_all(&input).await;
        if close {
            let _ = client.shutdown().await;
        }
        let mut out = Vec::new();
        let _ = client.read_to_end(&mut out).await;
        out
    };
    let out = match tokio::time::timeout(Duration::from_secs(10), writer).await {
        Ok(o) => o,
        Err(_) => panic!("server did not finish within 10 s"),
    };
    let err = match tokio::time::timeout(Duration::from_secs(10), server).await {
        Ok(Ok(e)) => e,
        other => panic!("server task: {other:?}"),
    };
    (out, err)
}

fn probe_hellos() -> Vec<Vec<u8>> {
    let env = TestEnv::new(T0, 9);
    jarm_style_probes()
        .iter()
        .map(|s| build_client_hello(s, "localhost", &env))
        .collect()
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    #[test]
    fn client_hello_parser_never_panics(body in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let _ = ClientHelloInfo::parse(&body, 0x0301);
    }

    #[test]
    fn describer_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let d = describe_server_bytes(&bytes);
        let _ = rsh_tls::probe::probe_result(&bytes);
        if let Some(sh) = d.server_hello {
            let _ = (sh.ja3s(), sh.ja4s());
        }
    }

    #[test]
    fn describer_never_panics_on_record_shaped_input(
        ctype in 20u8..25,
        body in proptest::collection::vec(any::<u8>(), 0..1024),
    ) {
        let mut rec = vec![ctype, 3, 3];
        rec.extend_from_slice(&u16::try_from(body.len()).unwrap_or(0).to_be_bytes());
        rec.extend_from_slice(&body);
        let _ = describe_server_bytes(&rec);
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 128, ..ProptestConfig::default() })]

    #[test]
    fn accept_survives_arbitrary_bytes(input in proptest::collection::vec(any::<u8>(), 0..3000)) {
        let p = hostile_persona();
        let (_, err) = runtime().block_on(feed(&p, &input, true));
        let err = err.unwrap_or_else(|| panic!("garbage must not complete a handshake"));
        prop_assert!(err.client_bytes.len() <= p.limits.max_captured_bytes as usize);
    }

    #[test]
    fn accept_survives_record_shaped_garbage(
        ctype in prop_oneof![Just(22u8), Just(21u8), Just(20u8), Just(23u8)],
        version in prop_oneof![Just(0x0301u16), Just(0x0303u16), any::<u16>()],
        body in proptest::collection::vec(any::<u8>(), 0..2000),
    ) {
        let mut rec = vec![ctype];
        rec.extend_from_slice(&version.to_be_bytes());
        rec.extend_from_slice(&u16::try_from(body.len()).unwrap_or(0).to_be_bytes());
        rec.extend_from_slice(&body);
        let (_, err) = runtime().block_on(feed(&hostile_persona(), &rec, true));
        prop_assert!(err.is_some());
    }

    #[test]
    fn accept_survives_mutated_hellos(
        which in 0usize..10,
        flips in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..8),
        cut in proptest::option::of(any::<prop::sample::Index>()),
    ) {
        let hellos = probe_hellos();
        let mut h = hellos.get(which).cloned().unwrap_or_default();
        for (i, b) in &flips {
            if !h.is_empty() {
                let idx = i.index(h.len());
                if let Some(x) = h.get_mut(idx) {
                    *x ^= b | 1;
                }
            }
        }
        if let Some(c) = cut {
            let n = c.index(h.len().max(1));
            h.truncate(n);
        }
        // Either a clean failure or (rarely, for harmless flips) a ServerHello flight followed
        // by a failure when the client goes away. Never a panic or a hang.
        let (_, err) = runtime().block_on(feed(&hostile_persona(), &h, true));
        prop_assert!(err.is_some());
    }

    #[test]
    fn mutated_hello_split_across_records_is_handled(
        which in 0usize..10,
        split in 1usize..200,
    ) {
        // Valid hello, but fragmented into several handshake records at an arbitrary point.
        let hellos = probe_hellos();
        let rec = hellos.get(which).cloned().unwrap_or_default();
        let msg = rec.get(5..).unwrap_or(&[]).to_vec();
        let split = split.min(msg.len().saturating_sub(1)).max(1);
        let mut input = Vec::new();
        for part in [&msg[..split], &msg[split..]] {
            input.extend_from_slice(&[22, 3, 1]);
            input.extend_from_slice(&u16::try_from(part.len()).unwrap_or(0).to_be_bytes());
            input.extend_from_slice(part);
        }
        let (out, _) = runtime().block_on(feed(&persona("illustrative-modern.yaml"), &input, true));
        let d = describe_server_bytes(&out);
        // Probes that the persona answers must still be answered when fragmented.
        let whole = runtime().block_on(feed(&persona("illustrative-modern.yaml"), &rec, true)).0;
        prop_assert_eq!(
            describe_server_bytes(&whole).server_hello.map(|s| s.cipher_suite),
            d.server_hello.map(|s| s.cipher_suite)
        );
    }
}

#[tokio::test]
async fn oversized_record_is_rejected_quickly() {
    let (out, err) = feed(&hostile_persona(), &[22, 3, 1, 0xff, 0xff], false).await;
    let err = err.unwrap_or_else(|| panic!("expected an error"));
    assert!(
        matches!(err.kind, TlsErrorKind::BadRecord { .. }),
        "{:?}",
        err.kind
    );
    // Default reaction: record_overflow alert.
    assert_eq!(
        describe_server_bytes(&out)
            .alerts
            .first()
            .map(|a| a.description.0),
        Some(22)
    );
}

#[tokio::test]
async fn empty_record_flood_is_bounded() {
    let p = hostile_persona();
    let mut input = Vec::new();
    for _ in 0..(p.limits.max_empty_records + 10) {
        input.extend_from_slice(&[22, 3, 1, 0, 0]);
    }
    let (_, err) = feed(&p, &input, false).await;
    assert!(err.is_some_and(|e| matches!(e.kind, TlsErrorKind::BadRecord { .. })));
}

#[tokio::test]
async fn huge_handshake_length_is_rejected_without_allocating() {
    // A ClientHello header announcing 16 MiB - 1, followed by a little data.
    let mut input = vec![22, 3, 1, 0, 8, 1, 0xff, 0xff, 0xff];
    input.extend_from_slice(&[0u8; 4]);
    let (_, err) = feed(&hostile_persona(), &input, false).await;
    let err = err.unwrap_or_else(|| panic!("expected an error"));
    assert!(
        !matches!(err.kind, TlsErrorKind::Timeout),
        "must fail on the length, not time out: {:?}",
        err.kind
    );
}

#[tokio::test]
async fn many_small_handshake_records_are_bounded() {
    // A hello trickled one byte per record would need thousands of records.
    let hello = probe_hellos().into_iter().next().unwrap_or_default();
    let msg = hello.get(5..).unwrap_or(&[]).to_vec();
    let mut input = Vec::new();
    for b in msg.iter().cycle().take(5_000) {
        input.extend_from_slice(&[22, 3, 1, 0, 1, *b]);
    }
    let p = hostile_persona();
    let (_, err) = feed(&p, &input, false).await;
    // The real hello is only ~400 bytes, so this one completes the message within the
    // record limit; the point is that the server neither panics nor reads forever.
    let _ = err;
    let mut q = p.clone();
    q.limits.max_handshake_records = 16;
    let (_, err) = feed(&q, &input, false).await;
    assert!(err.is_some_and(|e| matches!(e.kind, TlsErrorKind::BadRecord { .. })));
}

#[tokio::test(start_paused = true)]
async fn silent_client_times_out() {
    let p = hostile_persona();
    let (client, server_io) = tokio::io::duplex(1024);
    let id = identity();
    let start = tokio::time::Instant::now();
    let env = TestEnv::new(T0, 1);
    let res = rsh_tls::accept(server_io, &p, &id, &env).await;
    let err = res.err().unwrap_or_else(|| panic!("expected a timeout"));
    assert!(matches!(err.kind, TlsErrorKind::Timeout), "{:?}", err.kind);
    let waited = start.elapsed();
    assert!(waited >= Duration::from_millis(p.limits.handshake_timeout_ms));
    assert!(waited < Duration::from_millis(p.limits.handshake_timeout_ms + 2_000));
    drop(client);
}

#[tokio::test(start_paused = true)]
async fn hang_reaction_is_bounded() {
    let mut p = hostile_persona();
    p.reactions.not_tls = rsh_tls::Reaction::Hang { max_ms: 60_000 };
    p.limits.max_hang_ms = 1_000;
    let (mut client, server_io) = tokio::io::duplex(1024);
    let id = identity();
    let env = TestEnv::new(T0, 1);
    let _ = client.write_all(b"SSH-2.0-probe\r\n").await;
    let start = tokio::time::Instant::now();
    let res = rsh_tls::accept(server_io, &p, &id, &env).await;
    assert!(res.is_err());
    let waited = start.elapsed();
    assert!(waited >= Duration::from_millis(900), "{waited:?}");
    assert!(
        waited <= Duration::from_millis(1_500),
        "hang must be capped by limits.max_hang_ms: {waited:?}"
    );
}

#[tokio::test]
async fn sslv2_hello_is_recognised() {
    // SSLv2-compatible ClientHello header: 2-byte length with the top bit set, type 1.
    let input = [
        0x80, 0x2e, 0x01, 0x03, 0x01, 0x00, 0x15, 0x00, 0x00, 0x00, 0x10,
    ];
    let (out, err) = feed(&hostile_persona(), &input, true).await;
    assert!(out.is_empty(), "default reaction is a silent close");
    assert!(err.is_some_and(|e| matches!(e.kind, TlsErrorKind::Sslv2Hello)));
}

#[test]
fn persona_fixtures_round_trip_and_validate() {
    for f in [
        "illustrative-interop.yaml",
        "illustrative-modern.yaml",
        "illustrative-legacy-appliance.yaml",
    ] {
        let text = common::fixture(f);
        assert!(
            text.starts_with("# UNVERIFIED — not captured from a reference system"),
            "{f}"
        );
        let p = persona(f);
        let warnings = match p.validate() {
            Ok(w) => w,
            Err(e) => panic!("{f}: {e}"),
        };
        assert!(warnings.is_empty(), "{f}: {warnings:?}");
        let json = serde_json::to_string(&p).unwrap_or_default();
        let back: TlsPersona = serde_json::from_str(&json).unwrap_or_else(|e| panic!("{f}: {e}"));
        assert_eq!(back, p, "{f}");
        let yaml = serde_yaml_ng::to_string(&p).unwrap_or_default();
        let back: TlsPersona =
            serde_yaml_ng::from_str(&yaml).unwrap_or_else(|e| panic!("{f}: {e}"));
        assert_eq!(back, p, "{f}");
    }
}

#[test]
fn invalid_personas_are_refused() {
    let mut p = persona("illustrative-modern.yaml");
    p.versions.clear();
    assert!(p.validate().is_err());
    let mut p = persona("illustrative-modern.yaml");
    p.server_hello
        .tls12_extensions
        .push(rsh_tls::ExtensionRule::new(13172)); // next_protocol_negotiation
    assert!(
        p.validate().is_err(),
        "unimplemented behaviour must be refused, not faked"
    );
    // encrypt_then_mac is implemented for TLS ≤ 1.2 alone and carries no data.
    let mut p = persona("illustrative-modern.yaml");
    p.server_hello
        .tls13_extensions
        .push(rsh_tls::ExtensionRule::new(22));
    assert!(p.validate().is_err(), "encrypt_then_mac in TLS 1.3");
    let mut p = persona("illustrative-modern.yaml");
    let mut with_data = rsh_tls::ExtensionRule::new(22);
    with_data.data = Some(vec![1]);
    p.server_hello.tls12_extensions.push(with_data);
    assert!(p.validate().is_err(), "encrypt_then_mac with data");
    let mut p = persona("illustrative-modern.yaml");
    p.cipher_suites.push(rsh_tls::codes::CipherSuite(0x009e)); // DHE: not implemented
    let w = p.validate().unwrap_or_default();
    assert!(!w.is_empty(), "unimplemented suite must be reported");
    let mut p = persona("illustrative-modern.yaml");
    p.records.max_fragment = 10;
    assert!(p.validate().is_err());
}

#[tokio::test]
async fn invalid_persona_fails_before_reading() {
    let mut p = persona("illustrative-modern.yaml");
    p.versions.clear();
    let (_, err) = feed(
        &p,
        &probe_hellos().into_iter().next().unwrap_or_default(),
        true,
    )
    .await;
    assert!(err.is_some_and(|e| matches!(e.kind, TlsErrorKind::InvalidPersona { .. })));
}
