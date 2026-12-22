//! Arbitrary bytes at each stage of a connection: the engine never panics, keeps its
//! telemetry bounded and always terminates within the persona's session limit.

mod common;

use std::time::Duration;

use common::*;
use num_bigint::BigUint;
use proptest::prelude::*;
use rsh_proto_rdp::codec::credssp::TsRequest;
use rsh_proto_rdp::stdsec::parse_proprietary_certificate;
use rsh_proto_rdp::{
    NtlmSealOptions, NtlmSessionSecurity, RdpEvent, RdpExtensionEvent, RdpPersona, Role,
    SessionSecurity, client_binding,
};
use tokio::io::AsyncWriteExt;

const NLA: &str = "illustrative-windows-server-nla";
const TLS: &str = "illustrative-windows-server-tls";
const STANDARD: &str = "illustrative-windows-server-standard";
/// `ENCRYPTION_METHOD_128BIT` at level 2 and `ENCRYPTION_METHOD_FIPS` at level 4.
const METHODS: [(u32, u32); 2] = [(0x02, 2), (0x10, 4)];

/// The standard-security persona with one method, everything up to the Security Exchange, and
/// the client's Security Exchange PDU: a client random encrypted to the persona's key.
fn standard((method, level): (u32, u32)) -> (RdpPersona, Vec<u8>, Vec<u8>) {
    let mut p = persona(STANDARD);
    let ss = p.standard_security.as_mut().unwrap();
    ss.method_preference = vec![method];
    ss.encryption_level = level;
    let cert = parse_proprietary_certificate(&ss.server_certificate).unwrap();
    let modulus = BigUint::from_bytes_be(&cert.modulus_be);
    let mut encrypted = BigUint::from_bytes_le(&[0x11; 32])
        .modpow(&BigUint::from(cert.public_exponent), &modulus)
        .to_bytes_le();
    encrypted.resize(cert.modulus_be.len() + 8, 0);
    let mut pdu = vec![0x01, 0, 0, 0]; // SEC_EXCHANGE_PKT
    pdu.extend_from_slice(&(encrypted.len() as u32).to_le_bytes());
    pdu.extend_from_slice(&encrypted);
    let before = [
        connection_request(Some("alice"), None),
        connect_initial(0),
        erect_domain(),
        attach_user(),
    ]
    .concat();
    (p, before, pdu)
}

/// A client PDU that claims to be protected.
fn protected() -> impl Strategy<Value = Vec<u8>> {
    (
        prop_oneof![Just(0x0048u16), Just(0x0848), Just(0x0008), any::<u16>()],
        // A well-formed FIPS header in front of arbitrary blocks, or arbitrary bytes.
        prop_oneof![
            (any::<u8>(), 0usize..6, bytes(16)).prop_map(|(pad, blocks, mac)| {
                let mut b = vec![0x10, 0, 1, pad % 10];
                b.extend(mac.into_iter().chain(std::iter::repeat(0)).take(8));
                b.extend(std::iter::repeat_n(0x5A, blocks * 8));
                b
            }),
            bytes(300),
        ],
    )
        .prop_map(|(flags, body)| {
            let mut pdu = flags.to_le_bytes().to_vec();
            pdu.extend_from_slice(&[0, 0]);
            pdu.extend(body);
            pdu
        })
}

/// Sends `prefix` then `fuzz`, optionally closes, and waits for the engine.
fn drive(persona: RdpPersona, prefix: Vec<u8>, fuzz: Vec<u8>, close: bool) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    let limit =
        Duration::from_millis(persona.timeouts.session_total_ms + persona.timeouts.shutdown_ms + 1);
    rt.block_on(async move {
        let rec = Recorder::new();
        let (mut c, server) = start(persona, rec.clone());
        let began = tokio::time::Instant::now();
        c.send(&prefix).await;
        c.send(&fuzz).await;
        // Half-close: the engine reads the end of the stream and can still send its replies,
        // so that it gets as far as the fuzzed bytes.
        if close {
            c.io.shutdown().await.unwrap();
        }
        let summary = server
            .await
            .expect("engine panicked")
            .expect("engine error");
        assert!(began.elapsed() <= limit, "took {:?}", began.elapsed());
        drop(c);
        let events = rec.events();
        assert!(events.len() <= 64, "{} events", events.len());
        assert_eq!(
            summary.anomalies as usize,
            events
                .iter()
                .filter(|e| matches!(e, RdpEvent::Anomaly { .. }))
                .count()
        );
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
    prop::collection::vec((any::<usize>(), any::<u8>()), 1..6)
}

fn nla_first_leg() -> Vec<u8> {
    [
        connection_request(Some("alice"), Some(0x03)),
        ts_request_bytes(&TsRequest {
            version: 6,
            nego_tokens: vec![b"NTLMSSP\0\x01\0\0\0".to_vec()],
            ..TsRequest::default()
        }),
    ]
    .concat()
}

/// Everything up to (excluding) `authInfo`, plus the sealed `authInfo` carrying `plain`.
fn nla_with_auth_info(plain: &[u8]) -> Vec<u8> {
    let mut sec = NtlmSessionSecurity::new(&SESSION_KEY, Role::Client, NtlmSealOptions::CREDSSP);
    let nonce = [3u8; 32];
    let leg2 = ts_request_bytes(&TsRequest {
        version: 6,
        nego_tokens: vec![[b"NTLMSSP\0\x03".as_slice(), b"alice|Winter2026!"].concat()],
        pub_key_auth: Some(sec.wrap(&client_binding(6, &nonce, &test_public_key()))),
        client_nonce: Some(nonce.to_vec()),
        ..TsRequest::default()
    });
    let creds = ts_request_bytes(&TsRequest {
        version: 6,
        auth_info: Some(sec.wrap(plain)),
        ..TsRequest::default()
    });
    [nla_first_leg(), leg2, creds].concat()
}

fn tls_through_connect() -> Vec<u8> {
    [connection_request(None, Some(0x01)), connect_initial(1)].concat()
}

fn tls_through_attach() -> Vec<u8> {
    [tls_through_connect(), erect_domain(), attach_user()].concat()
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, .. ProptestConfig::default() })]

    #[test]
    fn from_the_first_byte(fuzz in bytes(2048), close in any::<bool>()) {
        drive(persona(NLA), Vec::new(), fuzz, close);
    }

    #[test]
    fn tpkt_framed_connection_request(fuzz in bytes(300), close in any::<bool>()) {
        drive(persona(TLS), Vec::new(), tpkt(&fuzz), close);
    }

    #[test]
    fn mutated_connection_request(e in edits(), close in any::<bool>()) {
        let cr = connection_request(Some("x"), Some(0x0b));
        drive(persona(NLA), Vec::new(), mutate(&cr, &e, None), close);
    }

    #[test]
    fn credssp_stream(fuzz in bytes(2048), close in any::<bool>()) {
        drive(persona(NLA), connection_request(None, Some(0x03)), fuzz, close);
    }

    #[test]
    fn credssp_der_framed(body in bytes(1024), close in any::<bool>()) {
        let mut der = vec![0x30, 0x82];
        der.extend_from_slice(&(body.len() as u16).to_be_bytes());
        der.extend_from_slice(&body);
        drive(persona(NLA), connection_request(None, Some(0x03)), der, close);
    }

    #[test]
    fn credssp_second_leg(fuzz in bytes(1024), close in any::<bool>()) {
        drive(persona(NLA), nla_first_leg(), fuzz, close);
    }

    #[test]
    fn decrypted_ts_credentials(plain in bytes(512), close in any::<bool>()) {
        drive(persona(NLA), Vec::new(), nla_with_auth_info(&plain), close);
    }

    #[test]
    fn mutated_ts_credentials(e in edits(), close in any::<bool>()) {
        let plain = mutate(&password_ts_credentials("CORP", "alice", "pw"), &e, None);
        drive(persona(NLA), Vec::new(), nla_with_auth_info(&plain), close);
    }

    #[test]
    fn mcs_connect_stream(fuzz in bytes(2048), close in any::<bool>()) {
        drive(persona(TLS), connection_request(None, Some(0x01)), fuzz, close);
    }

    #[test]
    fn mutated_connect_initial(e in edits(), cut in any::<Option<usize>>(), close in any::<bool>()) {
        let ci = mutate(&connect_initial(1)[7..], &e, cut);
        drive(persona(TLS), connection_request(None, Some(0x01)), data(&ci), close);
    }

    #[test]
    fn mcs_domain_stream(fuzz in bytes(2048), close in any::<bool>()) {
        drive(persona(TLS), tls_through_connect(), fuzz, close);
    }

    #[test]
    fn mcs_domain_pdus(pdus in prop::collection::vec(bytes(64), 1..80), close in any::<bool>()) {
        let framed: Vec<u8> = pdus.iter().flat_map(|p| data(p)).collect();
        drive(persona(TLS), tls_through_connect(), framed, close);
    }

    #[test]
    fn client_info_payload(payload in bytes(1500), close in any::<bool>()) {
        drive(persona(TLS), tls_through_attach(), send_data_request(1007, 1003, &payload), close);
    }

    #[test]
    fn mutated_client_info(e in edits(), cut in any::<Option<usize>>(), close in any::<bool>()) {
        let info = mutate(&client_info_pdu("CORP", "alice", "Winter2026!"), &e, cut);
        drive(persona(TLS), tls_through_attach(), send_data_request(1007, 1003, &info), close);
    }

    #[test]
    fn mutated_security_exchange(m in 0usize..2, e in edits(), cut in any::<Option<usize>>(), close in any::<bool>()) {
        let (p, before, exchange) = standard(METHODS[m]);
        let exchange = mutate(&exchange, &e, cut);
        drive(p, before, send_data_request(1007, 1003, &exchange), close);
    }

    #[test]
    fn protected_pdus(m in 0usize..2, pdus in prop::collection::vec(protected(), 1..4), close in any::<bool>()) {
        let (p, before, exchange) = standard(METHODS[m]);
        let prefix = [before, send_data_request(1007, 1003, &exchange)].concat();
        let fuzz: Vec<u8> = pdus.iter().flat_map(|pdu| send_data_request(1007, 1003, pdu)).collect();
        drive(p, prefix, fuzz, close);
    }

    #[test]
    fn after_the_ending(fuzz in bytes(512)) {
        let full = [
            tls_through_attach(),
            send_data_request(1007, 1003, &client_info_pdu("", "alice", "Winter2026!")),
        ]
        .concat();
        drive(persona(TLS), full, fuzz, false);
    }
}

/// The fuzz above reaches the protected-PDU parsers: the Security Exchange is accepted and a
/// wrong MAC is what ends the connection.
#[tokio::test(start_paused = true)]
async fn standard_security_fuzz_reaches_the_mac_check() {
    for m in METHODS {
        let (p, before, exchange) = standard(m);
        let rec = Recorder::new();
        let (mut c, server) = start(p, rec.clone());
        let mut pdu = vec![0x48, 0, 0, 0, 0x10, 0, 1, 0];
        pdu.extend_from_slice(&[0; 8 + 64]);
        let all = [
            before,
            send_data_request(1007, 1003, &exchange),
            send_data_request(1007, 1003, &pdu),
        ]
        .concat();
        c.send(&all).await;
        c.io.shutdown().await.unwrap();
        server.await.unwrap().unwrap();
        let extensions = rec.extensions();
        assert!(
            extensions
                .iter()
                .any(|e| matches!(e, RdpExtensionEvent::SecurityExchange { .. })),
            "{m:?}: {:?}",
            rec.events()
        );
        assert!(
            extensions
                .iter()
                .any(|e| matches!(e, RdpExtensionEvent::MacMismatch { .. })),
            "{m:?}: {:?}",
            rec.events()
        );
    }
}
