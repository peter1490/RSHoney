//! Property tests: arbitrary bytes never panic the parsers, the sniffer, the sans-IO
//! responders, or the full stream dispatcher (HTTP, TLS, SMTP, generic).

mod common;

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use common::*;
use proptest::prelude::*;
use rsh_base::Transport;
use rsh_fakenet::dns::wire::{self, Builder, Question};
use rsh_fakenet::dns::{DnsPolicy, DnsResponder, SinkAddressing, reverse_ip};
use rsh_fakenet::ntp::{NtpPersona, NtpResponder};
use rsh_fakenet::sniff::sniff;
use rsh_fakenet::tls::client_hello_complete;
use rsh_fakenet::{FakeNetConfig, IdleService, PortBehaviour, PortRange, PortRule, StaticResolver};
use tokio::io::AsyncWriteExt;

fn responder() -> &'static DnsResponder {
    static R: OnceLock<DnsResponder> = OnceLock::new();
    R.get_or_init(|| {
        DnsResponder::new(DnsPolicy {
            sink: SinkAddressing::PerName {
                v4_pool: "198.18.0.0/24".parse().unwrap(),
                v6_pool: Some("fd66::/120".parse().unwrap()),
                max_names: 16,
            },
            txt: vec!["x".repeat(300)],
            ..DnsPolicy::default()
        })
    })
}

fn qtype() -> impl Strategy<Value = u16> {
    prop_oneof![
        Just(wire::rtype::A),
        Just(wire::rtype::AAAA),
        Just(wire::rtype::MX),
        Just(wire::rtype::NS),
        Just(wire::rtype::SOA),
        Just(wire::rtype::TXT),
        Just(wire::rtype::PTR),
        Just(wire::rtype::ANY),
        Just(wire::rtype::AXFR),
        any::<u16>(),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2_000))]

    #[test]
    fn dns_parser_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
        let _ = wire::parse_message(&bytes);
        let _ = wire::read_name(&bytes, 0);
        let _ = wire::read_name(&bytes, 12);
    }

    #[test]
    fn dns_responder_never_panics_and_bounds_udp(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
        let out = responder().respond(&bytes, Transport::Udp);
        if let Some(resp) = &out.response {
            prop_assert!(resp.len() <= 1_232);
            prop_assert!(wire::parse_header(resp).unwrap().is_response());
        }
        let _ = responder().respond(&bytes, Transport::Tcp);
    }

    #[test]
    fn dns_structured_queries_roundtrip(
        labels in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 1..20), 1..6),
        qt in qtype(),
        qclass in prop_oneof![Just(1u16), Just(3u16), Just(255u16)],
        id in any::<u16>(),
        flags in any::<u16>(),
    ) {
        // Build a query whose name has arbitrary label bytes.
        let mut q = id.to_be_bytes().to_vec();
        q.extend_from_slice(&(flags & 0x7fff).to_be_bytes());
        q.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
        for l in &labels {
            q.push(l.len() as u8);
            q.extend_from_slice(l);
        }
        q.push(0);
        q.extend_from_slice(&qt.to_be_bytes());
        q.extend_from_slice(&qclass.to_be_bytes());
        let parsed = wire::parse_message(&q).unwrap();
        prop_assert_eq!(parsed.questions[0].name.labels(), &labels[..]);
        let out = responder().respond(&q, Transport::Udp);
        let resp = out.response.expect("queries are answered");
        let r = wire::parse_message(&resp).unwrap();
        prop_assert_eq!(r.header.id, id);
        let _ = reverse_ip(&parsed.questions[0].name);
    }

    #[test]
    fn builder_output_always_parses(name in "[a-z0-9]{1,20}(\\.[a-z0-9]{1,20}){0,4}", qt in qtype()) {
        let mut b = Builder::new(1, 0);
        b.question(&Question { name: wire::Name::parse(&name).unwrap(), qtype: qt, qclass: 1 });
        let m = wire::parse_message(&b.finish()).unwrap();
        prop_assert_eq!(m.questions[0].name.to_presentation(), name);
    }

    #[test]
    fn sniffer_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..80)) {
        let _ = sniff(&bytes);
    }

    #[test]
    fn ntp_never_panics_or_amplifies(bytes in proptest::collection::vec(any::<u8>(), 0..200)) {
        let r = NtpResponder::new(NtpPersona::default());
        let out = r.handle(&bytes, std::time::SystemTime::UNIX_EPOCH);
        if let Some(reply) = out.reply {
            prop_assert!(reply.len() <= bytes.len());
        }
    }

    #[test]
    fn client_hello_framing_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
        let _ = client_hello_complete(&bytes);
        let mut tls = vec![0x16, 0x03, 0x01];
        tls.extend_from_slice(&bytes);
        let _ = client_hello_complete(&tls);
    }

    #[test]
    fn forbidden_address_check_never_panics(v6 in any::<u128>(), v4 in any::<u32>()) {
        let _ = rsh_fakenet::fetch::check_address(IpAddr::V6(v6.into()));
        let _ = rsh_fakenet::fetch::check_address(IpAddr::V4(v4.into()));
    }
}

// ----------------------------------------------------------------------------------------
// Full dispatcher on arbitrary streams.
// ----------------------------------------------------------------------------------------

struct Fuzz {
    rt: tokio::runtime::Runtime,
    harness: &'static Harness,
}

fn fuzz() -> &'static Fuzz {
    static F: OnceLock<Fuzz> = OnceLock::new();
    F.get_or_init(|| {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let mut cfg = FakeNetConfig::default();
        cfg.tcp.sniff_timeout_ms = 30;
        cfg.limits.idle_timeout_ms = 100;
        cfg.limits.max_connection_ms = 2_000;
        cfg.tls.handshake_timeout_ms = 200;
        cfg.tcp.rules = vec![PortRule {
            ports: vec![PortRange::single(25)],
            behaviour: PortBehaviour {
                idle: IdleService::Smtp,
                server_first: true,
                ..PortBehaviour::default()
            },
        }];
        let harness = rt.block_on(async {
            &*Box::leak(Box::new(
                start(cfg, StaticResolver::new(), Arc::default()).await,
            ))
        });
        Fuzz { rt, harness }
    })
}

fn run_stream(port: u16, bytes: Vec<u8>) {
    let f = fuzz();
    f.rt.block_on(async {
        let (mut client, server) = tokio::io::duplex(1 << 16);
        let serve = tokio::spawn(f.harness.handle.serve_tcp(
            Box::new(server),
            "10.9.0.9:1234".parse().unwrap(),
            SocketAddr::new("10.66.0.1".parse().unwrap(), port),
        ));
        let writer = tokio::spawn(async move {
            let _ = client.write_all(&bytes).await;
            let _ = client.shutdown().await;
            // Drain replies so the server never blocks on a full pipe.
            let mut sink = tokio::io::sink();
            let _ = tokio::time::timeout(
                Duration::from_secs(3),
                tokio::io::copy(&mut client, &mut sink),
            )
            .await;
        });
        tokio::time::timeout(Duration::from_secs(5), serve)
            .await
            .expect("dispatcher finished")
            .expect("dispatcher did not panic");
        let _ = writer.await;
    });
}

fn stream_input() -> impl Strategy<Value = Vec<u8>> {
    let tail = proptest::collection::vec(any::<u8>(), 0..400);
    (
        prop_oneof![
            Just(Vec::new()),
            Just(b"GET / HTTP/1.1\r\n".to_vec()),
            Just(b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec()),
            Just(b"POST /x HTTP/1.1\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n".to_vec()),
            Just(b"CONNECT a:1 HTTP/1.1\r\n\r\n".to_vec()),
            Just(vec![0x16, 0x03, 0x01, 0x00, 0x40, 0x01]),
            Just(b"EHLO x\r\nMAIL FROM:<a>\r\nRCPT TO:<b>\r\nDATA\r\n".to_vec()),
            Just(b"AUTH PLAIN\r\n".to_vec()),
            Just(b"NICK a\r\n".to_vec()),
        ],
        tail,
    )
        .prop_map(|(mut head, tail)| {
            head.extend_from_slice(&tail);
            head
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    #[test]
    fn dispatcher_survives_arbitrary_streams(input in stream_input(), smtp_port in any::<bool>()) {
        run_stream(if smtp_port { 25 } else { 8080 }, input);
    }
}
