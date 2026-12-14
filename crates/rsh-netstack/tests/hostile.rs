//! Hostile input: arbitrary bytes and arbitrary well-formed segments never panic the stack and
//! never push it past its limits.

mod common;

use std::time::Duration;

use proptest::prelude::*;
use rsh_netstack::wire::{icmp, ipv4, tcp, udp};
use rsh_netstack::{NetPersona, Stack, StackLimits, osprobe};

use common::{DECOY, OPEN_TCP, OPEN_UDP, PROBER};

fn limits() -> StackLimits {
    StackLimits {
        max_connections: 24,
        max_half_open: 12,
        max_half_open_per_source: 6,
        max_connections_per_source: 16,
        max_time_wait: 8,
        max_reassembly_segments: 8,
        max_buffered_bytes: 256 * 1024,
        max_events_per_call: 64,
        rate_limit_buckets: 16,
        max_transmit_per_call: 64,
    }
}

fn stacks() -> Vec<Stack> {
    ["illustrative-alpha", "illustrative-beta"]
        .iter()
        .map(|n| common::stack_with(common::persona(n), DECOY, common::surface(), limits(), 11))
        .collect()
}

fn check_bounds(s: &Stack) {
    let l = limits();
    assert!(s.connection_count() <= l.max_connections + l.max_time_wait);
    assert!(s.half_open_count() <= l.max_half_open);
    assert!(s.buffered_bytes() <= l.max_buffered_bytes);
}

/// One input to the stack.
#[derive(Debug, Clone)]
enum Input {
    Raw(Vec<u8>),
    Tcp {
        src_port: u16,
        to_open: bool,
        seq: u32,
        ack: u32,
        flags: u8,
        x2: u8,
        window: u16,
        urgent: u16,
        options: Vec<u8>,
        payload: Vec<u8>,
    },
    Udp {
        to_open: bool,
        payload: Vec<u8>,
    },
    Icmp {
        kind: u8,
        code: u8,
        rest: [u8; 4],
        data: Vec<u8>,
    },
    Wait(u16),
}

fn input() -> impl Strategy<Value = Input> {
    prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..120).prop_map(Input::Raw),
        (
            40_000u16..40_008,
            any::<bool>(),
            any::<u32>(),
            any::<u32>(),
            any::<u8>(),
            0u8..16,
            any::<u16>(),
            any::<u16>(),
            proptest::collection::vec(any::<u8>(), 0..40),
            proptest::collection::vec(any::<u8>(), 0..300),
        )
            .prop_map(
                |(src_port, to_open, seq, ack, flags, x2, window, urgent, options, payload)| {
                    Input::Tcp {
                        src_port,
                        to_open,
                        seq,
                        ack,
                        flags,
                        x2,
                        window,
                        urgent,
                        options,
                        payload,
                    }
                }
            ),
        (
            any::<bool>(),
            proptest::collection::vec(any::<u8>(), 0..200)
        )
            .prop_map(|(to_open, payload)| Input::Udp { to_open, payload }),
        (
            any::<u8>(),
            any::<u8>(),
            any::<[u8; 4]>(),
            proptest::collection::vec(any::<u8>(), 0..100)
        )
            .prop_map(|(kind, code, rest, data)| Input::Icmp {
                kind,
                code,
                rest,
                data
            }),
        any::<u16>().prop_map(Input::Wait),
    ]
}

fn render(i: &Input) -> Option<Vec<u8>> {
    let ip = |protocol: u8, payload: &[u8]| {
        ipv4::build(
            &ipv4::Ipv4Out {
                tos: 0,
                id: 1,
                df: false,
                ttl: 64,
                protocol,
                src: PROBER,
                dst: DECOY,
            },
            payload,
        )
    };
    match i {
        Input::Raw(b) => Some(b.clone()),
        Input::Tcp {
            src_port,
            to_open,
            seq,
            ack,
            flags,
            x2,
            window,
            urgent,
            options,
            payload,
        } => {
            let mut opts = options.clone();
            opts.truncate(40);
            while opts.len() % 4 != 0 {
                opts.push(0);
            }
            let seg = tcp::build(
                &tcp::TcpOut {
                    src_port: *src_port,
                    dst_port: if *to_open { OPEN_TCP } else { 7 },
                    seq: *seq,
                    ack: *ack,
                    x2: *x2,
                    flags: tcp::TcpFlags(*flags),
                    window: *window,
                    urgent: *urgent,
                    options: &opts,
                    payload,
                },
                PROBER.into(),
                DECOY.into(),
            );
            Some(ip(ipv4::proto::TCP, &seg))
        }
        Input::Udp { to_open, payload } => {
            let d = udp::build(
                5353,
                if *to_open { OPEN_UDP } else { 9 },
                payload,
                PROBER.into(),
                DECOY.into(),
            );
            Some(ip(ipv4::proto::UDP, &d))
        }
        Input::Icmp {
            kind,
            code,
            rest,
            data,
        } => Some(ip(
            ipv4::proto::ICMP,
            &icmp::build(*kind, *code, *rest, data),
        )),
        Input::Wait(_) => None,
    }
}

fn drive(s: &mut Stack, inputs: &[Input]) {
    let mut now = Duration::from_secs(1);
    let mut buf = [0u8; 512];
    for i in inputs {
        match render(i) {
            Some(p) => {
                let a = s.handle_packet(now, &p);
                assert!(a.events.len() <= limits().max_events_per_call + 1);
                assert!(a.transmit.len() <= limits().max_transmit_per_call);
            }
            None => {
                if let Input::Wait(ms) = i {
                    now += Duration::from_millis(u64::from(*ms) * 10);
                }
                let _ = s.poll(now);
            }
        }
        // The application accepts, reads, writes and sometimes closes.
        while let Some(acc) = s.accept(OPEN_TCP) {
            let _ = s.send(acc.conn, b"220 ready\r\n");
            let _ = s.recv(acc.conn, &mut buf);
            if acc.conn % 3 == 0 {
                s.close(acc.conn);
            }
        }
        check_bounds(s);
    }
    // Everything eventually drains.
    let mut guard = 0;
    while let Some(t) = s.next_poll() {
        guard += 1;
        if guard > 100_000 {
            panic!("timers never settle");
        }
        let _ = s.poll(t.max(now));
        now = t.max(now);
        check_bounds(s);
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    #[test]
    fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..1600)) {
        for mut s in stacks() {
            let _ = s.handle_packet(Duration::from_secs(1), &bytes);
            check_bounds(&s);
        }
        let _ = ipv4::parse(&bytes);
        let _ = tcp::parse(&bytes);
        let _ = tcp::parse_options(&bytes);
        let _ = udp::parse(&bytes);
        let _ = icmp::parse(&bytes);
        let _ = osprobe::option_string(&bytes);
    }

    #[test]
    fn arbitrary_bytes_with_a_valid_ipv4_header_never_panic(
        proto in prop_oneof![Just(1u8), Just(6u8), Just(17u8), any::<u8>()],
        payload in proptest::collection::vec(any::<u8>(), 0..400),
    ) {
        let pkt = ipv4::build(
            &ipv4::Ipv4Out { tos: 0, id: 7, df: true, ttl: 3, protocol: proto, src: PROBER, dst: DECOY },
            &payload,
        );
        for mut s in stacks() {
            let _ = s.handle_packet(Duration::from_secs(1), &pkt);
            check_bounds(&s);
        }
    }

    #[test]
    fn arbitrary_packet_sequences_respect_the_limits(
        inputs in proptest::collection::vec(input(), 1..60),
    ) {
        for mut s in stacks() {
            drive(&mut s, &inputs);
        }
    }

    #[test]
    fn segments_against_a_live_connection_never_panic(
        segs in proptest::collection::vec(
            (any::<u8>(), -70_000i64..70_000, -70_000i64..70_000, any::<u16>(),
             proptest::collection::vec(any::<u8>(), 0..1500), proptest::collection::vec(any::<u8>(), 0..40)),
            1..40),
    ) {
        for mut s in stacks() {
            let now = Duration::from_secs(1);
            let a = s.handle_packet(now, &common::syn(40_100, OPEN_TCP, 1_000));
            let synack = a.transmit.first().cloned();
            prop_assume!(synack.is_some());
            let (_, h, _) = common::parse_tcp(&synack.unwrap_or_default());
            let server_next = h.seq.wrapping_add(1);
            let ack = common::tcp_packet(
                (PROBER, 40_100), (DECOY, OPEN_TCP), 1_001, server_next,
                tcp::TcpFlags::ACK, 4000, &[], &[], 64,
            );
            let _ = s.handle_packet(now, &ack);
            let conn = s.accept(OPEN_TCP).map(|a| a.conn);
            if let Some(c) = conn {
                let _ = s.send(c, &[0x41; 3000]);
            }
            let mut t = now;
            for (flags, dseq, dack, window, payload, mut opts) in segs.iter().cloned() {
                opts.truncate(40);
                while opts.len() % 4 != 0 { opts.push(1); }
                let seq = 1_001u32.wrapping_add(dseq as u32);
                let ackn = server_next.wrapping_add(dack as u32);
                let p = common::tcp_packet(
                    (PROBER, 40_100), (DECOY, OPEN_TCP), seq, ackn, flags, window, &opts, &payload, 64,
                );
                t += Duration::from_millis(37);
                let _ = s.handle_packet(t, &p);
                let _ = s.poll(t);
                if let Some(c) = conn {
                    let mut b = [0u8; 700];
                    let _ = s.recv(c, &mut b);
                }
                check_bounds(&s);
            }
            if let Some(c) = conn { s.close(c); }
            let mut guard = 0;
            while let Some(next) = s.next_poll() {
                guard += 1;
                prop_assert!(guard < 100_000, "timers never settle");
                t = t.max(next);
                let _ = s.poll(t);
            }
            prop_assert_eq!(s.connection_count(), 0);
            prop_assert_eq!(s.buffered_bytes(), 0);
        }
    }

    #[test]
    fn arbitrary_persona_text_never_panics(text in "\\PC{0,400}") {
        if let Ok(p) = serde_json::from_str::<NetPersona>(&text) {
            let _ = p.validate();
        }
        if let Ok(p) = serde_yaml_ng::from_str::<NetPersona>(&text) {
            let _ = p.validate();
        }
    }
}
