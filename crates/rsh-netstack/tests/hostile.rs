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

/// The persona compiled from a capture of Linux, as the farm loads it.
fn captured() -> NetPersona {
    let text = include_str!("../../../profiles/tcpip/linux-6.18/persona.yaml");
    serde_yaml_ng::with::singleton_map_recursive::deserialize(
        serde_yaml_ng::Deserializer::from_str(text),
    )
    .expect("the captured persona")
}

fn stacks() -> Vec<Stack> {
    ["illustrative-alpha", "illustrative-beta"]
        .iter()
        .map(|n| common::persona(n))
        .chain(std::iter::once(captured()))
        .map(|p| common::stack_with(p, DECOY, common::surface(), limits(), 11))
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

// ---------------------------------------------------------------------------------------------
// Every optional mechanism switched on
// ---------------------------------------------------------------------------------------------

const DECOY6: std::net::Ipv6Addr = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x20);
const PROBER6: std::net::Ipv6Addr = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9);

fn everything_on(cookies_always: bool) -> Stack {
    let yaml = |text: &str| -> serde_yaml_ng::Value { serde_yaml_ng::from_str(text).unwrap() };
    let typed = serde_yaml_ng::with::singleton_map_recursive::deserialize::<
        rsh_netstack::persona::Ipv6Behaviour,
        _,
    >(serde_yaml_ng::Deserializer::from_str(include_str!(
        "fixtures/illustrative-ipv6.yaml"
    )));
    let mut v6 = typed.expect("ipv6 fixture");
    v6.path_mtu_discovery = true;
    v6.fragment_errors = true;
    v6.flow_label = rsh_netstack::persona::FlowLabelRule::PerConnection;
    v6.default_peer_mss = Some(1220);
    v6.cookie_mss_table = Some(vec![1220, 1420]);
    v6.options = Some(rsh_netstack::persona::Ipv6OptionSpec {
        recognised: vec![5],
        max_padding: Some(7),
        zero_padding: true,
        max_options: Some(8),
        report_small_jumbo: true,
    });
    v6.silent_next_headers = vec![136];
    v6.unprocessed_headers = vec![51];
    v6.silent_routing_types = Some(vec![2, 3, 4]);
    let mut p = common::persona("illustrative-alpha");
    v6.fragments = v6.fragments.map(|mut f| {
        f.empty_discards = true;
        f.combine_ecn = true;
        f.overlap = rsh_netstack::persona::OverlapPolicy::DiscardPartial;
        f
    });
    p.ip.fragments = v6.fragments;
    p.ip.mtu = Some(576);
    p.ip.path_mtu = Some(rsh_netstack::persona::PathMtuSpec {
        min_mtu: 68,
        lifetime_ms: 500,
        clear_df_below_min: true,
        udp_any_port: true,
        quote_next_byte: false,
        renew_after_half: false,
        advertise_learned: false,
        keep_df_on_syn_ack: true,
    });
    p.ipv6 = Some(v6);
    p.tcp.connection.sack_recovery = true;
    p.tcp.connection.newreno = true;
    p.tcp.connection.nagle = true;
    p.tcp.connection.data_after_close = rsh_netstack::persona::DataAfterClose::Reset;
    p.tcp.connection.old_ack_limit = rsh_netstack::persona::OldAckLimit::MaxWindowAcked;
    p.tcp.connection.half_open = rsh_netstack::persona::HalfOpenSpec {
        ack_unacceptable: true,
        reset_on_syn: true,
        challenge_rst: true,
        reset_on_rst: false,
        check_tsecr: true,
        ack_echoes_dscp: true,
        ack_number_first: true,
    };
    p.tcp.connection.ignore_data_after_fin = true;
    p.tcp.connection.fin_on_last_data = true;
    p.tcp.connection.retransmit_as_sent = true;
    p.tcp.connection.retransmit_collapse = true;
    p.tcp.connection.ts_recent_from_duplicates = true;
    p.tcp.syn_validation.zero_mss_is_absent = true;
    p.tcp.connection.silent_rst_in_time_wait = true;
    p.tcp.connection.half_window_segments_above = Some(536);
    p.tcp.connection.urgent.out_of_band = true;
    p.tcp.connection.urgent.read_stops_at_mark = true;
    p.tcp.connection.urgent.zero_is_first = true;
    // Every option the captured Linux persona turns on.
    p.tcp.connection.half_open.reset_on_rst = true;
    p.tcp.connection.quick_acks = 4;
    p.tcp.connection.ack_on_read = true;
    p.tcp.connection.interactive_ack = true;
    p.tcp.connection.invalid_ack_interval_ms = 200;
    p.tcp.connection.ignore_unsent_ack = true;
    p.tcp.connection.tail_loss_probe = true;
    p.tcp.connection.probe_floor_ms = 8;
    p.tcp.connection.push_every_segments = 2;
    p.tcp.connection.dsack = true;
    p.tcp.connection.sack_covers_fin = true;
    p.tcp.connection.slow_start_after_idle = true;
    p.tcp.connection.reset_at_sack_edge = true;
    p.tcp.connection.reset_after_peer_fin = true;
    p.tcp.connection.hold_window_limited = true;
    p.tcp.connection.reset_window_current = true;
    p.tcp.connection.reset_with_options = true;
    p.tcp.connection.keepalive_timeout_resets = true;
    p.tcp.connection.delay_fin_ack = true;
    p.tcp.connection.nagle_minshall = true;
    p.tcp.connection.unscaled_window_in_segments = true;
    p.tcp.connection.window_growth = Some(rsh_netstack::persona::WindowGrowth {
        per_segment: 2,
        ceiling: 80_000,
        capacity: 90_000,
        min_segment: 100,
        quick_ack: true,
    });
    p.tcp.connection.rto.sample_handshake = true;
    p.tcp.connection.rto.variance_min_ms = 200;
    p.tcp.syn_validation.ignore_wrong_sized_options = true;
    p.ip.ip_id_generators.insert(
        "ticks".into(),
        rsh_netstack::persona::IpIdMode::PerDestinationTicks {
            hz: 1000,
            buckets: 4,
        },
    );
    p.ip.ip_id_generators.insert(
        "flow".into(),
        rsh_netstack::persona::IpIdMode::PerFlow {
            step: 1,
            buckets: 4,
        },
    );
    p.ip.ip_id = "flow".into();
    p.ip.fragment_ip_id = Some("ticks".into());
    if let Some(f) = p.ip.fragments.as_mut() {
        f.trim_unaligned = true;
    }
    if let Some(m) = p.ip.path_mtu.as_mut() {
        m.advertise_learned = true;
        m.quote_next_byte = true;
        m.renew_after_half = true;
    }
    if let Some(six) = p.ipv6.as_mut() {
        six.mtu = Some(1280);
        six.path_mtu = p.ip.path_mtu.map(|mut m| {
            m.min_mtu = 1280;
            m
        });
        six.header_chain_errors = true;
    }
    p.tcp.syn_data = rsh_netstack::persona::SynDataPolicy::Accept;
    p.tcp.option_filter = Some(rsh_netstack::persona::OptionFilter {
        min_remaining: 5,
        drop_kinds: vec![19, 29],
        drop_bad_length: true,
    });
    let ecn = &mut p.tcp.syn_ack.ecn;
    ecn.setup_reply = rsh_netstack::wire::tcp::TcpFlags(rsh_netstack::wire::tcp::TcpFlags::ECE);
    ecn.mark_data_ect = true;
    ecn.echo_congestion = true;
    ecn.window_on_echo_percent = Some(70);
    ecn.retransmissions_not_ect = true;
    p.tcp.connection.retransmit_into_zero_window = true;
    p.tcp.connection.undo_spurious_recovery = true;
    p.tcp.connection.window_grows_by_acked = true;
    p.tcp.connection.accept_straddling_window = true;
    p.tcp.connection.half_open_icmp_aborts = vec![[3, 0], [3, 1], [11, 0], [12, 0]];
    p.tcp.connection.half_open_icmp6_aborts = vec![[1, 1], [1, 4], [4, 0], [4, 1]];
    p.icmp.silent_protocols = vec![2, 136];
    p.ip.drop_source_routed = true;
    p.ip.report_bad_options = true;
    p.tcp.syn_cookies = serde_yaml_ng::from_value(yaml(&format!(
        "when: {}\nmss_table: [536, 1300, 1440]\ncounter_bits: 5\nmss_bits: 2\nperiod_ms: 1000\n\
         valid_periods: 2\noptions_in_timestamp: true",
        if cookies_always { "always" } else { "overflow" }
    )))
    .expect("cookies");
    p.validate().expect("valid");
    let env: std::sync::Arc<dyn rsh_base::Env> = common::env(3);
    let hosts = [std::net::IpAddr::V4(DECOY), std::net::IpAddr::V6(DECOY6)]
        .into_iter()
        .map(|address| rsh_netstack::HostConfig {
            address,
            persona: std::sync::Arc::new(p.clone()),
            surface: common::surface(),
            uptime_at_origin: Duration::from_secs(1000),
        })
        .collect();
    let config = rsh_netstack::StackConfig {
        hosts,
        limits: limits(),
    };
    Stack::new(config, env).expect("stack")
}

fn packet6(next: u8, body: &[u8]) -> Vec<u8> {
    rsh_netstack::wire::ipv6::build(
        &rsh_netstack::wire::ipv6::Ipv6Out {
            traffic_class: 0,
            flow_label: 1,
            next_header: next,
            hop_limit: 255,
            src: PROBER6,
            dst: DECOY6,
        },
        body,
    )
}

/// IPv6 with arbitrary (often plausible) extension headers, ICMPv6 and TCP, and IPv4
/// fragments that collide on a few identifiers.
fn mechanism_input() -> impl Strategy<Value = Vec<u8>> {
    let next = prop_oneof![
        Just(0u8),
        Just(6),
        Just(17),
        Just(43),
        Just(44),
        Just(51),
        Just(58),
        Just(60),
        any::<u8>()
    ];
    let extensions = (next.clone(), proptest::collection::vec(any::<u8>(), 0..120))
        .prop_map(|(n, body)| packet6(n, &body));
    let icmp6 = (
        prop_oneof![
            Just(1u8),
            Just(2),
            Just(128),
            Just(134),
            Just(135),
            Just(137)
        ],
        any::<u8>(),
        any::<[u8; 4]>(),
        proptest::collection::vec(any::<u8>(), 0..100),
    )
        .prop_map(|(kind, code, rest, data)| {
            packet6(
                58,
                &rsh_netstack::wire::icmp6::build(PROBER6, DECOY6, kind, code, rest, &data),
            )
        });
    let tcp6 = (
        40_000u16..40_003,
        0u32..5,
        any::<u32>(),
        prop_oneof![
            Just(0x02u8),
            Just(0x10),
            Just(0x18),
            Just(0x38),
            any::<u8>()
        ],
        any::<u16>(),
        proptest::collection::vec(any::<u8>(), 0..40),
        proptest::collection::vec(any::<u8>(), 0..200),
    )
        .prop_map(|(sport, seq, ack, flags, urgent, mut options, payload)| {
            options.truncate(40);
            options.truncate(options.len() / 4 * 4);
            let seg = tcp::build(
                &tcp::TcpOut {
                    src_port: sport,
                    dst_port: OPEN_TCP,
                    seq: 100 + seq,
                    ack,
                    x2: 0,
                    flags: tcp::TcpFlags(flags),
                    window: 2000,
                    urgent,
                    options: &options,
                    payload: &payload,
                },
                PROBER6.into(),
                DECOY6.into(),
            );
            packet6(6, &seg)
        });
    let fragment4 = (
        0u16..4,
        0u16..40,
        any::<bool>(),
        proptest::collection::vec(any::<u8>(), 0..80),
    )
        .prop_map(|(id, units, more, payload)| {
            let mut h = ipv4::build(
                &ipv4::Ipv4Out {
                    tos: 0,
                    id,
                    df: false,
                    ttl: 64,
                    protocol: 17,
                    src: PROBER,
                    dst: DECOY,
                },
                &payload,
            );
            let field = units | if more { 0x2000 } else { 0 };
            h[6..8].copy_from_slice(&field.to_be_bytes());
            h[10..12].fill(0);
            let mut sum: u32 = h[..20]
                .chunks(2)
                .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
                .sum();
            while sum > 0xffff {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            h[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
            h
        });
    let ping4 = (0u8..4, 0usize..3_000).prop_map(|(peer, len)| {
        let src = std::net::Ipv4Addr::new(198, 51, 100, peer);
        v4_from(src, 1, &icmp::build(8, 0, [0, 1, 0, 1], &vec![0x5a; len]))
    });
    // "Fragmentation needed" about anything: bytes of no shape, and quotes that look like
    // packets of the decoy.
    let ours = (
        0u8..4,
        prop_oneof![Just(1u8), Just(6), Just(17), any::<u8>()],
        any::<u8>(),
        proptest::collection::vec(any::<u8>(), 0..24),
    )
        .prop_map(|(peer, protocol, first, l4)| {
            let mut quote = ipv4::build(
                &ipv4::Ipv4Out {
                    tos: 0,
                    id: 1,
                    df: true,
                    ttl: 64,
                    protocol,
                    src: DECOY,
                    dst: std::net::Ipv4Addr::new(198, 51, 100, peer),
                },
                &l4,
            );
            if first % 4 == 0 {
                quote[0] = first;
            }
            quote
        });
    let too_big4 = (
        any::<u16>(),
        prop_oneof![ours, proptest::collection::vec(any::<u8>(), 0..80)],
    )
        .prop_map(|(mtu, quote)| {
            let m = mtu.to_be_bytes();
            let body = icmp::build(3, 4, [0, 0, m[0], m[1]], &quote);
            v4_from(PROBER, 1, &body)
        });
    prop_oneof![extensions, icmp6, tcp6, fragment4, ping4, too_big4]
}

fn v4_from(src: std::net::Ipv4Addr, protocol: u8, body: &[u8]) -> Vec<u8> {
    ipv4::build(
        &ipv4::Ipv4Out {
            tos: 0,
            id: 7,
            df: false,
            ttl: 64,
            protocol,
            src,
            dst: DECOY,
        },
        body,
    )
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    #[test]
    fn every_mechanism_stays_bounded_under_hostile_input(
        packets in proptest::collection::vec(mechanism_input(), 1..80),
        cookies_always in any::<bool>(),
    ) {
        let mut s = everything_on(cookies_always);
        let mut now = Duration::from_secs(1);
        let mut buf = [0u8; 256];
        for p in &packets {
            now += Duration::from_millis(13);
            let a = s.handle_packet(now, p);
            prop_assert!(a.transmit.len() <= limits().max_transmit_per_call);
            while let Some(acc) = s.accept(OPEN_TCP) {
                let _ = s.send(acc.conn, &[7; 3000]);
                let _ = s.recv(acc.conn, &mut buf);
                let _ = s.recv_urgent(acc.conn);
            }
            check_bounds(&s);
            prop_assert!(s.fragment_queue_count() <= s.extended_limits().max_fragment_queues);
        }
        let mut guard = 0;
        while let Some(t) = s.next_poll() {
            guard += 1;
            prop_assert!(guard < 100_000, "timers never settle");
            now = t.max(now);
            let _ = s.poll(now);
        }
        prop_assert_eq!(s.fragment_queue_count(), 0);
    }

    #[test]
    fn ipv6_option_parsing_accepts_any_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..200)) {
        let pkt = packet6(0, &bytes);
        let parsed = rsh_netstack::wire::ipv6::parse(&pkt).expect("built");
        let _ = rsh_netstack::wire::ipv6::check_options(&parsed, 8, &[5]);
    }
}

/// `[type, code, pointer]` of the only ICMPv6 message answering `packet`, if any.
fn icmp6_answer(next: u8, body: &[u8]) -> Option<(u8, u8, u32)> {
    let mut s = everything_on(false);
    let out = s.handle_packet(Duration::from_secs(1), &packet6(next, body));
    let reply = out.transmit.first()?;
    let ip = rsh_netstack::wire::ipv6::parse(reply).expect("a reply");
    let m = ip.payload;
    Some((m[0], m[1], u32::from_be_bytes([m[4], m[5], m[6], m[7]])))
}

#[test]
fn icmpv6_errors_look_past_an_atomic_fragment_and_never_answer_an_error() {
    let option = |kind: u8, next: u8| vec![next, 0, kind, 4, 0, 0, 0, 0];
    let atomic = |next: u8| vec![next, 0, 0, 0, 0, 0, 0, 9];
    let closed = udp::build(5, 9_999, b"hello", PROBER6.into(), DECOY6.into());
    let error = rsh_netstack::wire::icmp6::build(PROBER6, DECOY6, 1, 0, [0; 4], &[0x60; 48]);
    let mut truncated = vec![58, 0, 0, 1, 0, 0, 0, 8];
    truncated.extend_from_slice(&error);

    let unreachable = Some((1, 4, 0));
    assert_eq!(
        icmp6_answer(60, &[option(1, 17), closed.clone()].concat()),
        unreachable
    );
    let past = [atomic(60), option(1, 17), closed.clone()].concat();
    assert_eq!(icmp6_answer(44, &past), unreachable);
    let past = [atomic(60), option(0x7e, 17), closed.clone()].concat();
    assert_eq!(
        icmp6_answer(44, &past),
        None,
        "an option that asks for silence"
    );
    let past = [atomic(60), option(0xbe, 17), closed].concat();
    assert_eq!(icmp6_answer(44, &past), Some((4, 2, 50)));

    // RFC 4443 section 2.4(e): never about an ICMPv6 error message.
    assert_eq!(icmp6_answer(60, &[option(0xbe, 58), error].concat()), None);
    let mut s = everything_on(false);
    s.handle_packet(Duration::from_secs(1), &packet6(44, &truncated));
    let expired = s.poll(Duration::from_secs(200));
    assert!(expired.transmit.is_empty(), "time exceeded about an error");
}
