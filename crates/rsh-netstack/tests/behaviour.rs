//! Packet-level behaviour driven by the persona and the limits: retransmission schedules,
//! client SYN events, filtered ports, flood limits, malformed and unsupported input.

mod common;

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use rsh_netstack::events::{AnomalyKind, LimitKind};
use rsh_netstack::surface::FilteredReply;
use rsh_netstack::wire::tcp::TcpFlags;
use rsh_netstack::wire::{icmp, ipv4, tcp};
use rsh_netstack::{NetEvent, PortState, Stack, StackLimits};

use common::{DECOY, FILTERED_TCP, OPEN_TCP, PROBER};

/// Sends a SYN at `t0` and polls until nothing is scheduled; returns (time, flags) of every
/// packet sent to the prober.
fn handshake_timeline(s: &mut Stack, t0: Duration) -> Vec<(Duration, String)> {
    let mut out = Vec::new();
    let a = s.handle_packet(t0, &common::syn(41_000, OPEN_TCP, 1000));
    for p in a.transmit {
        let (_, h, _) = common::parse_tcp(&p);
        out.push((t0, h.flags.letters()));
    }
    let mut guard = 0;
    while let Some(t) = s.next_poll() {
        guard += 1;
        assert!(guard < 1000, "timers never settle");
        for p in s.poll(t).transmit {
            let (_, h, _) = common::parse_tcp(&p);
            out.push((t, h.flags.letters()));
        }
    }
    out
}

#[test]
fn syn_ack_retransmission_follows_the_persona_schedule() {
    let t0 = Duration::from_secs(10);
    let s = |ms: u64| t0 + Duration::from_millis(ms);

    // Alpha: waits 3 s, 6 s, 12 s, then resets.
    let mut alpha = common::stack("illustrative-alpha", 1);
    let got = handshake_timeline(&mut alpha, t0);
    let want: Vec<(Duration, String)> = vec![
        (s(0), "AS".into()),
        (s(3000), "AS".into()),
        (s(9000), "AS".into()),
        (
            s(21_000),
            common::persona("illustrative-alpha")
                .tcp
                .connection
                .reset_flags
                .letters(),
        ),
    ];
    assert_eq!(got, want);
    assert_eq!(alpha.half_open_count(), 0);

    // Beta: 1, 2, 4, 8, 16, 32 s, then silence.
    let mut beta = common::stack("illustrative-beta", 1);
    let got = handshake_timeline(&mut beta, t0);
    let want: Vec<(Duration, String)> = [0u64, 1000, 3000, 7000, 15_000, 31_000]
        .iter()
        .map(|ms| (s(*ms), "AS".to_owned()))
        .collect();
    assert_eq!(got, want);
    assert_eq!(beta.connection_count(), 0);
}

#[test]
fn every_syn_is_reported_with_the_client_fingerprint() {
    let mut s = common::stack("illustrative-alpha", 2);
    for (port, state) in [
        (OPEN_TCP, PortState::Open),
        (1, PortState::Closed),
        (FILTERED_TCP, PortState::Filtered),
    ] {
        let a = s.handle_packet(Duration::from_secs(1), &common::syn(41_001, port, 77));
        let syn = a
            .events
            .iter()
            .find_map(|e| match e {
                NetEvent::ClientSyn(c) => Some(c.clone()),
                _ => None,
            })
            .expect("client SYN event");
        assert_eq!(syn.port_state, state);
        assert_eq!(syn.ip.ttl, 64);
        assert!(syn.ip.df);
        assert_eq!(syn.window, 64_240);
        assert_eq!(syn.layout, "M,S,T,N,W");
        assert_eq!(syn.mss, Some(1460));
        assert_eq!(syn.window_scale, Some(7));
        assert!(syn.sack_permitted);
        assert_eq!(syn.timestamp, Some((9, 0)));
        assert_eq!(syn.seq, 77);
        assert_eq!(syn.headers.0.len(), 20 + 40, "IP and TCP headers verbatim");
        assert_eq!(syn.peer, SocketAddr::from((PROBER, 41_001)));
    }
}

#[test]
fn filtered_ports_are_silent_or_answer_unreachable() {
    let mut s = common::stack("illustrative-alpha", 3);
    let a = s.handle_packet(
        Duration::from_secs(1),
        &common::syn(41_002, FILTERED_TCP, 1),
    );
    assert!(a.transmit.is_empty());

    let mut surface = common::surface();
    surface.filtered_reply = FilteredReply::Unreachable(icmp::unreach::ADMIN_PROHIBITED);
    let mut s = common::stack_with(
        common::persona("illustrative-alpha"),
        DECOY,
        surface,
        StackLimits::default(),
        3,
    );
    let a = s.handle_packet(
        Duration::from_secs(1),
        &common::syn(41_002, FILTERED_TCP, 1),
    );
    assert_eq!(a.transmit.len(), 1);
    let ip = ipv4::parse(&a.transmit[0]).expect("ip");
    let m = icmp::parse(ip.payload).expect("icmp");
    assert_eq!(
        (m.kind, m.code),
        (
            icmp::kind::DEST_UNREACHABLE,
            icmp::unreach::ADMIN_PROHIBITED
        )
    );
}

#[test]
fn syn_flood_is_bounded_by_the_limits() {
    let limits = StackLimits {
        max_half_open: 40,
        max_half_open_per_source: 8,
        ..StackLimits::default()
    };
    let mut s = common::stack_with(
        common::persona("illustrative-beta"),
        DECOY,
        common::surface(),
        limits,
        4,
    );
    let mut per_source_limited = false;
    for i in 0..100u16 {
        let a = s.handle_packet(
            Duration::from_millis(1000 + u64::from(i)),
            &common::syn(10_000 + i, OPEN_TCP, 5),
        );
        per_source_limited |= a
            .events
            .iter()
            .any(|e| matches!(e, NetEvent::Limit(l) if l.kind == LimitKind::HalfOpenPerSource));
    }
    assert_eq!(s.half_open_count(), 8);
    assert!(per_source_limited);

    let mut global_limited = false;
    for i in 0..200u16 {
        let src = Ipv4Addr::new(192, 0, 2, (i % 250) as u8 + 1);
        let pkt = common::syn_from(src, 20_000 + i, OPEN_TCP, 9);
        let a = s.handle_packet(Duration::from_millis(2000 + u64::from(i)), &pkt);
        global_limited |= a
            .events
            .iter()
            .any(|e| matches!(e, NetEvent::Limit(l) if l.kind == LimitKind::HalfOpen));
    }
    assert_eq!(s.half_open_count(), 40);
    assert!(global_limited);
    // They all expire per the SYN-ACK schedule.
    while let Some(t) = s.next_poll() {
        s.poll(t);
    }
    assert_eq!(s.connection_count(), 0);
}

#[test]
fn malformed_syn_options_follow_the_persona_policy() {
    // MSS option claiming length 9 in an 8-byte options area.
    let opts = [2u8, 9, 5, 0xb4, 1, 1, 1, 1];
    let pkt = common::tcp_packet(
        (PROBER, 41_003),
        (DECOY, OPEN_TCP),
        1,
        0,
        TcpFlags::SYN,
        1024,
        &opts,
        &[],
        64,
    );
    let mut alpha = common::stack("illustrative-alpha", 5);
    let a = alpha.handle_packet(Duration::from_secs(1), &pkt);
    assert_eq!(a.transmit.len(), 1, "alpha accepts");
    let syn_malformed = a
        .events
        .iter()
        .any(|e| matches!(e, NetEvent::ClientSyn(c) if c.options_malformed));
    assert!(syn_malformed);
    let mut beta = common::stack("illustrative-beta", 5);
    assert!(
        beta.handle_packet(Duration::from_secs(1), &pkt)
            .transmit
            .is_empty(),
        "beta drops"
    );
}

#[test]
fn bad_checksums_and_unsupported_input_are_reported_not_answered() {
    let mut s = common::stack("illustrative-alpha", 6);
    let now = Duration::from_secs(1);
    let anomaly = |a: &rsh_netstack::Actions, k: AnomalyKind| {
        a.events
            .iter()
            .any(|e| matches!(e, NetEvent::Anomaly(x) if x.kind == k))
    };

    let mut bad = common::syn(41_004, OPEN_TCP, 1);
    let last = bad.len() - 1;
    bad[last] ^= 0xff;
    let a = s.handle_packet(now, &bad);
    assert!(a.transmit.is_empty());
    assert!(anomaly(&a, AnomalyKind::BadTcpChecksum));

    let mut bad_ip = common::syn(41_004, OPEN_TCP, 1);
    bad_ip[10] ^= 0xff;
    let a = s.handle_packet(now, &bad_ip);
    assert!(a.transmit.is_empty());
    assert!(anomaly(&a, AnomalyKind::BadIpChecksum));

    let mut v6 = vec![0u8; 40];
    v6[0] = 0x60;
    let a = s.handle_packet(now, &v6);
    assert!(a.transmit.is_empty());
    assert!(anomaly(&a, AnomalyKind::Ipv6Unsupported));

    // A first fragment (MF set) of a SYN.
    let mut frag = common::syn(41_004, OPEN_TCP, 1);
    frag[6] |= 0x20;
    frag[10] = 0;
    frag[11] = 0;
    let ck = ipv4_checksum(&frag[..20]);
    frag[10..12].copy_from_slice(&ck.to_be_bytes());
    let a = s.handle_packet(now, &frag);
    assert!(a.transmit.is_empty());
    assert!(anomaly(&a, AnomalyKind::Fragment));

    // Unknown protocol: protocol unreachable quoting the packet.
    let gre = ipv4::build(
        &ipv4::Ipv4Out {
            tos: 0,
            id: 9,
            df: false,
            ttl: 64,
            protocol: 47,
            src: PROBER,
            dst: DECOY,
        },
        &[0u8; 12],
    );
    let a = s.handle_packet(now, &gre);
    assert_eq!(a.transmit.len(), 1);
    let ip = ipv4::parse(&a.transmit[0]).expect("ip");
    let m = icmp::parse(ip.payload).expect("icmp");
    assert_eq!((m.kind, m.code), (icmp::kind::DEST_UNREACHABLE, 2));

    // Alpha does not answer ICMP timestamp requests.
    let ts = icmp::build(icmp::kind::TIMESTAMP, 0, [0, 1, 0, 1], &[0u8; 12]);
    let pkt = ipv4::build(
        &ipv4::Ipv4Out {
            tos: 0,
            id: 10,
            df: false,
            ttl: 64,
            protocol: ipv4::proto::ICMP,
            src: PROBER,
            dst: DECOY,
        },
        &ts,
    );
    assert!(s.handle_packet(now, &pkt).transmit.is_empty());

    // Martian source and unknown destination.
    let martian = common::syn_from(Ipv4Addr::new(127, 0, 0, 1), 1, OPEN_TCP, 1);
    assert!(s.handle_packet(now, &martian).transmit.is_empty());
    let mut other = common::syn(41_005, OPEN_TCP, 1);
    other[19] = 99;
    let ck = {
        other[10] = 0;
        other[11] = 0;
        ipv4_checksum(&other[..20])
    };
    other[10..12].copy_from_slice(&ck.to_be_bytes());
    let a = s.handle_packet(now, &other);
    assert!(a.transmit.is_empty());
    assert!(anomaly(&a, AnomalyKind::UnknownDestination));
}

fn ipv4_checksum(h: &[u8]) -> u16 {
    let mut sum = 0u32;
    for c in h.chunks(2) {
        let w = u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]);
        sum += u32::from(w);
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[test]
fn active_open_syn_matches_the_persona() {
    let mut s = common::stack("illustrative-alpha", 7);
    let remote = SocketAddr::from((PROBER, 443));
    s.connect(
        Duration::from_secs(1),
        SocketAddr::from((DECOY, 50_000)),
        remote,
    )
    .expect("connect");
    let a = s.take();
    assert_eq!(a.transmit.len(), 1);
    let (ip, h, opts) = common::parse_tcp(&a.transmit[0]);
    assert_eq!(ip.ttl, 128);
    assert!(ip.df());
    assert_eq!(h.flags.letters(), "S");
    assert_eq!(h.window, 64_240);
    // mss, nop, window_scale, nop, nop, sack_permitted
    assert_eq!(opts, vec![2, 4, 0x05, 0xb4, 1, 3, 3, 8, 1, 1, 4, 2]);
}

/// Opens a connection to the decoy and returns (stack, our next seq, decoy's next seq).
fn established(name: &str) -> (Stack, u32, u32) {
    let mut s = common::stack(name, 8);
    let now = Duration::from_secs(1);
    let a = s.handle_packet(now, &common::syn(42_000, OPEN_TCP, 5000));
    let (_, h, _) = common::parse_tcp(&a.transmit[0]);
    let ack = common::tcp_packet(
        (PROBER, 42_000),
        (DECOY, OPEN_TCP),
        5001,
        h.seq.wrapping_add(1),
        TcpFlags::ACK,
        1000,
        &[],
        &[],
        64,
    );
    s.handle_packet(now, &ack);
    assert!(s.accept(OPEN_TCP).is_some());
    (s, 5001, h.seq.wrapping_add(1))
}

#[test]
fn in_window_reset_handling_follows_the_persona() {
    for (name, challenge) in [("illustrative-beta", true), ("illustrative-alpha", false)] {
        let (mut s, seq, ack) = established(name);
        let rst = common::tcp_packet(
            (PROBER, 42_000),
            (DECOY, OPEN_TCP),
            seq.wrapping_add(100),
            0,
            TcpFlags::RST,
            0,
            &[],
            &[],
            64,
        );
        let a = s.handle_packet(Duration::from_secs(2), &rst);
        if challenge {
            assert_eq!(a.transmit.len(), 1, "{name}: challenge ACK");
            let (_, h, _) = common::parse_tcp(&a.transmit[0]);
            assert_eq!(h.flags.letters(), "A");
            assert_eq!(h.ack, seq);
            assert_eq!(h.seq, ack);
            assert_eq!(s.connection_count(), 1);
        } else {
            assert!(a.transmit.is_empty(), "{name}");
            let closed = a.events.iter().any(|e| matches!(e, NetEvent::Closed(_)));
            assert!(closed, "{name}: in-window RST accepted");
        }
    }
}

#[test]
fn data_is_acknowledged_with_persona_segment_options() {
    let (mut s, seq, _) = established("illustrative-beta");
    let data = common::tcp_packet(
        (PROBER, 42_000),
        (DECOY, OPEN_TCP),
        seq,
        0,
        TcpFlags::ACK | TcpFlags::PSH,
        1000,
        &[1, 1, 8, 10, 0, 0, 0, 10, 0, 0, 0, 1],
        b"hello",
        64,
    );
    // The handshake ACK lacked the timestamp option; beta negotiated timestamps, so it
    // carries them on its segments.
    s.handle_packet(Duration::from_secs(2), &data);
    let mut ack = None;
    while let Some(t) = s.next_poll() {
        if t > Duration::from_secs(3) {
            break;
        }
        if let Some(p) = s.poll(t).transmit.into_iter().next() {
            ack = Some(p);
            break;
        }
    }
    let ack = ack.expect("delayed ACK");
    let (_, h, opts) = common::parse_tcp(&ack);
    assert_eq!(h.ack, seq.wrapping_add(5));
    let parsed = tcp::parse_options(&opts);
    assert_eq!(parsed.layout(), "N,N,T");
    assert_eq!(
        parsed.timestamp.map(|t| t.1),
        Some(10),
        "TSecr echoes TS.Recent"
    );
}
