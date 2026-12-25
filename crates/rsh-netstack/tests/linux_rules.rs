//! Rules of the captured Linux persona, each pinned on its own: `tests/captured.rs` compares
//! the persona as a whole with the recorded kernel. Each test also shows what the engine does
//! with the rule off, so that the rule is what makes the difference.

mod common;

use std::net::Ipv6Addr;
use std::sync::Arc;
use std::time::Duration;

use rsh_netstack::persona::{FlowLabelRule, Ipv6Behaviour, ReplyClass, TosRule};
use rsh_netstack::stack::{Actions, ConnError};
use rsh_netstack::wire::tcp::TcpFlags;
use rsh_netstack::wire::{checksum, icmp, icmp6, ipv4, ipv6, tcp, udp};
use rsh_netstack::{ConnId, HostConfig, NetPersona, Stack, StackConfig, StackLimits};
use serde::de::DeserializeOwned;

use common::{DECOY, OPEN_TCP, PROBER};

const ACK: u8 = TcpFlags::ACK;
const PSH: u8 = TcpFlags::PSH;
const SYN: u8 = TcpFlags::SYN;
const FIN: u8 = TcpFlags::FIN;
const RST: u8 = TcpFlags::RST;

const DECOY6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x20);
const PEER6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9);
/// The closed port of the test surface used by the probes.
const CLOSED: u16 = 4_999;

fn yaml<T: DeserializeOwned>(text: &str) -> T {
    serde_yaml_ng::with::singleton_map_recursive::deserialize(
        serde_yaml_ng::Deserializer::from_str(text),
    )
    .expect("yaml")
}

fn at(ms: u64) -> Duration {
    Duration::from_millis(1_000 + ms)
}

/// Fixture alpha with SACK, selective acknowledgments and challenge acknowledgments.
fn base() -> NetPersona {
    let mut p = common::persona("illustrative-alpha");
    p.tcp.connection.segment_options = yaml(
        "padding: eol\nitems:\n  - when: { offered: sack_permitted }\n    emit: [nop, nop, sack_blocks]\n",
    );
    p.tcp.connection.sack_recovery = true;
    p.tcp.connection.dsack = true;
    p.tcp.connection.challenge_ack = true;
    p.tcp.connection.initial_cwnd_segments = 10;
    p
}

fn stack_of(p: NetPersona) -> Stack {
    p.validate().expect("valid");
    common::stack_with(p, DECOY, common::surface(), StackLimits::default(), 5)
}

// ---------------------------------------------------------------------------------------------
// IPv4
// ---------------------------------------------------------------------------------------------

/// One decoded segment the stack sent, with its IP header.
#[derive(Debug, Clone)]
struct Seg {
    tos: u8,
    df: bool,
    seq: u32,
    flags: u8,
    options: tcp::ParsedOptions,
    data: Vec<u8>,
}

fn sent(a: &Actions) -> Vec<Seg> {
    a.transmit
        .iter()
        .filter_map(|pkt| {
            let ip = ipv4::parse(pkt).ok()?;
            if ip.header.protocol != ipv4::proto::TCP {
                return None;
            }
            let s = tcp::parse(ip.payload).ok()?;
            Some(Seg {
                tos: ip.header.tos,
                df: ip.header.df(),
                seq: s.header.seq,
                flags: s.header.flags.0,
                options: tcp::parse_options(s.options),
                data: s.payload.to_vec(),
            })
        })
        .collect()
}

fn ip_packet(tos: u8, protocol: u8, body: &[u8]) -> Vec<u8> {
    ipv4::build(
        &ipv4::Ipv4Out {
            tos,
            id: 7,
            df: true,
            ttl: 64,
            protocol,
            src: PROBER,
            dst: DECOY,
        },
        body,
    )
}

/// A segment from the prober, with the type of service `tos`.
#[allow(clippy::too_many_arguments)]
fn segment(
    tos: u8,
    ports: (u16, u16),
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    options: &[u8],
    data: &[u8],
) -> Vec<u8> {
    let body = tcp::build(
        &tcp::TcpOut {
            src_port: ports.0,
            dst_port: ports.1,
            seq,
            ack,
            x2: 0,
            flags: TcpFlags(flags),
            window,
            urgent: 0,
            options,
            payload: data,
        },
        PROBER.into(),
        DECOY.into(),
    );
    ip_packet(tos, ipv4::proto::TCP, &body)
}

/// MSS 1460 and SACK permitted, with a timestamp option of `(value, echo)` when given.
fn options(timestamp: Option<(u32, u32)>) -> Vec<u8> {
    let mut o = vec![2, 4, 0x05, 0xb4, 4, 2];
    if let Some((value, echo)) = timestamp {
        o.extend_from_slice(&[8, 10]);
        o.extend_from_slice(&value.to_be_bytes());
        o.extend_from_slice(&echo.to_be_bytes());
    }
    o
}

fn timestamp_only(value: u32, echo: u32) -> Vec<u8> {
    let mut o = vec![1, 1, 8, 10];
    o.extend_from_slice(&value.to_be_bytes());
    o.extend_from_slice(&echo.to_be_bytes());
    o
}

/// The prober's end of one connection to `OPEN_TCP`, written by hand.
struct Client {
    port: u16,
    /// Next sequence number to send.
    seq: u32,
    /// Next sequence number expected from the stack.
    ack: u32,
}

impl Client {
    fn send(
        &self,
        s: &mut Stack,
        now: u64,
        seq: u32,
        flags: u8,
        window: u16,
        data: &[u8],
    ) -> Vec<Seg> {
        let pkt = segment(
            0,
            (self.port, OPEN_TCP),
            seq,
            self.ack,
            flags,
            window,
            &[],
            data,
        );
        sent(&s.handle_packet(at(now), &pkt))
    }

    fn connect(s: &mut Stack, port: u16) -> (Client, ConnId) {
        let mut c = Client {
            port,
            seq: 1_000,
            ack: 0,
        };
        let syn = segment(
            0,
            (port, OPEN_TCP),
            1_000,
            0,
            SYN,
            65_000,
            &options(None),
            &[],
        );
        let sa = sent(&s.handle_packet(at(0), &syn)).remove(0);
        c.seq = 1_001;
        c.ack = sa.seq.wrapping_add(1);
        c.send(s, 1, c.seq, ACK, 65_000, &[]);
        let id = s.accept(OPEN_TCP).expect("established").conn;
        s.take();
        (c, id)
    }

    /// Acknowledges everything in `flight`.
    fn acknowledge(&mut self, s: &mut Stack, now: u64, flight: &[Seg]) -> Vec<Seg> {
        for seg in flight {
            let end = seg.seq.wrapping_add(seg.data.len() as u32);
            if (end.wrapping_sub(self.ack) as i32) > 0 {
                self.ack = end;
            }
        }
        self.send(s, now, self.seq, ACK, 65_000, &[])
    }
}

/// Queues `n` bytes at `now` and returns what leaves at once.
fn queue(s: &mut Stack, now: u64, id: ConnId, n: usize) -> Vec<Seg> {
    s.send(id, &vec![b'x'; n]).expect("room");
    sent(&s.poll(at(now)))
}

#[test]
fn resets_copy_the_dscp_but_not_the_ecn_bits() {
    for (rule, expected) in [(TosRule::Echo, 0xff), (TosRule::EchoDscp, 0xfc)] {
        let mut p = base();
        p.ip.per_class
            .entry(ReplyClass::ClosedPortReset)
            .or_default()
            .tos = Some(rule);
        let mut s = stack_of(p);
        let probe = segment(0xff, (40_000, CLOSED), 1, 77, ACK, 1_024, &[], &[]);
        let reply = sent(&s.handle_packet(at(0), &probe)).remove(0);
        assert_eq!((reply.flags, reply.tos), (RST, expected), "{rule:?}");
    }
}

#[test]
fn the_window_starts_again_after_an_idle_time() {
    for restart in [false, true] {
        let mut p = base();
        p.tcp.connection.slow_start_after_idle = restart;
        p.tcp.connection.initial_cwnd_segments = 4;
        let mut s = stack_of(p);
        let (mut c, id) = Client::connect(&mut s, 41_000);
        // A first transfer opens the window well past the initial one.
        let mut flight = queue(&mut s, 10, id, 40_000);
        let mut now = 20;
        while !flight.is_empty() {
            flight = c.acknowledge(&mut s, now, &flight);
            now += 10;
        }
        // Silence, then more data.
        s.poll(at(now + 20_000));
        s.take();
        let a = queue(&mut s, now + 20_001, id, 40_000);
        if restart {
            assert_eq!(a.len(), 4, "the initial window again");
        } else {
            assert!(a.len() > 8, "the window kept: {}", a.len());
        }
    }
}

#[test]
fn a_reopened_window_smaller_than_a_segment_waits_for_the_persist_timer() {
    for hold in [false, true] {
        let mut p = base();
        p.tcp.connection.hold_window_limited = hold;
        p.tcp.connection.push_every_segments = 4;
        let mut s = stack_of(p);
        let (mut c, id) = Client::connect(&mut s, 41_001);
        let first = queue(&mut s, 2, id, 100);
        c.ack = first[0].seq.wrapping_add(100);
        c.send(&mut s, 10, c.seq, ACK, 0, &[]);
        assert!(
            queue(&mut s, 11, id, 4_000).is_empty(),
            "nothing into no window"
        );
        // The window opens to 500 bytes.
        let now = c.send(&mut s, 20, c.seq, ACK, 500, &[]);
        if hold {
            assert!(now.is_empty(), "held: {now:?}");
            let mut later = Vec::new();
            let mut when = 0;
            while later.is_empty() {
                let next = s.next_poll().expect("a probe timer");
                when = u64::try_from(next.as_millis()).unwrap() - 1_000;
                later = sent(&s.poll(next));
                assert!(when < 60_000);
            }
            assert!(when > 100, "at once after all: {when}");
            assert_eq!(later[0].data.len(), 500);
            assert_eq!(later[0].flags, PSH | ACK);
            // Left unacknowledged it comes again on the retransmission timer: it is not
            // held a second time.
            let timer = s.next_poll().expect("a retransmission timer");
            let again = sent(&s.poll(timer));
            assert_eq!(
                again.first().map(|x| x.seq),
                Some(later[0].seq),
                "{again:?}"
            );
            assert_eq!(again[0].flags, PSH | ACK);
        } else {
            assert_eq!(now.first().map(|x| x.data.len()), Some(500));
        }
    }
}

#[test]
fn a_reset_at_the_edge_of_the_data_held_or_one_before_it_after_a_fin() {
    for on in [false, true] {
        let mut p = base();
        p.tcp.connection.reset_at_sack_edge = on;
        p.tcp.connection.reset_after_peer_fin = on;
        let mut s = stack_of(p.clone());
        let (c, id) = Client::connect(&mut s, 41_002);
        let held = c.send(&mut s, 2, c.seq + 5, PSH | ACK, 65_000, b"later");
        assert_eq!(held[0].options.sack_blocks, [(c.seq + 5, c.seq + 10)]);
        let out = c.send(&mut s, 3, c.seq + 10, RST, 65_000, &[]);
        if on {
            assert_eq!(s.send(id, b"x"), Err(ConnError::Reset));
        } else {
            assert_eq!(s.send(id, b"x"), Ok(1));
            assert_eq!(out[0].flags, ACK, "a challenge");
        }

        let mut s = stack_of(p);
        // The FIN took one number: a reset one before the next expected.
        let (c, id) = Client::connect(&mut s, 41_003);
        c.send(&mut s, 2, c.seq, FIN | ACK, 65_000, &[]);
        c.send(&mut s, 3, c.seq, RST, 65_000, &[]);
        let expected = if on { Err(ConnError::Reset) } else { Ok(1) };
        assert_eq!(s.send(id, b"x"), expected);
        // The application still holds the connection; the addresses are free again.
        if on {
            let out = c.send(&mut s, 4, c.seq + 1, ACK, 65_000, &[]);
            assert_eq!(out[0].flags, RST, "as to no connection");
        }
    }
}

#[test]
fn a_fin_counts_in_selective_acknowledgments_when_the_persona_says_so() {
    for on in [false, true] {
        let mut p = base();
        p.tcp.connection.sack_covers_fin = on;
        let mut s = stack_of(p.clone());
        let (c, _) = Client::connect(&mut s, 41_004);
        let held = c.send(&mut s, 2, c.seq + 5, FIN | PSH | ACK, 65_000, b"later");
        let end = c.seq + 10 + u32::from(on);
        assert_eq!(held[0].options.sack_blocks, [(c.seq + 5, end)]);

        let mut s = stack_of(p);
        let (c, _) = Client::connect(&mut s, 41_005);
        c.send(&mut s, 2, c.seq, FIN | ACK, 65_000, &[]);
        let again = c.send(&mut s, 400, c.seq, FIN | ACK, 65_000, &[]);
        let block: Vec<(u32, u32)> = if on {
            vec![(c.seq, c.seq + 1)]
        } else {
            Vec::new()
        };
        assert_eq!(again[0].options.sack_blocks, block);
    }
}

/// A segment's name, flags, sequence offset, acknowledgment offset, echo offset and the flag
/// it is answered with, if it is.
type HalfOpenCase = (&'static str, u8, u32, u32, u32, Option<u8>);

/// What a listener does with a segment whose timestamp echo nobody sent, or that
/// acknowledges the wrong number, while the handshake is not done (`synrcv4/*`).
#[test]
fn a_half_open_connection_judges_a_segment_as_a_listener_does() {
    const FOREIGN: u32 = 9_000_000;
    let cases: [HalfOpenCase; 7] = [
        ("RST", RST, 0, 0, FOREIGN, None),
        ("RST+ACK", RST | ACK, 0, 0, FOREIGN, None),
        ("SYN", SYN, 5, 0, FOREIGN, Some(ACK)),
        ("SYN+ACK", SYN | ACK, 0, 0, FOREIGN, Some(ACK)),
        ("no ACK", PSH, 0, 0, FOREIGN, Some(ACK)),
        ("wrong ACK number", ACK, 0, 5, FOREIGN, Some(RST)),
        ("RST, wrong ACK number", RST | ACK, 0, 5, 0, None),
    ];
    for on in [false, true] {
        let mut p = base();
        p.tcp.connection.half_open.check_tsecr = true;
        p.tcp.connection.half_open.ack_unacceptable = true;
        p.tcp.connection.half_open.ack_number_first = on;
        let mut as_a_listener = 0;
        for (i, &(name, flags, seq, ack, echo, answer)) in cases.iter().enumerate() {
            let mut s = stack_of(p.clone());
            let port = 41_100 + u16::try_from(i).unwrap();
            let syn = segment(
                0,
                (port, OPEN_TCP),
                1_000,
                0,
                SYN,
                65_000,
                &options(Some((5, 0))),
                &[],
            );
            let sa = sent(&s.handle_packet(at(0), &syn)).remove(0);
            let (tsval, _) = sa.options.timestamp.expect("timestamps");
            let next = sa.seq.wrapping_add(1);
            let probe = segment(
                0,
                (port, OPEN_TCP),
                1_001 + seq,
                next.wrapping_add(ack),
                flags,
                65_000,
                &timestamp_only(6, tsval.wrapping_add(echo)),
                &[],
            );
            let out = sent(&s.handle_packet(at(1), &probe));
            let answered = out.first().map(|seg| seg.flags & (RST | ACK));
            let answered = answered.map(|f| if f & RST != 0 { RST } else { f });
            // The handshake is completed afterwards.
            let done = segment(
                0,
                (port, OPEN_TCP),
                1_001,
                next,
                ACK,
                65_000,
                &timestamp_only(7, tsval),
                &[],
            );
            s.handle_packet(at(2), &done);
            let lives = s.accept(OPEN_TCP).is_some();
            if on {
                assert_eq!((answered, lives), (answer, true), "{name}");
            }
            as_a_listener += usize::from((answered, lives) == (answer, true));
        }
        assert_eq!(as_a_listener == cases.len(), on, "{as_a_listener}");
    }
}

/// The FIN of a close made while nothing was happening is stamped with the time it leaves.
#[test]
fn a_close_after_an_idle_time_sends_the_fin_at_the_time_it_leaves() {
    let mut p = base();
    p.tcp.connection.segment_options = yaml(
        "padding: eol\nitems:\n  - when: { offered: timestamp }\n    emit: [nop, nop, timestamp]\n",
    );
    let hz = p.tcp.timestamps.hz;
    let mut s = stack_of(p);
    let syn = segment(
        0,
        (41_120, OPEN_TCP),
        1_000,
        0,
        SYN,
        65_000,
        &options(Some((5, 0))),
        &[],
    );
    let sa = sent(&s.handle_packet(at(0), &syn)).remove(0);
    let (first, _) = sa.options.timestamp.expect("timestamps");
    let done = segment(
        0,
        (41_120, OPEN_TCP),
        1_001,
        sa.seq.wrapping_add(1),
        ACK,
        65_000,
        &timestamp_only(6, first),
        &[],
    );
    s.handle_packet(at(1), &done);
    let id = s.accept(OPEN_TCP).expect("established").conn;
    s.take();
    s.send(id, b"goodbye").expect("room");
    s.close(id);
    let out = sent(&s.poll(at(60_000)));
    // One segment or two, and nothing sent again.
    assert!(out.iter().any(|seg| seg.flags & FIN != 0));
    assert_eq!(out.iter().map(|seg| seg.data.len()).sum::<usize>(), 7);
    let fins = out.iter().filter(|seg| seg.flags & FIN != 0).count();
    assert_eq!(fins, 1);
    for seg in &out {
        let (value, _) = seg.options.timestamp.expect("timestamps");
        // The minute, less a second, in ticks of the persona's timestamp clock.
        assert!(value.wrapping_sub(first) >= 59 * hz, "{value} {first}");
    }
}

#[test]
fn a_half_open_connection_checks_the_timestamp_echo_and_copies_the_dscp() {
    for on in [false, true] {
        let mut p = base();
        p.tcp.connection.half_open.check_tsecr = on;
        p.tcp.connection.half_open.ack_echoes_dscp = on;
        p.tcp.connection.half_open.ack_unacceptable = true;
        for foreign in [1_000_000u32, 0u32.wrapping_sub(1_000_000)] {
            let mut s = stack_of(p.clone());
            let syn = segment(
                0,
                (41_006, OPEN_TCP),
                1_000,
                0,
                SYN,
                65_000,
                &options(Some((5, 0))),
                &[],
            );
            let sa = sent(&s.handle_packet(at(0), &syn)).remove(0);
            let (tsval, _) = sa.options.timestamp.expect("timestamps");
            let ack = sa.seq.wrapping_add(1);
            let wrong = segment(
                0,
                (41_006, OPEN_TCP),
                1_001,
                ack,
                ACK,
                65_000,
                &timestamp_only(6, tsval.wrapping_add(foreign)),
                &[],
            );
            let out = sent(&s.handle_packet(at(1), &wrong));
            assert_eq!(s.accept(OPEN_TCP).is_some(), !on);
            if !on {
                continue;
            }
            assert_eq!(out[0].flags, ACK);
            // A zero echo is taken.
            let zero = segment(
                0,
                (41_006, OPEN_TCP),
                1_001,
                ack,
                ACK,
                65_000,
                &timestamp_only(7, 0),
                &[],
            );
            s.handle_packet(at(2), &zero);
            assert!(s.accept(OPEN_TCP).is_some());
        }
        // An old sequence number, sent with a type of service.
        let mut s = stack_of(p);
        let syn = segment(
            0,
            (41_007, OPEN_TCP),
            1_000,
            0,
            SYN,
            65_000,
            &options(None),
            &[],
        );
        let sa = sent(&s.handle_packet(at(0), &syn)).remove(0);
        let old = segment(
            0x2b,
            (41_007, OPEN_TCP),
            1_000,
            sa.seq.wrapping_add(1),
            ACK,
            65_000,
            &[],
            &[],
        );
        let out = sent(&s.handle_packet(at(1), &old));
        assert_eq!((out[0].flags, out[0].tos), (ACK, if on { 0x28 } else { 0 }));
    }
}

/// An echo request cut into pieces: `(offset, length, more, tos)`.
fn echo_fragments(pieces: &[(usize, usize, bool, u8)]) -> Vec<Vec<u8>> {
    let message = icmp::build(8, 0, [0x12, 0x34, 0, 1], &[b'f'; 104]);
    pieces
        .iter()
        .map(|&(offset, len, more, tos)| {
            let mut pkt = ip_packet(tos, ipv4::proto::ICMP, &message[offset..offset + len]);
            let field = u16::from(more) << 13 | u16::try_from(offset / 8).unwrap();
            pkt[6..8].copy_from_slice(&field.to_be_bytes());
            pkt[10..12].copy_from_slice(&[0, 0]);
            let sum = checksum::checksum(&pkt[..20]).to_be_bytes();
            pkt[10..12].copy_from_slice(&sum);
            pkt
        })
        .collect()
}

/// The type of service of the echo reply to the pieces, if any came.
fn answered_tos(p: &NetPersona, pieces: &[(usize, usize, bool, u8)]) -> Option<u8> {
    let mut s = stack_of(p.clone());
    let mut reply = None;
    for pkt in echo_fragments(pieces) {
        for out in &s.handle_packet(at(0), &pkt).transmit {
            reply = Some(ipv4::parse(out).unwrap().header.tos);
        }
    }
    reply
}

#[test]
fn empty_fragments_and_mixed_ecn_bits_follow_the_persona() {
    for on in [false, true] {
        let mut p = base();
        p.ip.fragments = Some(yaml(&format!(
            "timeout_ms: 30000\noverlap: discard_partial\ntime_exceeded: true\n\
             trim_unaligned: true\nempty_discards: {on}\ncombine_ecn: {on}"
        )));
        p.ip.per_class
            .entry(ReplyClass::IcmpEchoReply)
            .or_default()
            .tos = Some(TosRule::Echo);
        // A fragment without data in the middle costs the datagram.
        let empty = [(0, 56, true, 0), (56, 0, true, 0), (56, 56, false, 0)];
        assert_eq!(answered_tos(&p, &empty).is_some(), !on);
        // Not ECN-capable mixed with capable: dropped.
        let mixed = [(0, 56, true, 0), (56, 56, false, 2)];
        assert_eq!(answered_tos(&p, &mixed).is_some(), !on);
        // A mark on a later fragment reaches the datagram.
        let marked = [(0, 56, true, 0x2a), (56, 56, false, 0x03)];
        assert_eq!(
            answered_tos(&p, &marked),
            Some(if on { 0x2b } else { 0x2a })
        );
    }
}

#[test]
fn syn_acks_keep_dont_fragment_below_the_path_mtu_floor() {
    for keep in [false, true] {
        let mut p = base();
        p.ip.mtu = Some(1_500);
        p.ip.path_mtu = Some(yaml(&format!(
            "min_mtu: 552\nlifetime_ms: 600000\nclear_df_below_min: true\nudp_any_port: true\n\
             keep_df_on_syn_ack: {keep}"
        )));
        let mut s = stack_of(p);
        let ping = ip_packet(
            0,
            ipv4::proto::ICMP,
            &icmp::build(8, 0, [0, 1, 0, 1], &[0; 64]),
        );
        let reply = s.handle_packet(at(0), &ping).transmit[0].to_vec();
        let report = ip_packet(
            0,
            ipv4::proto::ICMP,
            &icmp::build(3, 4, [0, 0, 0, 68], &reply[..48]),
        );
        s.handle_packet(at(1), &report);
        let syn = segment(
            0,
            (41_008, OPEN_TCP),
            1_000,
            0,
            SYN,
            65_000,
            &options(None),
            &[],
        );
        let sa = sent(&s.handle_packet(at(2), &syn)).remove(0);
        assert_eq!(sa.df, keep);
    }
}

// ---------------------------------------------------------------------------------------------
// IPv6
// ---------------------------------------------------------------------------------------------

/// Alpha with the illustrative IPv6 section changed by `change`.
fn persona6(change: impl FnOnce(&mut Ipv6Behaviour)) -> NetPersona {
    let mut p = base();
    let mut v6: Ipv6Behaviour = yaml(include_str!("fixtures/illustrative-ipv6.yaml"));
    change(&mut v6);
    p.ipv6 = Some(v6);
    p
}

fn stack6(p: NetPersona) -> Stack {
    p.validate().expect("valid");
    let env: Arc<dyn rsh_base::Env> = common::env(1);
    Stack::new(
        StackConfig {
            hosts: vec![HostConfig {
                address: DECOY6.into(),
                persona: Arc::new(p),
                surface: common::surface(),
                uptime_at_origin: Duration::from_secs(1_000),
            }],
            limits: StackLimits::default(),
        },
        env,
    )
    .expect("stack")
}

fn packet6(next: u8, hop_limit: u8, body: &[u8]) -> Vec<u8> {
    ipv6::build(
        &ipv6::Ipv6Out {
            traffic_class: 0,
            flow_label: 0,
            next_header: next,
            hop_limit,
            src: PEER6,
            dst: DECOY6,
        },
        body,
    )
}

fn segment6(port: u16, seq: u32, ack: u32, flags: u8, options: &[u8], data: &[u8]) -> Vec<u8> {
    let body = tcp::build(
        &tcp::TcpOut {
            src_port: port,
            dst_port: OPEN_TCP,
            seq,
            ack,
            x2: 0,
            flags: TcpFlags(flags),
            window: 60_000,
            urgent: 0,
            options,
            payload: data,
        },
        PEER6.into(),
        DECOY6.into(),
    );
    packet6(ipv6::next::TCP, 64, &body)
}

/// `(flow label, sequence number, payload length, window)` of each TCP segment sent.
fn sent6(a: &Actions) -> Vec<(u32, u32, usize, u16)> {
    a.transmit
        .iter()
        .filter_map(|pkt| {
            let p = ipv6::parse(pkt).ok()?;
            if p.next_header != ipv6::next::TCP {
                return None;
            }
            let s = tcp::parse(p.payload).ok()?;
            Some((p.flow_label, s.header.seq, s.payload.len(), s.header.window))
        })
        .collect()
}

/// The next packets a timer sends.
fn next_timer(s: &mut Stack) -> Vec<(u32, u32, usize, u16)> {
    for _ in 0..100 {
        let next = s.next_poll().expect("a timer");
        let out = sent6(&s.poll(next));
        if !out.is_empty() {
            return out;
        }
    }
    panic!("no timer sent anything");
}

fn handshake6(s: &mut Stack, port: u16, options: &[u8]) -> (u32, ConnId) {
    let sa = sent6(&s.handle_packet(at(0), &segment6(port, 1_000, 0, SYN, options, &[])));
    let ack = sa[0].1.wrapping_add(1);
    s.handle_packet(at(1), &segment6(port, 1_001, ack, ACK, &[], &[]));
    let id = s.accept(OPEN_TCP).expect("established").conn;
    s.take();
    (ack, id)
}

/// Queues `n` bytes and returns what leaves at once.
fn queue6(s: &mut Stack, id: ConnId, n: usize) -> Vec<(u32, u32, usize, u16)> {
    s.send(id, &vec![b'x'; n]).expect("room");
    sent6(&s.poll(at(2)))
}

#[test]
fn flow_labels_change_with_repeated_syn_acks_timeouts_and_connections() {
    let mut s = stack6(persona6(|v| v.flow_label = FlowLabelRule::PerConnection));
    let syn = segment6(42_000, 1_000, 0, SYN, &options(None), &[]);
    let first = sent6(&s.handle_packet(at(0), &syn))[0];
    // The SYN again, then the timer: a new label each time.
    let again = sent6(&s.handle_packet(at(5), &syn))[0];
    let timer = next_timer(&mut s)[0];
    assert_ne!(first.0, again.0);
    assert_ne!(again.0, timer.0);
    // The connection keeps the last SYN-ACK's label until a timeout.
    let ack = first.1.wrapping_add(1);
    s.handle_packet(at(5_000), &segment6(42_000, 1_001, ack, ACK, &[], &[]));
    let id = s.accept(OPEN_TCP).expect("established").conn;
    s.take();
    s.send(id, b"data").unwrap();
    let data = sent6(&s.poll(at(5_001)))[0];
    assert_eq!(data.0, timer.0);
    let resent = next_timer(&mut s)[0];
    let resent_again = next_timer(&mut s)[0];
    assert_ne!(data.0, resent.0);
    assert_ne!(resent.0, resent_again.0);

    // Another connection of the same addresses and ports has its own.
    let reset = segment6(42_000, 1_001, 0, RST, &[], &[]);
    s.handle_packet(at(60_000), &reset);
    s.close(id);
    s.take();
    assert_eq!(s.connection_count(), 0);
    let other = sent6(&s.handle_packet(at(60_001), &syn))[0];
    assert_ne!(other.0, first.0);
    assert_ne!(other.0, resent_again.0);

    // Packets of no connection: one label per type of message.
    let label = |s: &mut Stack, pkt: &[u8]| {
        let out = s.handle_packet(at(60_002), pkt);
        ipv6::parse(&out.transmit[0]).unwrap().flow_label
    };
    let echo = icmp6::build(PEER6, DECOY6, 128, 0, [0, 1, 0, 1], b"ping");
    let echo = packet6(ipv6::next::ICMPV6, 64, &echo);
    let closed = udp::build(4_000, CLOSED, b"x", PEER6.into(), DECOY6.into());
    let closed = packet6(ipv6::next::UDP, 64, &closed);
    let (one, two) = (label(&mut s, &echo), label(&mut s, &echo));
    assert_eq!(one, two);
    assert_ne!(one, label(&mut s, &closed));
}

#[test]
fn an_ipv6_peer_that_names_no_mss_gets_the_ipv6_default() {
    for (default, segment) in [(None, 536), (Some(1_220), 1_220)] {
        let mut s = stack6(persona6(|v| v.default_peer_mss = default));
        let (_, id) = handshake6(&mut s, 42_001, &[]);
        assert_eq!(queue6(&mut s, id, 3_000)[0].2, segment);
    }
}

#[test]
fn a_cookie_over_ipv6_holds_an_ipv6_value_and_the_window_counts_its_segments() {
    let mut p = persona6(|v| {
        v.default_peer_mss = Some(1_220);
        v.cookie_mss_table = Some(vec![1_220, 1_420, 1_440]);
    });
    // The window starts from the one chosen for the connection, as Linux's does.
    p.tcp.connection.window_growth = Some(yaml("per_segment: 2\nceiling: 80000\ncapacity: 65536"));
    p.tcp.syn_cookies = Some(yaml(
        "when: always\nmss_table: [536, 1300, 1460]\ncounter_bits: 5\nmss_bits: 2\n\
         period_ms: 64000\nvalid_periods: 2\nestablished_window: { rule: whole_segments, limit: 65535 }",
    ));
    // MSS offered, segments sent, and the window: whole segments of the value held.
    for (offered, segment, window) in [
        (None, 1_220, 53 * 1_220),
        (Some(900u16), 1_220, 53 * 1_220),
        (Some(1_419), 1_220, 53 * 1_220),
        (Some(1_420), 1_420, 46 * 1_420),
        (Some(9_000), 1_440, 45 * 1_440),
    ] {
        let mut s = stack6(p.clone());
        let options = offered.map_or(Vec::new(), |m| {
            let m = m.to_be_bytes();
            vec![2, 4, m[0], m[1]]
        });
        let sa = sent6(&s.handle_packet(at(0), &segment6(42_002, 1_000, 0, SYN, &options, &[])));
        let ack = sa[0].1.wrapping_add(1);
        s.handle_packet(at(1), &segment6(42_002, 1_001, ack, ACK, &[], &[]));
        let id = s.accept(OPEN_TCP).expect("established").conn;
        s.take();
        let first = queue6(&mut s, id, 3_000)[0];
        assert_eq!(
            (first.2, u32::from(first.3)),
            (segment, window),
            "{offered:?}"
        );
    }
}

#[test]
fn errors_about_later_fragments_do_not_read_a_type_from_their_data() {
    for first_byte in [0x00u8, 0x09, 0x80] {
        for (units, more, len) in [(8_191u16, false, 1_400usize), (100, true, 501)] {
            let mut body = vec![ipv6::next::ICMPV6, 0];
            body.extend_from_slice(&((units << 3) | u16::from(more)).to_be_bytes());
            body.extend_from_slice(&[0, 0, 0, 9]);
            body.resize(8 + len, first_byte);
            let mut s = stack6(persona6(|v| v.fragment_errors = true));
            let out = s.handle_packet(at(0), &packet6(44, 64, &body));
            let kinds: Vec<u8> = out
                .transmit
                .iter()
                .filter_map(|pkt| ipv6::parse(pkt).ok()?.payload.first().copied())
                .collect();
            assert_eq!(kinds, [4], "data {first_byte:#04x}, offset {units}");
        }
    }
}
